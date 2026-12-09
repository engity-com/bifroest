package charts

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/serializer"
	"k8s.io/client-go/kubernetes/scheme"
	sigyaml "sigs.k8s.io/yaml"

	"github.com/engity-com/bifroest/pkg/configuration"
)

func projectSource() string { return filepath.Join("..", "..", "..", "charts", "bifroest") }

func TestProjectChartPackagesAndUsesValidDenyByDefaultConfiguration(t *testing.T) {
	license, err := os.ReadFile(filepath.Join(projectSource(), "LICENSE"))
	require.NoError(t, err)
	projectLicense, err := os.ReadFile(filepath.Join("..", "..", "..", "LICENSE"))
	require.NoError(t, err)
	require.Equal(t, strings.TrimSpace(string(projectLicense)), strings.TrimSpace(string(license)))
	chart, err := Build(t.Context(), os.DirFS(projectSource()), "1.2.3", time.Unix(1700000000, 0))
	require.NoError(t, err)
	require.NotEmpty(t, chart.Data)
	raw, err := os.ReadFile(filepath.Join(projectSource(), "values.yaml"))
	require.NoError(t, err)
	var values struct {
		Configuration yaml.Node `yaml:"configuration"`
	}
	require.NoError(t, yaml.Unmarshal(raw, &values))
	var config configuration.Configuration
	require.NoError(t, values.Configuration.Decode(&config))
	require.NoError(t, config.Validate())
	require.True(t, config.Monitoring.IsEnabled())
	require.Equal(t, configuration.DefaultSessionFsStorage, config.Session.V.(*configuration.SessionFs).Storage)
	auth := config.Flows[0].Authorization.V.(*configuration.AuthorizationSimple)
	require.Empty(t, auth.Entries, "the default must not provision working login credentials")
}

func TestProjectChartExcludesPrivateFilesWithRealHelm(t *testing.T) {
	helm := testHelm(t)
	directory := filepath.Join(t.TempDir(), "bifroest")
	require.NoError(t, os.CopyFS(directory, os.DirFS(projectSource())))
	baseline, err := Build(t.Context(), os.DirFS(directory), "1.2.3", testChartTime())
	require.NoError(t, err)
	for _, name := range []string{
		"private.key", ".env", ".env.production", ".git/config", ".idea/workspace.xml", ".vscode/settings.json",
		"templates/private.key", "templates/private.pem", "templates/private.p12", "templates/private.pfx",
		"templates/statefulset.yaml.bak", "templates/statefulset.yaml.orig", "templates/statefulset.yaml~",
		"templates/statefulset.yaml.swp", "templates/statefulset.yaml.swo", "templates/statefulset.yaml.tmp",
		"templates/.hidden.yaml", "templates/nested/.env", "templates/nested/private.key",
	} {
		filename := filepath.Join(directory, filepath.FromSlash(name))
		require.NoError(t, os.MkdirAll(filepath.Dir(filename), 0700))
		require.NoError(t, os.WriteFile(filename, []byte("SYNTHETIC-SECRET-NOT-A-REAL-KEY"), 0600))
	}
	chart, err := Build(t.Context(), os.DirFS(directory), "1.2.3", testChartTime())
	require.NoError(t, err)
	require.Equal(t, baseline.Data, chart.Data, "local credentials and editor files do not affect the chart")

	destination := t.TempDir()
	output, err := exec.CommandContext(t.Context(), helm, "package", directory, "--version", "1.2.3", "--app-version", "1.2.3", "--destination", destination).CombinedOutput()
	require.NoError(t, err, "%s", output)
	raw, err := os.ReadFile(filepath.Join(destination, "bifroest-1.2.3.tgz"))
	require.NoError(t, err)
	goFiles, helmFiles := chartArchiveFiles(t, chart.Data), chartArchiveFiles(t, raw)
	require.Len(t, helmFiles, len(goFiles))
	for name := range goFiles {
		require.Contains(t, helmFiles, name, "Go and Helm agree on the intended chart file set")
	}
}

func TestProjectChartPrometheusPodAnnotations(t *testing.T) {
	helm := testHelm(t)
	for _, scheme := range []string{"HTTP", "HTTPS"} {
		t.Run(scheme, func(t *testing.T) {
			objects := renderProject(t, helm, `
configuration: secret:gateway-config
monitoring:
  port: 9191
  scheme: `+scheme+`
  prometheusAnnotations: true
podAnnotations:
  owner: operations
  prometheus.io/port: "overridden"
networkPolicy:
  monitoringPeers:
    - namespaceSelector:
        matchLabels:
          kubernetes.io/metadata.name: monitoring
      podSelector:
        matchLabels:
          app.kubernetes.io/name: prometheus
`)
			state := projectObject[*appsv1.StatefulSet](t, objects)
			annotations := state.Spec.Template.Annotations
			require.Equal(t, "true", annotations["prometheus.io/scrape"])
			require.Equal(t, "/metrics", annotations["prometheus.io/path"])
			require.Equal(t, "9191", annotations["prometheus.io/port"])
			require.Equal(t, strings.ToLower(scheme), annotations["prometheus.io/scheme"])
			require.Equal(t, "operations", annotations["owner"])
			require.NotContains(t, state.Annotations, "prometheus.io/scrape", "discovery annotations belong on the Pods")
			policy := projectObject[*networkingv1.NetworkPolicy](t, objects)
			rule := policy.Spec.Ingress[len(policy.Spec.Ingress)-1]
			require.EqualValues(t, 9191, rule.Ports[0].Port.IntVal)
			require.Len(t, rule.From, 1)
			require.Equal(t, "monitoring", rule.From[0].NamespaceSelector.MatchLabels["kubernetes.io/metadata.name"])
			require.Equal(t, "prometheus", rule.From[0].PodSelector.MatchLabels["app.kubernetes.io/name"])
		})
	}
}

const proxyValues = `
service:
  http:
    enabled: true
    port: 80
    targetPort: 8080
ingress:
  enabled: true
  host: access.example.org
  path: /gateway
  className: traefik
networkPolicy:
  httpPeers:
    - namespaceSelector:
        matchLabels:
          kubernetes.io/metadata.name: traefik
      podSelector:
        matchLabels:
          app.kubernetes.io/name: traefik
`

func testHelm(t *testing.T) string {
	t.Helper()
	helm, err := exec.LookPath("helm")
	require.NoError(t, err, "Helm is required for chart tests; use mise run test:go")
	return helm
}

func renderProject(t *testing.T, helm string, values ...string) []runtime.Object {
	t.Helper()
	args := []string{"template", "proof", projectSource(), "--kube-version", "1.32.0"}
	for i, value := range values {
		if value == "" {
			continue
		}
		file := filepath.Join(t.TempDir(), fmt.Sprintf("values-%d.yaml", i))
		require.NoError(t, os.WriteFile(file, []byte(value), 0600))
		args = append(args, "-f", file)
	}
	output, err := exec.CommandContext(t.Context(), helm, args...).CombinedOutput()
	require.NoError(t, err, "%s", output)
	decoder := yaml.NewDecoder(bytes.NewReader(output))
	codec := serializer.NewCodecFactory(scheme.Scheme, serializer.EnableStrict).UniversalDeserializer()
	var result []runtime.Object
	for {
		var node yaml.Node
		if err := decoder.Decode(&node); err == io.EOF {
			break
		} else {
			require.NoError(t, err)
		}
		raw, err := yaml.Marshal(&node)
		require.NoError(t, err)
		if strings.TrimSpace(string(raw)) == "null" {
			continue
		}
		json, err := sigyaml.YAMLToJSONStrict(raw)
		require.NoError(t, err)
		object, _, err := codec.Decode(json, nil, nil)
		require.NoError(t, err, "%s", raw)
		result = append(result, object)
	}
	return result
}

func projectObject[T runtime.Object](t *testing.T, objects []runtime.Object) T {
	t.Helper()
	for _, object := range objects {
		if typed, ok := object.(T); ok {
			return typed
		}
	}
	t.Fatalf("rendered chart has no object of requested type")
	var zero T
	return zero
}

func projectConfiguration(t *testing.T, objects []runtime.Object) []byte {
	t.Helper()
	secret := projectObject[*corev1.Secret](t, objects)
	return secret.Data["configuration.yaml"]
}
