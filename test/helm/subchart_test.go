//go:build helm_integration

package helm_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestHelmSubchartAndGatewayServiceAccount(t *testing.T) {
	const standalone = "../../charts/bifroest"
	parent := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(parent, "Chart.yaml"), []byte(`apiVersion: v2
name: parent
version: 0.1.0
dependencies:
  - name: bifroest
    alias: gateway
    version: "*"
`), 0600))
	require.NoError(t, os.Mkdir(filepath.Join(parent, "templates"), 0700))
	require.NoError(t, os.CopyFS(filepath.Join(parent, "charts", "bifroest"), os.DirFS(standalone)))

	for _, test := range []struct {
		name        string
		chart       string
		values      string
		accountName string
		automount   bool
		wantError   string
	}{
		{name: "standalone", chart: standalone},
		{name: "no-globals", chart: parent},
		{name: "with-globals", chart: parent, values: `global:
  anotherApplication:
    settings:
      endpoints: [first, second]
      enabled: true
`},
		{name: "existing-service-account", chart: parent, values: `gateway:
  serviceAccount:
    name: existing-gateway
    automountServiceAccountToken: true
`, accountName: "existing-gateway", automount: true},
		{name: "unknown-gateway-value", chart: parent, values: `gateway:
  unknownValue: true
`, wantError: "additional properties 'unknownValue' not allowed"},
	} {
		t.Run(test.name, func(t *testing.T) {
			lintArgs := []string{"lint", test.chart, "--strict"}
			templateArgs := []string{"template", "subchart-test", test.chart}
			if test.values != "" {
				path := filepath.Join(t.TempDir(), "values.yaml")
				require.NoError(t, os.WriteFile(path, []byte(test.values), 0600))
				lintArgs = append(lintArgs, "-f", path)
				templateArgs = append(templateArgs, "-f", path)
			}
			run := func(args []string) []byte {
				t.Helper()
				output, err := exec.CommandContext(t.Context(), "helm", args...).CombinedOutput()
				if test.wantError != "" {
					require.Error(t, err, "helm %v: %s", args, output)
					require.Contains(t, string(output), "gateway:")
					require.Contains(t, string(output), test.wantError)
				} else {
					require.NoError(t, err, "helm %v: %s", args, output)
				}
				return output
			}

			// Leave schema validation enabled for both commands.
			run(lintArgs)
			rendered := run(templateArgs)
			if test.wantError != "" {
				return
			}
			if test.name == "with-globals" {
				require.Equal(t, string(run(templateArgs[:3])), string(rendered), "global values must not affect rendering")
			}

			statefulSets := 0
			for _, document := range decodeHelmDocuments(t, rendered) {
				switch document["kind"] {
				case "ServiceAccount", "Role", "RoleBinding", "ClusterRole", "ClusterRoleBinding":
					t.Errorf("chart must not create %s", document["kind"])
				case "Secret":
					require.NotEqual(t, "kubernetes.io/service-account-token", document["type"])
				case "StatefulSet":
					statefulSets++
					pod := document["spec"].(map[string]any)["template"].(map[string]any)["spec"].(map[string]any)
					require.Equal(t, test.automount, pod["automountServiceAccountToken"])
					if test.accountName == "" {
						require.NotContains(t, pod, "serviceAccountName")
					} else {
						require.Equal(t, test.accountName, pod["serviceAccountName"])
					}
				}
			}
			require.Equal(t, 1, statefulSets)
		})
	}
}
