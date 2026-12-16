//go:build !skip_generic_tests

package charts

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"

	"github.com/engity-com/bifroest/pkg/configuration"
)

// Both Linux and Windows target manifests can be rendered on any host.
func TestProjectChartWithRealHelm(t *testing.T) {
	helm := testHelm(t)
	output, err := exec.CommandContext(t.Context(), helm, "lint", "--strict", projectSource()).CombinedOutput()
	require.NoError(t, err, "%s", output)
	t.Run("configuration-watch-modes", func(t *testing.T) {
		for _, input := range []string{"preserve", "reconnect", "reuse", "off", "false", "'false'", "no", "'no'", "0", "'0'", "true"} {
			objects := renderProject(t, helm, "watch: "+input+"\n")
			state := projectObject[*appsv1.StatefulSet](t, objects)
			var mode configuration.WatchMode
			require.NoError(t, mode.Set(strings.Trim(input, "'")))
			if mode.IsEnabled() {
				require.Contains(t, state.Spec.Template.Spec.Containers[0].Args, "--watch="+mode.String())
				require.NotContains(t, state.Spec.Template.Annotations, "checksum/configuration")
			} else {
				require.Len(t, state.Spec.Template.Spec.Containers[0].Args, 2)
				require.Contains(t, state.Spec.Template.Annotations, "checksum/configuration")
			}
		}
	})
	t.Run("configuration-only-change-keeps-pod-template", func(t *testing.T) {
		before := renderProject(t, helm)
		after := renderProject(t, helm, "configuration:\n  startMessage: updated\n")
		require.Equal(t, projectObject[*appsv1.StatefulSet](t, before).Spec.Template, projectObject[*appsv1.StatefulSet](t, after).Spec.Template)
		require.NotEqual(t, projectConfiguration(t, before), projectConfiguration(t, after))
	})

	t.Run("defaults", func(t *testing.T) {
		objects := renderProject(t, helm, "")
		state := projectObject[*appsv1.StatefulSet](t, objects)
		require.EqualValues(t, 1, *state.Spec.Replicas)
		require.Equal(t, appsv1.RetainPersistentVolumeClaimRetentionPolicyType, state.Spec.PersistentVolumeClaimRetentionPolicy.WhenDeleted)
		require.Equal(t, appsv1.RetainPersistentVolumeClaimRetentionPolicyType, state.Spec.PersistentVolumeClaimRetentionPolicy.WhenScaled)
		require.Len(t, state.Spec.VolumeClaimTemplates, 1)
		claim := state.Spec.VolumeClaimTemplates[0]
		require.Equal(t, "v1", claim.APIVersion)
		require.Equal(t, "PersistentVolumeClaim", claim.Kind)
		require.Equal(t, "data", claim.Name)
		require.Equal(t, "10Gi", claim.Spec.Resources.Requests.Storage().String())
		require.False(t, *state.Spec.Template.Spec.AutomountServiceAccountToken)
		require.True(t, *state.Spec.Template.Spec.SecurityContext.RunAsNonRoot)
		require.NotNil(t, state.Spec.Template.Spec.SecurityContext.SeccompProfile)
		require.Equal(t, corev1.SeccompProfileTypeRuntimeDefault, state.Spec.Template.Spec.SecurityContext.SeccompProfile.Type)
		require.NotContains(t, state.Spec.Template.Annotations, "prometheus.io/scrape")
		require.Equal(t, "proof-bifroest", state.Name)
		require.Equal(t, "bifroest", state.Labels["app.kubernetes.io/name"])
		container := state.Spec.Template.Spec.Containers[0]
		require.Contains(t, container.Args, "--watch=preserve")
		require.NotContains(t, state.Spec.Template.Annotations, "checksum/configuration")
		require.False(t, *container.SecurityContext.AllowPrivilegeEscalation)
		require.True(t, *container.SecurityContext.ReadOnlyRootFilesystem)
		require.Equal(t, []corev1.Capability{"ALL"}, container.SecurityContext.Capabilities.Drop)
		require.Equal(t, "/ready", container.StartupProbe.HTTPGet.Path)
		require.Equal(t, "/ready", container.ReadinessProbe.HTTPGet.Path)
		require.Equal(t, "/status", container.LivenessProbe.HTTPGet.Path)
		for _, object := range objects {
			if service, ok := object.(*corev1.Service); ok {
				for _, port := range service.Spec.Ports {
					require.NotEqual(t, "monitoring", port.Name)
				}
			}
		}
		config := projectConfiguration(t, objects)
		var parsed configuration.Configuration
		require.NoError(t, parsed.LoadFromYaml(bytes.NewReader(config), ""))
	})

	t.Run("custom-seccomp-profile", func(t *testing.T) {
		objects := renderProject(t, helm, "podSecurityContext:\n  seccompProfile:\n    type: Localhost\n    localhostProfile: bifroest/profile.json\n")
		state := projectObject[*appsv1.StatefulSet](t, objects)
		profile := state.Spec.Template.Spec.SecurityContext.SeccompProfile
		require.NotNil(t, profile)
		require.Equal(t, corev1.SeccompProfileTypeLocalhost, profile.Type)
		require.NotNil(t, profile.LocalhostProfile)
		require.Equal(t, "bifroest/profile.json", *profile.LocalhostProfile)
	})

	t.Run("replicas-external-secret-and-tls-mount", func(t *testing.T) {
		objects := renderProject(t, helm, `
replicaCount: 3
configuration: secret:gateway-config
image:
  tag: extended-1.2.3
persistence:
  storageClass: "-"
podDisruptionBudget:
  enabled: true
extraVolumes:
  - name: tls
    secret:
      secretName: gateway-tls
extraVolumeMounts:
  - name: tls
    mountPath: /run/bifroest/tls
    readOnly: true
`)
		state := projectObject[*appsv1.StatefulSet](t, objects)
		require.EqualValues(t, 3, *state.Spec.Replicas)
		require.Equal(t, "", *state.Spec.VolumeClaimTemplates[0].Spec.StorageClassName)
		require.Equal(t, "gateway-config", state.Spec.Template.Spec.Volumes[0].Secret.SecretName)
		require.Equal(t, "ghcr.io/engity-com/bifroest:extended-1.2.3", state.Spec.Template.Spec.Containers[0].Image)
		for _, mount := range state.Spec.Template.Spec.Containers[0].VolumeMounts {
			require.Empty(t, mount.SubPath)
		}
		for _, object := range objects {
			_, secret := object.(*corev1.Secret)
			require.False(t, secret)
		}
		require.NotContains(t, state.Spec.Template.Annotations, "checksum/configuration")
	})

	t.Run("literal-yaml-configuration", func(t *testing.T) {
		raw, err := os.ReadFile(filepath.Join(projectSource(), "values.yaml"))
		require.NoError(t, err)
		var defaults map[string]any
		require.NoError(t, yaml.Unmarshal(raw, &defaults))
		body, err := yaml.Marshal(defaults["configuration"])
		require.NoError(t, err)
		content := "# Preserve literal YAML and application templates.\n\nstartMessage: '{{ .session.id }}'\n" + string(body) + "\n# End of configuration.\n"
		values, err := yaml.Marshal(map[string]any{"configuration": content, "watch": "off"})
		require.NoError(t, err)
		objects := renderProject(t, helm, string(values))
		require.Equal(t, content, string(projectConfiguration(t, objects)))
		state := projectObject[*appsv1.StatefulSet](t, objects)
		require.Equal(t, fmt.Sprintf("%x", sha256.Sum256([]byte(content))), state.Spec.Template.Annotations["checksum/configuration"])
		var parsed configuration.Configuration
		require.NoError(t, parsed.LoadFromYaml(strings.NewReader(content), ""))
	})

	t.Run("image-digest-and-fullname", func(t *testing.T) {
		digest := "sha256:" + strings.Repeat("a", 64)
		objects := renderProject(t, helm, "fullnameOverride: gateway\nimage:\n  digest: "+digest+"\n")
		state := projectObject[*appsv1.StatefulSet](t, objects)
		require.Equal(t, "gateway", state.Name)
		require.Equal(t, "ghcr.io/engity-com/bifroest@"+digest, state.Spec.Template.Spec.Containers[0].Image)
	})

	t.Run("proxy-ingress-and-unmodified-application-templates", func(t *testing.T) {
		objects := renderProject(t, helm, proxyValues+`
configuration:
  startMessage: '{{ .session.id }}'
  http:
    enabled: true
    domains: [access.example.org]
    addresses: [":8080"]
    upstream:
      mode: reverseProxy
      defaultPrefix: /gateway
      trustedPeers: [10.42.0.0/16]
`)
		ingress := projectObject[*networkingv1.Ingress](t, objects)
		require.Equal(t, "/gateway", ingress.Spec.Rules[0].HTTP.Paths[0].Path)
		require.Equal(t, "access.example.org", ingress.Spec.TLS[0].Hosts[0])
		policy := projectObject[*networkingv1.NetworkPolicy](t, objects)
		require.Len(t, policy.Spec.Ingress[1].From, 1)
		peer := policy.Spec.Ingress[1].From[0]
		require.NotNil(t, peer.NamespaceSelector)
		require.NotNil(t, peer.PodSelector)
		raw := projectConfiguration(t, objects)
		require.Contains(t, string(raw), "{{ .session.id }}")
		var parsed configuration.Configuration
		require.NoError(t, parsed.LoadFromYaml(bytes.NewReader(raw), ""))
	})

	t.Run("external-configmap-and-monitoring-tls", func(t *testing.T) {
		objects := renderProject(t, helm, "configuration: configMap:gateway-config\nmonitoring:\n  scheme: HTTPS\n")
		state := projectObject[*appsv1.StatefulSet](t, objects)
		require.Equal(t, "gateway-config", state.Spec.Template.Spec.Volumes[0].ConfigMap.Name)
		require.Equal(t, corev1.URISchemeHTTPS, state.Spec.Template.Spec.Containers[0].ReadinessProbe.HTTPGet.Scheme)
		require.NotContains(t, state.Spec.Template.Annotations, "checksum/configuration")
	})

	t.Run("external-data-claim", func(t *testing.T) {
		objects := renderProject(t, helm, `
persistence:
  enabled: false
  volumeSource:
    persistentVolumeClaim:
      claimName: gateway-data
      readOnly: false
`)
		state := projectObject[*appsv1.StatefulSet](t, objects)
		require.Empty(t, state.Spec.VolumeClaimTemplates)
		require.Nil(t, state.Spec.PersistentVolumeClaimRetentionPolicy)
		pod := state.Spec.Template.Spec
		require.Contains(t, pod.Volumes, corev1.Volume{Name: "data", VolumeSource: corev1.VolumeSource{
			PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: "gateway-data"},
		}})
		require.Contains(t, pod.Containers[0].VolumeMounts, corev1.VolumeMount{Name: "data", MountPath: "/var/lib/engity/bifroest"})
		for _, object := range objects {
			_, isPVC := object.(*corev1.PersistentVolumeClaim)
			require.False(t, isPVC, "the chart must not manage the external claim")
		}
	})

	t.Run("deny-all-ingress", func(t *testing.T) {
		objects := renderProject(t, helm, "service:\n  ssh:\n    enabled: false\nnetworkPolicy:\n  sshPeers: []\n")
		policy := projectObject[*networkingv1.NetworkPolicy](t, objects)
		require.Empty(t, policy.Spec.Ingress)
	})
}

func TestProjectChartRejectsUnsafeValuesWithRealHelm(t *testing.T) {
	helm := testHelm(t)
	for name, values := range map[string]string{
		"unknown-watch":                    "watch: unknown\n",
		"numeric-watch":                    "watch: 1\n",
		"removed-watch-config":             "watchConfig: true\n",
		"no-replicas":                      "replicaCount: 0\n",
		"invalid-persistence-toggle":       "persistence:\n  enabled: 'false'\n",
		"shared-claim":                     "persistence:\n  existingClaim: shared\n",
		"shared-access-mode":               "persistence:\n  accessModes: [ReadWriteMany]\n",
		"volume-source-with-managed-pvc":   "persistence:\n  volumeSource:\n    persistentVolumeClaim: {claimName: gateway-data}\n",
		"volume-source-with-replicas":      "replicaCount: 2\npersistence:\n  enabled: false\n  volumeSource:\n    persistentVolumeClaim: {claimName: gateway-data}\n",
		"volume-source-readonly":           "persistence:\n  enabled: false\n  volumeSource:\n    persistentVolumeClaim: {claimName: gateway-data, readOnly: true}\n",
		"volume-source-multiple":           "persistence:\n  enabled: false\n  volumeSource:\n    persistentVolumeClaim: {claimName: gateway-data}\n    hostPath: {path: /srv/bifroest}\n",
		"volume-source-hostpath-unpinned":  "persistence:\n  enabled: false\n  volumeSource:\n    hostPath: {path: /srv/bifroest}\n",
		"volume-source-hostpath-root":      "nodeSelector: {kubernetes.io/hostname: gateway-node}\npersistence:\n  enabled: false\n  volumeSource:\n    hostPath: {path: /}\n",
		"volume-source-hostpath-traversal": "nodeSelector: {kubernetes.io/hostname: gateway-node}\npersistence:\n  enabled: false\n  volumeSource:\n    hostPath: {path: /srv/../bifroest}\n",
		"volume-source-data-collision":     "persistence:\n  enabled: false\nextraVolumes: [{name: data, emptyDir: {}}]\n",
		"empty-secret-reference":           "configuration: 'secret:'\n",
		"empty-configmap-reference":        "configuration: 'configMap:'\n",
		"invalid-secret-name":              "configuration: 'secret:Bad Name'\n",
		"invalid-configmap-name":           "configuration: 'configMap:bad/name'\n",
		"empty-configuration":              "configuration: ''\n",
		"non-mapping-configuration":        "configuration: '- not-a-mapping'\n",
		"invalid-yaml-configuration":       "configuration: 'flows: ['\n",
		"boolean-configuration":            "configuration: false\n",
		"no-monitoring":                    "configuration:\n  monitoring:\n    enabled: false\n",
		"wrong-probe-port":                 "monitoring:\n  port: 1234\n",
		"wrong-probe-scheme":               "monitoring:\n  scheme: HTTPS\n",
		"missing-direct-tls":               "configuration:\n  http:\n    enabled: true\n",
		"invalid-tls-enabled":              "configuration:\n  http:\n    enabled: true\n    tls:\n      enabled: false\n",
		"proxy-without-trust":              "configuration:\n  http:\n    upstream:\n      mode: reverseProxy\n",
		"ingress-without-controller-peers": "ingress:\n  enabled: true\n  host: access.example.org\nconfiguration: secret:external\nservice:\n  http:\n    enabled: true\n",
		"ingress-with-public-backend":      "ingress:\n  enabled: true\n  host: access.example.org\nconfiguration: secret:external\nservice:\n  http:\n    enabled: true\n    type: LoadBalancer\n",
		"blocking-pdb":                     "podDisruptionBudget:\n  enabled: true\n",
		"mismatched-pod-os":                "nodeSelector:\n  kubernetes.io/os: windows\n",
		"empty-policy-peer":                "networkPolicy:\n  httpPeers: [{}]\n",
		"exposed-monitoring":               "service:\n  ssh:\n    targetPort: 9090\n",
		"wrong-ssh-target":                 "service:\n  ssh:\n    targetPort: 22\n",
		"prometheus-without-policy-peers":  "monitoring:\n  prometheusAnnotations: true\n",
	} {
		t.Run(name, func(t *testing.T) {
			file := filepath.Join(t.TempDir(), "values.yaml")
			require.NoError(t, os.WriteFile(file, []byte(values), 0600))
			output, err := exec.CommandContext(t.Context(), helm, "template", "proof", projectSource(), "-f", file).CombinedOutput()
			require.Error(t, err, "%s", output)
		})
	}
}

func TestProjectChartRejectsIncompatibleOperatingSystemSettings(t *testing.T) {
	helm := testHelm(t)
	cases := map[string]string{
		"unknown-os":            "os: darwin\n",
		"os-selector-conflict":  "os: windows\nnodeSelector:\n  kubernetes.io/os: linux\n",
		"linux-windows-options": "podSecurityContext:\n  windowsOptions:\n    runAsUserName: ContainerUser\n",
		"windows-extended":      "os: windows\nimage:\n  tag: extended-1.2.3\n",
		"windows-hostprocess":   "os: windows\nsecurityContext:\n  windowsOptions:\n    hostProcess: true\n",
	}
	for _, context := range []string{"podSecurityContext", "securityContext"} {
		for _, field := range []string{"runAsUser: 10001", "runAsGroup: 10001", "seccompProfile: {}", "seLinuxOptions: {}", "appArmorProfile: {}"} {
			cases[context+"-"+strings.Split(field, ":")[0]] = "os: windows\n" + context + ":\n  " + field + "\n"
		}
	}
	for _, field := range []string{"fsGroup: 10001", "fsGroupChangePolicy: OnRootMismatch", "sysctls: []", "supplementalGroups: []"} {
		cases["pod-"+strings.Split(field, ":")[0]] = "os: windows\npodSecurityContext:\n  " + field + "\n"
	}
	for _, field := range []string{"capabilities: {}", "readOnlyRootFilesystem: false", "allowPrivilegeEscalation: false", "privileged: false", "procMount: Default"} {
		cases["container-"+strings.Split(field, ":")[0]] = "os: windows\nsecurityContext:\n  " + field + "\n"
	}
	for name, values := range cases {
		t.Run(name, func(t *testing.T) {
			file := filepath.Join(t.TempDir(), "values.yaml")
			require.NoError(t, os.WriteFile(file, []byte(values), 0600))
			output, err := exec.CommandContext(t.Context(), helm, "template", "proof", projectSource(), "-f", file).CombinedOutput()
			require.Error(t, err, "%s", output)
			message := strings.ToLower(string(output))
			require.True(t, strings.Contains(message, "windows") || strings.Contains(message, "os"), "%s", output)
		})
	}
}
