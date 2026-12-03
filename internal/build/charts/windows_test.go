package charts

import (
	"bytes"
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

func TestProjectChartOperatingSystemDefaults(t *testing.T) {
	helm := testHelm(t)
	for _, target := range []struct {
		os, config, data, tmp, hostKey, sessions string
	}{
		{"linux", "/etc/engity/bifroest", "/var/lib/engity/bifroest", "/tmp", "/var/lib/engity/bifroest/ssh/host", "/var/lib/engity/bifroest/sessions"},
		{"windows", `C:\bifroest\config`, `C:\ProgramData\Engity\Bifroest`, `C:\bifroest\tmp`, `C:\ProgramData\Engity\Bifroest\ssh\host`, `C:\ProgramData\Engity\Bifroest\sessions`},
	} {
		t.Run(target.os, func(t *testing.T) {
			output, err := exec.CommandContext(t.Context(), helm, "lint", "--strict", projectSource(), "--set", "os="+target.os).CombinedOutput()
			require.NoError(t, err, "%s", output)
			objects := renderProject(t, helm, "os: "+target.os+"\n")
			state := projectObject[*appsv1.StatefulSet](t, objects)
			pod := state.Spec.Template.Spec
			require.Equal(t, corev1.OSName(target.os), pod.OS.Name)
			require.Equal(t, target.os, pod.NodeSelector[corev1.LabelOSStable])
			require.False(t, *pod.AutomountServiceAccountToken)
			require.True(t, *pod.SecurityContext.RunAsNonRoot)
			require.Len(t, pod.Containers, 1)
			require.Empty(t, pod.InitContainers, "platform support must not require privileged preparation")
			container := pod.Containers[0]
			separator := "/"
			if target.os == "windows" {
				separator = `\`
				require.Equal(t, "amd64", pod.NodeSelector[corev1.LabelArchStable])
				require.Equal(t, "10.0.20348", pod.NodeSelector["node.kubernetes.io/windows-build"])
				require.Nil(t, pod.SecurityContext.RunAsUser)
				require.Nil(t, pod.SecurityContext.RunAsGroup)
				require.Nil(t, pod.SecurityContext.FSGroup)
				require.Nil(t, pod.SecurityContext.FSGroupChangePolicy)
				require.Nil(t, pod.SecurityContext.SeccompProfile)
				require.Nil(t, pod.SecurityContext.SELinuxOptions)
				require.Empty(t, pod.SecurityContext.SupplementalGroups)
				require.Equal(t, "ContainerUser", *pod.SecurityContext.WindowsOptions.RunAsUserName)
				require.False(t, *pod.SecurityContext.WindowsOptions.HostProcess)
				require.Equal(t, &corev1.SecurityContext{}, container.SecurityContext)
				require.Equal(t, []corev1.EnvVar{{Name: "TEMP", Value: target.tmp}, {Name: "TMP", Value: target.tmp}}, container.Env)
			} else {
				require.EqualValues(t, 10001, *pod.SecurityContext.RunAsUser)
				require.EqualValues(t, 10001, *pod.SecurityContext.RunAsGroup)
				require.EqualValues(t, 10001, *pod.SecurityContext.FSGroup)
				require.Equal(t, corev1.SeccompProfileTypeRuntimeDefault, pod.SecurityContext.SeccompProfile.Type)
				require.Nil(t, pod.SecurityContext.WindowsOptions)
				require.True(t, *container.SecurityContext.ReadOnlyRootFilesystem)
				require.False(t, *container.SecurityContext.AllowPrivilegeEscalation)
				require.Equal(t, []corev1.Capability{"ALL"}, container.SecurityContext.Capabilities.Drop)
				require.Empty(t, container.Env)
			}
			require.Contains(t, container.Args, "--configuration="+target.config+separator+"configuration.yaml")
			require.Contains(t, container.Args, "--watch=preserve")
			require.Equal(t, []corev1.VolumeMount{
				{Name: "configuration", MountPath: target.config, ReadOnly: true},
				{Name: "data", MountPath: target.data},
				{Name: "tmp", MountPath: target.tmp},
			}, container.VolumeMounts)
			require.NotNil(t, pod.Volumes[0].Secret)
			require.NotNil(t, pod.Volumes[1].EmptyDir)
			require.Len(t, state.Spec.VolumeClaimTemplates, 1)
			require.Equal(t, appsv1.RetainPersistentVolumeClaimRetentionPolicyType, state.Spec.PersistentVolumeClaimRetentionPolicy.WhenDeleted)
			require.Equal(t, "/ready", container.StartupProbe.HTTPGet.Path)
			require.Equal(t, "/ready", container.ReadinessProbe.HTTPGet.Path)
			require.Equal(t, "/status", container.LivenessProbe.HTTPGet.Path)
			require.NotEmpty(t, projectObject[*networkingv1.NetworkPolicy](t, objects).Spec.Ingress)
			raw := projectConfiguration(t, objects)
			var parsed configuration.Configuration
			require.NoError(t, parsed.LoadFromYaml(bytes.NewReader(raw), ""))
			require.Equal(t, target.sessions, parsed.Session.V.(*configuration.SessionFs).Storage)
			require.Contains(t, string(raw), target.hostKey)
			require.Empty(t, parsed.Flows[0].Authorization.V.(*configuration.AuthorizationSimple).Entries)
			if target.os == "windows" {
				require.NotContains(t, string(raw), "/var/")
				require.NotContains(t, string(raw), "/etc/")
			}
		})
	}
}

func TestProjectChartWindowsOverridesAndConfigurationSources(t *testing.T) {
	helm := testHelm(t)
	t.Run("overrides", func(t *testing.T) {
		objects := renderProject(t, helm, `
os: windows
image:
  repository: example.org/custom-gateway
  tag: custom-windows
nodeSelector:
  kubernetes.io/os: windows
  node.kubernetes.io/windows-build: "10.0.26100"
  pool: gateway
tolerations:
  - key: os
    operator: Equal
    value: windows
    effect: NoSchedule
podSecurityContext:
  windowsOptions:
    runAsUserName: CustomContainerUser
env:
  - name: TEMP
    value: 'C:\custom-tmp'
  - name: EXTRA
    value: literal
configuration:
  ssh:
    keys:
      hostKeys: ['C:\custom-data\host']
  session:
    storage: 'C:\custom-data\sessions'
extraVolumes:
  - name: credentials
    secret:
      secretName: gateway-credentials
extraVolumeMounts:
  - name: credentials
    mountPath: 'C:\gateway-credentials'
    readOnly: true
`)
		state := projectObject[*appsv1.StatefulSet](t, objects)
		pod := state.Spec.Template.Spec
		require.Equal(t, "CustomContainerUser", *pod.SecurityContext.WindowsOptions.RunAsUserName)
		require.False(t, *pod.SecurityContext.WindowsOptions.HostProcess)
		require.True(t, *pod.SecurityContext.RunAsNonRoot)
		require.Equal(t, "10.0.26100", pod.NodeSelector["node.kubernetes.io/windows-build"])
		require.Equal(t, "gateway", pod.NodeSelector["pool"])
		require.Len(t, pod.Tolerations, 1)
		container := pod.Containers[0]
		require.Equal(t, []corev1.EnvVar{
			{Name: "TMP", Value: `C:\bifroest\tmp`},
			{Name: "TEMP", Value: `C:\custom-tmp`},
			{Name: "EXTRA", Value: "literal"},
		}, container.Env)
		require.Equal(t, `C:\gateway-credentials`, container.VolumeMounts[3].MountPath)
		raw := projectConfiguration(t, objects)
		require.Contains(t, string(raw), `C:\custom-data\host`)
		require.Contains(t, string(raw), `C:\custom-data\sessions`)
	})
	t.Run("literal-configuration-and-watch", func(t *testing.T) {
		content := "# literal YAML, not a Helm template\nstartMessage: '{{ .session.id }}'\n" + string(projectConfiguration(t, renderProject(t, helm, "os: windows\n")))
		values, err := yaml.Marshal(map[string]any{"os": "windows", "configuration": content, "watch": "off"})
		require.NoError(t, err)
		objects := renderProject(t, helm, string(values))
		require.Equal(t, content, string(projectConfiguration(t, objects)))
		container := projectObject[*appsv1.StatefulSet](t, objects).Spec.Template.Spec.Containers[0]
		require.Len(t, container.Args, 2)
		require.Contains(t, projectObject[*appsv1.StatefulSet](t, objects).Spec.Template.Annotations, "checksum/configuration")
	})
	for _, source := range []string{"secret", "configMap"} {
		t.Run(source, func(t *testing.T) {
			objects := renderProject(t, helm, "os: windows\nconfiguration: "+source+":existing\n")
			state := projectObject[*appsv1.StatefulSet](t, objects)
			if source == "secret" {
				require.Equal(t, "existing", state.Spec.Template.Spec.Volumes[0].Secret.SecretName)
			} else {
				require.Equal(t, "existing", state.Spec.Template.Spec.Volumes[0].ConfigMap.Name)
			}
			for _, object := range objects {
				_, secret := object.(*corev1.Secret)
				require.False(t, secret, "external configuration must not create another configuration Secret")
			}
		})
	}
	t.Run("configuration-reload-does-not-roll-pods", func(t *testing.T) {
		before := renderProject(t, helm, "os: windows\n")
		after := renderProject(t, helm, "os: windows\nconfiguration:\n  startMessage: changed\n")
		require.Equal(t, projectObject[*appsv1.StatefulSet](t, before).Spec.Template, projectObject[*appsv1.StatefulSet](t, after).Spec.Template)
		require.NotEqual(t, projectConfiguration(t, before), projectConfiguration(t, after))
	})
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
