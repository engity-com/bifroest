package configuration

import (
	"testing"

	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

func TestEnvironmentKubernetesAutomountServiceAccountToken(t *testing.T) {
	for _, test := range []struct {
		name    string
		value   string
		present bool
		want    bool
	}{
		{name: "omitted preserves Kubernetes default"},
		{name: "disabled", value: "automountServiceAccountToken: false\n", present: true},
		{name: "enabled", value: "automountServiceAccountToken: true\n", present: true, want: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			var configured Environment
			require.NoError(t, yaml.Unmarshal([]byte("type: kubernetes\n"+test.value), &configured))

			kubernetes, ok := configured.V.(*EnvironmentKubernetes)
			require.True(t, ok)
			require.Equal(t, test.present, !kubernetes.AutomountServiceAccountToken.IsZero())
			if test.present {
				actual, err := kubernetes.AutomountServiceAccountToken.Render(nil)
				require.NoError(t, err)
				require.Equal(t, test.want, actual)
			}

			encoded, err := yaml.Marshal(&configured)
			require.NoError(t, err)
			var restored Environment
			require.NoError(t, yaml.Unmarshal(encoded, &restored))
			require.True(t, configured.IsEqualTo(restored))
		})
	}
}
