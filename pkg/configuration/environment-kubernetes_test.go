package configuration

import (
	"testing"

	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

func TestEnvironmentKubernetesAutomountServiceAccountToken(t *testing.T) {
	for _, test := range []struct {
		name  string
		value string
		want  bool
	}{
		{name: "omitted defaults enabled", want: true},
		{name: "disabled", value: "automountServiceAccountToken: false\n"},
		{name: "enabled", value: "automountServiceAccountToken: true\n", want: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			var configured Environment
			require.NoError(t, yaml.Unmarshal([]byte("type: kubernetes\n"+test.value), &configured))

			kubernetes, ok := configured.V.(*EnvironmentKubernetes)
			require.True(t, ok)
			require.False(t, kubernetes.AutomountServiceAccountToken.IsZero())
			actual, err := kubernetes.AutomountServiceAccountToken.Render(nil)
			require.NoError(t, err)
			require.Equal(t, test.want, actual)

			encoded, err := yaml.Marshal(&configured)
			require.NoError(t, err)
			var restored Environment
			require.NoError(t, yaml.Unmarshal(encoded, &restored))
			require.True(t, configured.IsEqualTo(restored))
		})
	}
}
