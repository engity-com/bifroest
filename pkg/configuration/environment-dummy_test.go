package configuration

import (
	"testing"

	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

func TestEnvironmentDummyLoginAllowedConfiguration(t *testing.T) {
	for _, tc := range []struct {
		name, source string
		allowed      bool
	}{
		{"default", "type: dummy\n", true},
		{"allow", "type: dummy\nloginAllowed: true\n", true},
		{"deny", "type: dummy\nloginAllowed: false\n", false},
		{"empty policy", "type: dummy\nloginAllowed: ''\n", false},
		{"template allows", "type: dummy\nloginAllowed: '{{ eq .principal \"alice\" }}'\n", true},
		{"template denies", "type: dummy\nloginAllowed: '{{ eq .principal \"bob\" }}'\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var configured Environment
			require.NoError(t, yaml.Unmarshal([]byte(tc.source), &configured))
			dummy, ok := configured.V.(*EnvironmentDummy)
			require.True(t, ok)
			allowed, err := dummy.LoginAllowed.Render(map[string]any{"principal": "alice"})
			require.NoError(t, err)
			require.Equal(t, tc.allowed, allowed)
			encoded, err := yaml.Marshal(configured)
			require.NoError(t, err)
			var restored Environment
			require.NoError(t, yaml.Unmarshal(encoded, &restored))
			require.True(t, configured.IsEqualTo(restored))
		})
	}

	var allow, deny Environment
	require.NoError(t, yaml.Unmarshal([]byte("type: dummy\n"), &allow))
	require.NoError(t, yaml.Unmarshal([]byte("type: dummy\nloginAllowed: false\n"), &deny))
	require.False(t, allow.IsEqualTo(deny))
	require.False(t, allow.V.IsEqualTo((*EnvironmentDummy)(nil)))
	require.Error(t, yaml.Unmarshal([]byte("type: dummy\nloginAllowed: '{{'\n"), &deny))
}
