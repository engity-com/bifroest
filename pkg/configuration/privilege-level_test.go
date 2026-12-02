package configuration

import (
	"testing"

	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

func TestPrivilegeLevel(t *testing.T) {
	var zero PrivilegeLevel
	require.Equal(t, PrivilegeLevelStandard, zero)
	require.Equal(t, "standard", zero.String())
	require.NoError(t, zero.Validate())
	require.False(t, zero.IsZero())
	require.True(t, zero.IsEqualTo(PrivilegeLevelStandard))
	require.True(t, zero.IsEqualTo(&zero))
	require.False(t, zero.IsEqualTo(PrivilegeLevelFull))
	require.False(t, zero.IsEqualTo((*PrivilegeLevel)(nil)))
	require.False(t, zero.IsEqualTo(nil))
	require.False(t, zero.IsEqualTo("standard"))

	invalid := PrivilegeLevel(255)
	require.Error(t, invalid.Validate())
	require.Equal(t, "illegal-privilege-level-255", invalid.String())
	_, err := invalid.MarshalText()
	require.Error(t, err)
}

func TestPrivilegeLevelYAML(t *testing.T) {
	for _, value := range []PrivilegeLevel{PrivilegeLevelStandard, PrivilegeLevelFull} {
		t.Run(value.String(), func(t *testing.T) {
			var decoded PrivilegeLevel
			require.NoError(t, yaml.Unmarshal([]byte(value.String()), &decoded))
			require.Equal(t, value, decoded)
			encoded, err := yaml.Marshal(value)
			require.NoError(t, err)
			require.Equal(t, value.String()+"\n", string(encoded))
			text, err := value.MarshalText()
			require.NoError(t, err)
			require.NoError(t, decoded.UnmarshalText(text))
			require.Equal(t, value, decoded)
		})
	}
	for _, value := range []string{`""`, "true", "false", "0", "1", "255", "Full", "elevated", "restricted", "[]", "{}", `" standard "`, `"{{ .authorization.admin }}"`} {
		t.Run("reject "+value, func(t *testing.T) {
			decoded := PrivilegeLevelStandard
			require.ErrorContains(t, yaml.Unmarshal([]byte(value), &decoded), "privilege level must be standard or full")
			require.Equal(t, PrivilegeLevelStandard, decoded, "invalid input must not select full rights")
		})
	}
}
