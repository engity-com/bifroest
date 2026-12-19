package configuration

import (
	"testing"

	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"

	"github.com/engity-com/bifroest/pkg/template"
)

func TestTypedConfigurationYAMLIncludesTypesForValuesAndPointers(t *testing.T) {
	authorization := Authorization{V: &AuthorizationSimple{}}
	environment := Environment{V: &EnvironmentDummy{}}
	for _, test := range []struct {
		name     string
		value    any
		typeName string
	}{
		{"authorization-value", authorization, "simple"},
		{"authorization-pointer", &authorization, "simple"},
		{"environment-value", environment, "dummy"},
		{"environment-pointer", &environment, "dummy"},
	} {
		t.Run(test.name, func(t *testing.T) {
			encoded, err := yaml.Marshal(test.value)
			require.NoError(t, err)
			var properties map[string]any
			require.NoError(t, yaml.Unmarshal(encoded, &properties))
			require.Equal(t, test.typeName, properties["type"])
			require.NotContains(t, properties, "v")
		})
	}
}

func TestFlowYAMLRoundTripPreservesTypedFieldsAndMappings(t *testing.T) {
	var original Flow
	require.NoError(t, yaml.Unmarshal([]byte(`name: test
authorization:
  type: simple
  principal: '{{ .authorization.entry.name }}'
  entries:
    - name: alice
      password: plain:example
environment:
  type: ssh
  address: target.example.org:22
  user: alice
  acceptAllHostKeys: true
  variables:
    EXAMPLE: value
`), &original))
	for _, value := range []any{original, &original} {
		encoded, err := yaml.Marshal(value)
		require.NoError(t, err)
		var restored Flow
		require.NoError(t, yaml.Unmarshal(encoded, &restored), string(encoded))
		require.True(t, original.IsEqualTo(restored))
		require.True(t, restored.Authorization.Principal.IsEqualTo(template.MustNewString("{{ .authorization.entry.name }}")))
		require.Len(t, restored.Environment.Variables, 1)
	}
}

func TestForcedCommandClientEnvironmentYAML(t *testing.T) {
	t.Run("simple", func(t *testing.T) {
		testForcedCommandClientEnvironmentYAML(t, "type: simple\nentries: [{name: alice, password: 'plain:example'}]\n")
	})
	t.Run("unsupported authorization", func(t *testing.T) {
		var auth Authorization
		require.ErrorContains(t, yaml.Unmarshal([]byte("type: none\nforcedCommandClientVariableAllowed: false\n"), &auth), "forcedCommandClientVariableAllowed")
	})
}

func testForcedCommandClientEnvironmentYAML(t *testing.T, base string) {
	t.Helper()
	policy := func(auth Authorization) ClientVariablePolicy {
		return auth.V.(interface {
			ForcedCommandClientVariablePolicy() ClientVariablePolicy
		}).ForcedCommandClientVariablePolicy()
	}
	var defaults Authorization
	require.NoError(t, yaml.Unmarshal([]byte(base), &defaults))
	require.True(t, policy(defaults).IsZero())
	for _, source := range []string{"null", "false", "true", "''", `'{{ eq .name "LANG" }}'`} {
		t.Run(source, func(t *testing.T) {
			var original, restored Authorization
			require.NoError(t, yaml.Unmarshal([]byte(base+"forcedCommandClientVariableAllowed: "+source), &original))
			require.Equal(t, source == "null", policy(original).IsZero())
			require.Equal(t, source == "null", defaults.IsEqualTo(original))
			encoded, err := yaml.Marshal(original)
			require.NoError(t, err)
			require.NoError(t, yaml.Unmarshal(encoded, &restored))
			require.True(t, original.IsEqualTo(restored))
		})
	}
	var invalid Authorization
	require.Error(t, yaml.Unmarshal([]byte(base+"forcedCommandClientVariableAllowed: [TERM]"), &invalid))
}

func TestClientVariableAllowedYAML(t *testing.T) {
	const base = "type: ssh\naddress: target.example.org:22\nuser: alice\nacceptAllHostKeys: true\n"
	var defaults Environment
	require.NoError(t, yaml.Unmarshal([]byte(base), &defaults))
	require.True(t, defaults.ClientVariableAllowed.IsZero())
	for _, source := range []string{"null", "false", "true", "''", `'{{ and (eq .name "LANG") (eq .value "C") }}'`} {
		t.Run(source, func(t *testing.T) {
			var original, restored Environment
			require.NoError(t, yaml.Unmarshal([]byte(base+"clientVariableAllowed: "+source), &original))
			require.Equal(t, source == "null", original.ClientVariableAllowed.IsZero())
			require.Equal(t, source == "null", defaults.IsEqualTo(original))
			encoded, err := yaml.Marshal(original)
			require.NoError(t, err)
			require.NoError(t, yaml.Unmarshal(encoded, &restored))
			require.True(t, original.IsEqualTo(restored))
		})
	}
	var invalid Environment
	require.Error(t, yaml.Unmarshal([]byte(base+"clientVariableAllowed: [LANG]"), &invalid))
	require.Error(t, yaml.Unmarshal([]byte(base+"clientVariableAllowed: '{{'"), &invalid))
	require.ErrorContains(t, yaml.Unmarshal([]byte("type: dummy\nclientVariableAllowed: false"), &invalid), "clientVariableAllowed")
}
