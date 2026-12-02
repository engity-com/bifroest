package main

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"

	"github.com/engity-com/bifroest/pkg/configuration"
	"github.com/engity-com/bifroest/pkg/template"
)

func TestRememberBrowserConfigurationHasStrictGroupGatedLogin(t *testing.T) {
	const groupSID = "S-1-5-21-1-2-3-1002"
	for _, scenario := range []string{"key-only", "password-group", "missing-group"} {
		t.Run(scenario, func(t *testing.T) {
			password := scenario != "key-only"
			var text string
			switch scenario {
			case "key-only":
				text = browserConfiguration(`C:\owned`, `alice`, `S-1-5-21-1-2-3-1001`)
			case "password-group":
				text = browserConfigurationWithPassword(`C:\owned`, `alice`, `S-1-5-21-1-2-3-1001`, true, groupSID)
			default:
				text = browserConfigurationWithPassword(`C:\owned`, `alice`, `S-1-5-21-1-2-3-1001`, password)
			}
			var document map[string]any
			require.NoError(t, yaml.Unmarshal([]byte(text), &document))
			flow := document["flows"].([]any)[0].(map[string]any)
			method := flow["authorization"].(map[string]any)["password"].(map[string]any)
			require.Equal(t, password, method["allowed"])
			require.Equal(t, password, method["interactiveAllowed"])
			permission := template.MustNewBool(flow["environment"].(map[string]any)["loginAllowed"].(string))
			for _, member := range []bool{false, true} {
				gids := []string{}
				if member {
					gids = append(gids, groupSID)
				}
				allowed, err := permission.Render(map[string]any{"authorization": map[string]any{"user": map[string]any{"gids": gids}}})
				require.NoError(t, err)
				require.Equal(t, scenario == "key-only" || scenario == "password-group" && member, allowed)
			}
		})
	}
}

func TestBrowserPrivilegeConfiguration(t *testing.T) {
	for _, level := range []string{"default", "standard", "full", "template-standard", "template-full", "template-invalid"} {
		t.Run(level, func(t *testing.T) {
			text, err := browserPrivilegeConfiguration(`C:\owned`, "alice", "S-1-5-21-1-2-3-1001", level)
			require.NoError(t, err)
			var document map[string]any
			require.NoError(t, yaml.Unmarshal([]byte(text), &document))
			flow := document["flows"].([]any)[0].(map[string]any)
			env := flow["environment"].(map[string]any)
			require.Equal(t, "local", env["type"])
			require.Equal(t, "alice", env["name"])
			if level == "default" {
				require.NotContains(t, env, "privilegeLevel", "must exercise the actual omitted-property default")
			} else if !strings.HasPrefix(level, "template-") {
				require.Equal(t, level, env["privilegeLevel"])
			}
			var policy struct {
				PrivilegeLevel configuration.PrivilegeLevelTemplate `yaml:"privilegeLevel"`
			}
			encoded, err := yaml.Marshal(env)
			require.NoError(t, err)
			require.NoError(t, yaml.Unmarshal(encoded, &policy))
			context := map[string]any{"authorization": map[string]any{"user": map[string]string{"uid": "S-1-5-21-1-2-3-1001"}}}
			rendered, err := policy.PrivilegeLevel.Render(context)
			if level == "template-invalid" {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
				require.Equal(t, level == "full" || level == "template-full", rendered == configuration.PrivilegeLevelFull)
			}
			if strings.HasPrefix(level, "template-") {
				require.Contains(t, policy.PrivilegeLevel.String(), ".authorization.user.uid")
				_, err := policy.PrivilegeLevel.Render(map[string]any{"authorization": map[string]any{"user": map[string]string{"uid": "unrelated-user"}}})
				require.Error(t, err, "a missing or wrong authorization context must not pass the template control")
			}
		})
	}
	for _, level := range []string{"", "true", "false", "full\ninjected: true"} {
		_, err := browserPrivilegeConfiguration(`C:\owned`, "alice", "S-1-5-21-1-2-3-1001", level)
		require.Error(t, err)
	}
}
