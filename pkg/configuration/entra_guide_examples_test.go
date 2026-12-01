package configuration

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func entraGuideConfiguration(t *testing.T, protocol string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "contrib", "examples", "entra-id-"+protocol, "configuration.yaml"))
	require.NoError(t, err)
	return string(raw)
}

func TestEntraGuideConfigurations(t *testing.T) {
	for _, protocol := range []string{"oidc", "saml"} {
		t.Run(protocol, func(t *testing.T) {
			var conf Configuration
			require.NoError(t, conf.LoadFromYaml(strings.NewReader(entraGuideConfiguration(t, protocol)), filepath.Join("example", "configuration.yaml")))
			require.Len(t, conf.Flows, 1)
			flow := conf.Flows[0]
			require.Equal(t, FlowName("entra"), flow.Name)
			require.Equal(t, "Entra", flow.DiscoverAsSlug)
			require.True(t, flow.Requirement.MatchesHttp("", "127.0.0.1", "Entra"))
			require.False(t, flow.Requirement.MatchesHttp("", "127.0.0.1", "Other"))
			require.NotNil(t, flow.Http.RequestUser)
			require.False(t, *flow.Http.RequestUser)
			require.Equal(t, "127.0.0.1:2222", conf.Ssh.Addresses[0].String())
			require.Equal(t, "127.0.0.1:8443", conf.Http.Addresses[0].String())
			require.Equal(t, HttpDomains{"127.0.0.1"}, conf.Http.Domains)
			require.True(t, conf.Http.Tls.Dummy)
			require.Empty(t, conf.Http.Tls.Certificates)
			require.False(t, conf.Http.Tls.Acme.IsEnabled())
			require.False(t, conf.Http.IsLoopbackHttp())
			require.Equal(t, RememberMeForbidden.String(), flow.Authorization.RememberMePolicy().String())
			env, ok := flow.Environment.V.(*EnvironmentDummy)
			require.True(t, ok)
			banner, err := env.Banner.Render(nil)
			require.NoError(t, err)
			require.Equal(t, strings.ToUpper(protocol)+" login successful.\n", banner)

			switch protocol {
			case "oidc":
				auth := flow.Authorization.V.(*AuthorizationOidcAuthorizationCode)
				require.Equal(t, "https://login.microsoftonline.com/YOUR_TENANT_ID/v2.0", auth.Issuer.String())
				require.Equal(t, "YOUR_CLIENT_ID", auth.ClientId.String())
				require.Equal(t, "YOUR_CLIENT_SECRET", auth.ClientSecret.String())
				require.Equal(t, "https://127.0.0.1:8443/login/callback", auth.RedirectURL())
				require.False(t, auth.AllowLoopbackHttp)
				scopes, err := auth.Scopes.Render(nil)
				require.NoError(t, err)
				require.Equal(t, []string{"openid", "profile", "offline_access"}, scopes)
				require.True(t, auth.RetrieveIdToken)
				require.False(t, auth.RetrieveUserInfo)
				require.Equal(t, "proactive", auth.RefreshToken.Mode)
				require.Equal(t, "lostAccess", auth.ForceDisposeSessionOn)
			case "saml":
				auth := flow.Authorization.V.(*AuthorizationSaml)
				require.Equal(t, "https://127.0.0.1:8443/login/saml/entra/acs", auth.ACSURL())
				require.Equal(t, "https://127.0.0.1:8443/login/saml/entra/metadata", auth.MetadataURL())
				require.Equal(t, "https://127.0.0.1:8443/saml/entra", auth.EffectiveEntityID())
				require.Empty(t, auth.EntityID)
				require.Nil(t, auth.IDP)
				require.Equal(t, "./Bifröst SAML demo.xml", auth.IDPFile)
				require.Equal(t, filepath.Join("example", "Bifröst SAML demo.xml"), auth.ResolveFile(auth.IDPFile))
				require.Equal(t, "SubjectId", auth.Subject.Attribute)
				require.Empty(t, auth.Attributes.Groups, "app roles must not masquerade as directory groups")
				require.Equal(t, 8*time.Hour, auth.MaxAuthenticationAge.Native())
				require.Empty(t, auth.SigningCertificateFile)
				require.Empty(t, auth.SigningKeyFile)
			}
		})
	}
}

func TestEntraGuideExactAppRoleAccess(t *testing.T) {
	for _, protocol := range []string{"oidc", "saml"} {
		t.Run(protocol, func(t *testing.T) {
			var conf Configuration
			require.NoError(t, conf.LoadFromYaml(strings.NewReader(entraGuideConfiguration(t, protocol)), "configuration.yaml"))
			policy := conf.Flows[0].Environment.V.(*EnvironmentDummy).LoginAllowed
			for _, tc := range []struct {
				name    string
				roles   []string
				allowed bool
			}{
				{"login-role", []string{"Bifroest.Login"}, true},
				{"extra-roles", []string{"Bifroest.TestOnly", "Other", "Bifroest.Login"}, true},
				{"test-only", []string{"Bifroest.TestOnly"}, false},
				{"other-role", []string{"Other"}, false},
				{"prefix-is-not-a-role", []string{"Bifroest.Login.Admin"}, false},
				{"case-sensitive", []string{"bifroest.login"}, false},
				{"display-name-is-not-a-value", []string{"Bifröst login"}, false},
				{"whitespace-is-not-ignored", []string{" Bifroest.Login "}, false},
				{"empty-list", []string{}, false},
				{"null", nil, false},
			} {
				t.Run(tc.name, func(t *testing.T) {
					var authorization map[string]any
					if protocol == "oidc" {
						// JSON ID-token claims contain []any, not []string.
						var roles any
						if tc.roles != nil {
							values := make([]any, len(tc.roles))
							for i, role := range tc.roles {
								values[i] = role
							}
							roles = values
						}
						authorization = map[string]any{"idToken": map[string]any{"roles": roles}}
					} else {
						authorization = map[string]any{"attributes": map[string][]string{"Roles": tc.roles}}
					}
					allowed, err := policy.Render(map[string]any{"authorization": authorization})
					require.NoError(t, err)
					require.Equal(t, tc.allowed, allowed)
				})
			}
			t.Run("missing-and-unrelated-claims", func(t *testing.T) {
				for _, field := range []string{"", "groups", "Roles", "roles", "urn:example:Roles"} {
					authorization := map[string]any{}
					if protocol == "oidc" {
						if field == "roles" {
							continue
						}
						authorization["idToken"] = map[string]any{field: []any{"Bifroest.Login"}}
					} else {
						if field == "Roles" {
							continue
						}
						authorization["attributes"] = map[string][]string{field: {"Bifroest.Login"}}
					}
					allowed, err := policy.Render(map[string]any{"authorization": authorization})
					require.NoError(t, err)
					require.False(t, allowed, field)
				}
			})
			if protocol == "oidc" {
				t.Run("malformed-roles-fail-closed", func(t *testing.T) {
					for _, roles := range []any{"Bifroest.Login", true, 1, map[string]any{"Bifroest.Login": true}} {
						allowed, err := policy.Render(map[string]any{
							"authorization": map[string]any{"idToken": map[string]any{"roles": roles}},
						})
						require.Error(t, err)
						require.False(t, allowed)
					}
				})
			}
		})
	}
}

func TestEntraGuideCommentedACMEAlternatives(t *testing.T) {
	for _, protocol := range []string{"oidc", "saml"} {
		t.Run(protocol, func(t *testing.T) {
			source := entraGuideConfiguration(t, protocol)
			require.Contains(t, source, "    dummy: true\n")
			require.Contains(t, source, "    # acme:\n")
			source = strings.Replace(source, "    dummy: true\n", "", 1)
			source = strings.Replace(source, "    # acme:\n", "    acme:\n", 1)
			source = strings.ReplaceAll(source, "    #   ", "      ")
			source = strings.Replace(source, `addresses: ["127.0.0.1:8443"]`, `addresses: [":443"]`, 1)
			source = strings.Replace(source, "domains: [127.0.0.1]", "domains: [gateway.example.org]", 1)
			var conf Configuration
			require.NoError(t, conf.LoadFromYaml(strings.NewReader(source), "configuration.yaml"))
			require.False(t, conf.Http.Tls.Dummy)
			require.True(t, conf.Http.Tls.Acme.IsEnabled())
			require.True(t, conf.Http.Tls.Acme.AcceptTerms)
			require.Equal(t, "admin@example.org", conf.Http.Tls.Acme.Email)
			require.Equal(t, "./state/acme", conf.Http.Tls.Acme.Storage)
			if protocol == "oidc" {
				auth := conf.Flows[0].Authorization.V.(*AuthorizationOidcAuthorizationCode)
				require.Equal(t, "https://gateway.example.org/login/callback", auth.RedirectURL())
			} else {
				auth := conf.Flows[0].Authorization.V.(*AuthorizationSaml)
				require.Equal(t, "https://gateway.example.org/login/saml/entra/acs", auth.ACSURL())
				require.Equal(t, "https://gateway.example.org/saml/entra", auth.EffectiveEntityID())
			}
		})
	}
}
