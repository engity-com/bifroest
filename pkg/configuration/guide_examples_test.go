package configuration

import (
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

func TestGuideConfigurations(t *testing.T) {
	publicKey, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	sshKey, err := ssh.NewPublicKey(publicKey)
	require.NoError(t, err)
	keyFile := filepath.Join(t.TempDir(), "gateway-clients.pub")
	require.NoError(t, os.WriteFile(keyFile, ssh.MarshalAuthorizedKey(sshKey), 0600))
	hostsFile := filepath.Join(t.TempDir(), "target_known_hosts")
	require.NoError(t, os.WriteFile(hostsFile, []byte(knownhosts.Line([]string{"target.example.org"}, sshKey)+"\n"), 0600))

	for _, name := range []string{"ssh-gateway", "oidc/index", "oidc/keycloak-oidc-ssh", "saml/index", "recording", "management", "evidence", "keys"} {
		t.Run(name, func(t *testing.T) {
			markdown, err := os.ReadFile(filepath.Join("..", "..", "docs", "guides", name+".md"))
			require.NoError(t, err)
			var yamlExample string
			if name == "oidc/keycloak-oidc-ssh" {
				yamlExample = keycloakGuideConfiguration(t)
			} else {
				yamlExample = firstGuideYAML(t, string(markdown))
			}
			yamlExample = strings.ReplaceAll(yamlExample, "/etc/engity/bifroest/management_authorized_keys", keyFile)
			yamlExample = strings.ReplaceAll(yamlExample, "/etc/engity/bifroest/evidence-recipient.pub", keyFile)
			if name == "ssh-gateway" || name == "keys" {
				require.Contains(t, yamlExample, "/etc/engity/bifroest/gateway-clients.pub")
				yamlExample = strings.ReplaceAll(yamlExample, "/etc/engity/bifroest/gateway-clients.pub", keyFile)
				yamlExample = strings.ReplaceAll(yamlExample, "/etc/engity/bifroest/target_known_hosts", hostsFile)
			}
			if name == "oidc/index" {
				require.Contains(t, yamlExample, "offline_access")
			}
			var conf Configuration
			require.NoError(t, conf.LoadFromYaml(strings.NewReader(yamlExample), name+".md"))
		})
	}
}

func TestKeycloakGuideGroupAccess(t *testing.T) {
	var conf Configuration
	require.NoError(t, conf.LoadFromYaml(strings.NewReader(keycloakGuideConfiguration(t)), "keycloak-oidc-ssh.md"))
	require.Len(t, conf.Flows, 1)
	auth, ok := conf.Flows[0].Authorization.V.(*AuthorizationOidcAuthorizationCode)
	require.True(t, ok)
	require.Equal(t, "bifroest-ssh", auth.ClientId.String())
	require.Equal(t, "http://localhost:8081/login/callback", auth.RedirectURL())
	require.True(t, auth.AllowLoopbackHttp)
	require.True(t, conf.Http.IsLoopbackHttp())
	scopes, err := auth.Scopes.Render(nil)
	require.NoError(t, err)
	require.Equal(t, []string{"openid", "profile", "email"}, scopes)
	require.True(t, auth.RetrieveIdToken)
	require.Equal(t, RememberMeForbidden.String(), conf.Flows[0].Authorization.RememberMe.String())
	require.Equal(t, "proactive", auth.RefreshToken.Mode)
	require.Equal(t, "lostAccess", auth.ForceDisposeSessionOn)
	env, ok := conf.Flows[0].Environment.V.(*EnvironmentDummy)
	require.True(t, ok)

	for _, tc := range []struct {
		name    string
		claims  map[string]any
		allowed bool
		wantErr bool
	}{
		{"allowed-group", map[string]any{"groups": []any{"/bifroest-ssh"}}, true, false},
		{"multiple-groups", map[string]any{"groups": []any{"/other", "/bifroest-ssh"}}, true, false},
		{"different-group", map[string]any{"groups": []any{"/other"}}, false, false},
		{"same-name-under-another-parent", map[string]any{"groups": []any{"/another-team/bifroest-ssh"}}, false, false},
		{"child-group", map[string]any{"groups": []any{"/bifroest-ssh/child"}}, false, false},
		{"missing-leading-slash", map[string]any{"groups": []any{"bifroest-ssh"}}, false, false},
		{"empty-groups", map[string]any{"groups": []any{}}, false, false},
		{"null-claim", map[string]any{"groups": nil}, false, false},
		{"missing-claim", map[string]any{}, false, true},
		{"string-instead-of-array", map[string]any{"groups": "/bifroest-ssh"}, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			allowed, err := env.LoginAllowed.Render(map[string]any{
				"authorization": map[string]any{"idToken": tc.claims},
			})
			if tc.wantErr {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
			}
			require.Equal(t, tc.allowed, allowed)
		})
	}
}

func keycloakGuideConfiguration(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "contrib", "examples", "keycloak", "configuration.yaml"))
	require.NoError(t, err)
	return string(raw)
}

func TestSamlGuideConfigurationAndExactGroups(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "docs", "guides", "saml", "index.md"))
	require.NoError(t, err)
	var conf Configuration
	require.NoError(t, conf.LoadFromYaml(strings.NewReader(firstGuideYAML(t, string(raw))), filepath.Join("example", "configuration.yaml")))
	require.Len(t, conf.Flows, 1)
	flow := conf.Flows[0]
	require.Equal(t, FlowName("saml-shell"), flow.Name)
	require.Equal(t, "Shell", flow.DiscoverAsSlug)
	require.True(t, flow.Requirement.MatchesHttp("", "gateway.example.org", "Shell"))
	auth := flow.Authorization.V.(*AuthorizationSaml)
	require.Equal(t, "https://gateway.example.org/login/saml/saml-shell/acs", auth.ACSURL())
	require.Equal(t, "https://gateway.example.org/saml/saml-shell", auth.EffectiveEntityID())
	require.Empty(t, auth.EntityID)
	require.Nil(t, auth.IDP)
	require.Equal(t, "./idp-metadata.xml", auth.IDPFile)
	require.Equal(t, filepath.Join("example", "idp-metadata.xml"), auth.ResolveFile(auth.IDPFile))
	require.Equal(t, "Groups", auth.Attributes.Groups)
	require.Equal(t, 8*time.Hour, auth.MaxAuthenticationAge.Native())
	require.Equal(t, RememberMeForbidden, flow.Authorization.RememberMePolicy())
	tls, err := conf.Http.Tls.ServerDefinition()
	require.NoError(t, err)
	require.True(t, tls.Acme.IsEnabled())
	require.True(t, tls.Acme.AcceptTerms)
	require.False(t, tls.Dummy)
	env := flow.Environment.V.(*EnvironmentDocker)
	require.Equal(t, "alpine", env.Image.String())
	require.Equal(t, "1000:1000", env.User.String())
	for _, tc := range []struct {
		groups  []string
		allowed bool
	}{
		{[]string{"bifroest-ssh"}, true},
		{[]string{"another", "bifroest-ssh"}, true},
		{[]string{}, false},
		{[]string{"another"}, false},
		{[]string{"bifroest-ssh-admin"}, false},
		{[]string{"/bifroest-ssh"}, false},
	} {
		allowed, err := env.LoginAllowed.Render(map[string]any{"authorization": map[string]any{"groups": tc.groups}})
		require.NoError(t, err)
		require.Equal(t, tc.allowed, allowed)
	}
}

func TestGoogleSamlGuideConfigurationAndExactGroups(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "contrib", "examples", "google-workspace-saml", "configuration.yaml"))
	require.NoError(t, err)
	var conf Configuration
	require.NoError(t, conf.LoadFromYaml(strings.NewReader(string(raw)), "configuration.yaml"))
	require.Len(t, conf.Flows, 1)
	require.Equal(t, FlowName("google"), conf.Flows[0].Name)
	require.Equal(t, "Google", conf.Flows[0].DiscoverAsSlug)
	require.True(t, conf.Flows[0].Requirement.MatchesHttp("", "127.0.0.1", "Google"))
	require.False(t, conf.Flows[0].Requirement.MatchesHttp("", "127.0.0.1", "Workspace"))
	require.Equal(t, "127.0.0.1:2222", conf.Ssh.Addresses[0].String())
	require.Equal(t, "127.0.0.1:8443", conf.Http.Addresses[0].String())
	require.Equal(t, HttpDomains{"127.0.0.1"}, conf.Http.Domains)
	require.True(t, conf.Http.Tls.Dummy)
	require.Empty(t, conf.Http.Tls.Certificates)
	require.False(t, conf.Http.Tls.Acme.IsEnabled())
	require.False(t, conf.Http.IsLoopbackHttp(), "this is loopback HTTPS, not the plain-HTTP development exception")
	settings := conf.Flows[0].Authorization.V.(*AuthorizationSaml)
	require.Equal(t, "https://127.0.0.1:8443/login/saml/google/acs", settings.ACSURL())
	require.Equal(t, "https://127.0.0.1:8443/login/saml/google/metadata", settings.MetadataURL())
	require.Equal(t, "https://127.0.0.1:8443/saml/google", settings.EffectiveEntityID())
	require.Empty(t, settings.EntityID)
	require.Nil(t, settings.IDP)
	require.Equal(t, "./GoogleIDPMetadata.xml", settings.IDPFile)
	require.Equal(t, RememberMeForbidden, conf.Flows[0].Authorization.RememberMePolicy())
	policy := conf.Flows[0].Environment.V.(*EnvironmentDummy).LoginAllowed
	for _, tc := range []struct {
		groups  []string
		allowed bool
	}{
		{[]string{"bifroest-ssh"}, true},
		{[]string{"another", "bifroest-ssh"}, true},
		{[]string{}, false},
		{[]string{"bifroest-ssh-admin"}, false},
		{[]string{"/bifroest-ssh"}, false},
	} {
		allowed, err := policy.Render(map[string]any{"authorization": map[string]any{"groups": tc.groups}})
		require.NoError(t, err)
		require.Equal(t, tc.allowed, allowed)
	}
}

func TestGoogleSamlExampleCommentedACMEAlternative(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "contrib", "examples", "google-workspace-saml", "configuration.yaml"))
	require.NoError(t, err)
	source := string(raw)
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
	settings := conf.Flows[0].Authorization.V.(*AuthorizationSaml)
	require.Equal(t, "https://gateway.example.org/login/saml/google/acs", settings.ACSURL())
	require.Equal(t, "https://gateway.example.org/saml/google", settings.EffectiveEntityID())
}

func TestSamlReferenceConfigurations(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "docs", "reference", "authorization", "saml.md"))
	require.NoError(t, err)
	markdown := string(raw)
	base := "http:\n  enabled: true\n  domains: [gateway.example.org]\n  addresses: [':443']\n  tls: {dummy: true}\n"
	authorization := firstGuideYAML(t, referenceSection(t, markdown, "### Browser SSO {#browser-sso}\n", "##"))
	groupExample := referenceSection(t, markdown, "### Group-based access {#group-based-access}\n", "##")
	inlineExample := referenceSection(t, markdown, "### Inline IdP metadata {#inline-idp-metadata}\n", "##")
	directExample := referenceSection(t, markdown, "### Direct IdP settings {#direct-idp-settings}\n", "##")
	for _, example := range []struct {
		name, source, groups string
	}{
		{"browser-sso", "authorizations:\n  corporate:\n" + indentCodeConfiguration(authorization) +
			"flows:\n  - name: google\n    authorization: corporate\n    environment: {type: dummy}\n", ""},
		{"group-based-access", firstGuideYAML(t, groupExample), "Groups"},
		{"inline-xml", "flows:\n  - name: google\n    authorization:\n" + indentCodeConfiguration(indentCodeConfiguration(firstGuideYAML(t, inlineExample))) + "    environment: {type: dummy}\n", ""},
		{"direct-idp", "flows:\n  - name: google\n    authorization:\n" + indentCodeConfiguration(indentCodeConfiguration(firstGuideYAML(t, directExample))) + "    environment: {type: dummy}\n", ""},
	} {
		t.Run(example.name, func(t *testing.T) {
			var conf Configuration
			require.NoError(t, conf.LoadFromYaml(strings.NewReader(base+example.source), "saml.md"))
			require.Len(t, conf.Flows, 1)
			auth, ok := conf.Flows[0].Authorization.V.(*AuthorizationSaml)
			require.True(t, ok)
			require.Equal(t, "https://gateway.example.org/login/saml/google/acs", auth.ACSURL())
			require.Equal(t, example.groups, auth.Attributes.Groups)
			require.Equal(t, RememberMeForbidden, conf.Flows[0].Authorization.RememberMePolicy())
		})
	}
}

// referenceSection selects a source section bounded by two Markdown lines.
// The end marker may be a prefix, for example "##" for the next heading.
func referenceSection(t *testing.T, markdown, start, end string) string {
	t.Helper()
	markdown = strings.ReplaceAll(markdown, "\r\n", "\n")
	_, body, found := strings.Cut(markdown, "\n"+start)
	require.True(t, found, "missing section start %q", start)
	section, _, found := strings.Cut("\n"+body, "\n"+end)
	require.True(t, found, "missing section end %q after %q", end, start)
	return section
}

func firstGuideYAML(t *testing.T, markdown string) string {
	t.Helper()
	lines := strings.Split(markdown, "\n")
	for index, line := range lines {
		fields := strings.Fields(line)
		if len(fields) == 0 || fields[0] != "```yaml" {
			continue
		}
		indent := line[:len(line)-len(strings.TrimLeft(line, " \t"))]
		var content []string
		for _, next := range lines[index+1:] {
			if strings.TrimSpace(next) == "```" {
				return strings.Join(content, "\n")
			}
			content = append(content, strings.TrimPrefix(next, indent))
		}
		t.Fatal("guide has no closing YAML fence")
	}
	t.Fatal("guide has no YAML example")
	return ""
}
