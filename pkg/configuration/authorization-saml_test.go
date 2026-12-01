package configuration

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

const samlConfiguration = `type: saml
idpFile: ./idp.xml
attributes:
  groups: Groups
maxAuthenticationAge: 8h
`

func TestSamlConfigurationRoundtrip(t *testing.T) {
	var conf Authorization
	require.NoError(t, yaml.Unmarshal([]byte(samlConfiguration), &conf))
	saml := conf.V.(*AuthorizationSaml)
	require.Equal(t, 2*time.Minute, saml.LoginTimeout.Native())
	require.False(t, conf.SupportsRememberMe())
	raw, err := yaml.Marshal(conf)
	require.NoError(t, err)
	var restored Authorization
	require.NoError(t, yaml.Unmarshal(raw, &restored))
	require.True(t, conf.IsEqualTo(restored))
	restored.V.(*AuthorizationSaml).IDPFile = "rotated.xml"
	require.False(t, conf.IsEqualTo(restored))
}

func TestSamlConfigurationRejectsUnsafeOrUnknownSettings(t *testing.T) {
	for _, raw := range []string{
		strings.ReplaceAll(samlConfiguration, "maxAuthenticationAge: 8h", ""),
		strings.ReplaceAll(samlConfiguration, "maxAuthenticationAge: 8h", "maxAuthenticationAge: 0s"),
		strings.ReplaceAll(samlConfiguration, "idpFile:", "metadataURL:"),
		strings.ReplaceAll(samlConfiguration, "  groups:", "  unknown:"),
		samlConfiguration + "rememberMe: allowed\n",
		samlConfiguration + "refreshToken: {mode: proactive}\n",
		samlConfiguration + "signingKeyFile: private.pem\n",
		samlConfiguration + "loginTimeout: 11m\n",
		samlConfiguration + "domain: https://app.example.org\n",
	} {
		var conf Authorization
		require.Error(t, yaml.Unmarshal([]byte(raw), &conf), raw)
	}
}

func TestSamlFixedEndpointsAndLoginOnly(t *testing.T) {
	base := "authorizations:\n  corporate:\n" + indentCodeConfiguration(samlConfiguration) +
		"flows:\n  - name: work\n    authorization: corporate\n    environment: {type: dummy}\n"
	var conf Configuration
	require.Error(t, conf.LoadFromYaml(strings.NewReader(base), ""))
	base = "http:\n  enabled: true\n  webUi: {enabled: false}\n  domains: [app.example.org]\n  addresses: [':8443']\n  tls: {dummy: true}\n" + base
	require.NoError(t, conf.LoadFromYaml(strings.NewReader(base), ""))
	saml := conf.Flows[0].Authorization.V.(*AuthorizationSaml)
	require.Equal(t, "https://app.example.org:8443/login/saml/work/acs", saml.ACSURL())
	require.Equal(t, "https://app.example.org:8443/login/saml/work/metadata", saml.MetadataURL())
	require.Error(t, conf.LoadFromYaml(strings.NewReader(strings.Replace(base, "http:\n", "http:\n  loginFlow: {enabled: false}\n", 1)), ""))
	require.Equal(t, "https://app.example.org:8443/saml/corporate", saml.EffectiveEntityID())
	require.NoError(t, conf.LoadFromYaml(strings.NewReader(base+"  - name: second\n    authorization: corporate\n    environment: {type: dummy}\n"), ""))
	first := conf.Flows[0].Authorization.V.(*AuthorizationSaml)
	second := conf.Flows[1].Authorization.V.(*AuthorizationSaml)
	require.Equal(t, first.EffectiveEntityID(), second.EffectiveEntityID())
	require.ElementsMatch(t, []string{first.ACSURL(), second.ACSURL()}, first.ACSURLs())
	require.Equal(t, first.ACSURLs(), second.ACSURLs())
}

func TestSamlIDPSourcesRoundtripAndEquality(t *testing.T) {
	for _, source := range []string{
		"idpFile: ./idp.xml\n",
		"idp: |\n  <EntityDescriptor xmlns=\"urn:oasis:names:tc:SAML:2.0:metadata\"/>\n",
		"idp:\n  entityId: urn:example:idp\n  ssoUrl: https://idp.example.org/sso\n  signingCertificates: [certificate-one, certificate-two]\n  wantAuthnRequestsSigned: true\n",
	} {
		t.Run(strings.SplitN(source, "\n", 2)[0], func(t *testing.T) {
			var conf Authorization
			require.NoError(t, yaml.Unmarshal([]byte("type: saml\nmaxAuthenticationAge: 8h\n"+source), &conf))
			raw, err := yaml.Marshal(conf)
			require.NoError(t, err)
			require.NotContains(t, string(raw), "entityId: \"\"")
			var restored Authorization
			require.NoError(t, yaml.Unmarshal(raw, &restored))
			require.True(t, conf.IsEqualTo(restored))
			settings := restored.V.(*AuthorizationSaml)
			switch {
			case settings.IDPFile != "":
				settings.IDPFile = "./other.xml"
			case settings.IDP.XML != "":
				settings.IDP.XML += "\n"
			default:
				settings.IDP.SigningCertificates[1] = "changed"
			}
			require.False(t, conf.IsEqualTo(restored))
		})
	}
}

func TestSamlRejectsAmbiguousIDPSourcesAndMalformedObjects(t *testing.T) {
	for _, source := range []string{
		"", "idp: null\n", "idpFile: null\n", "idpFile: ''\n",
		"idp: ''\n", "idp: ./idp.xml\n", "idp: https://idp.example.org/metadata\n",
		"idp: 42\n", "idp: []\n", "idp: {}\n", "idpFile: []\n",
		"idpFile: https://idp.example.org/metadata\n", "idpFile: '<EntityDescriptor/>'\n",
		"idp: '<EntityDescriptor/>'\nidpFile: ./idp.xml\n",
		"idp: null\nidpFile: ./idp.xml\n",
		"idp: {entityId: urn:example:idp, metadataFile: ./idp.xml}\n",
		"idp: {entityId: urn:example:idp, ssoUrl: https://idp.example.org, signingCertificates: [cert], typo: true}\n",
		"idp: {entityId: relative, ssoUrl: https://idp.example.org, signingCertificates: [cert]}\n",
		"idp: {entityId: urn:example:idp, ssoUrl: https://user:pass@idp.example.org, signingCertificates: [cert]}\n",
		"idp: {entityId: urn:example:idp, ssoUrl: https://idp.example.org/#fragment, signingCertificates: [cert]}\n",
		"idp: {entityId: urn:example:idp, ssoUrl: http://idp.example.org, signingCertificates: [cert]}\n",
		"idp: {entityId: urn:example:idp, ssoUrl: https://idp.example.org, signingCertificates: []}\n",
		"idp: {entityId: urn:example:idp, ssoUrl: https://idp.example.org, signingCertificates: [1,2,3,4,5,6,7,8,9]}\n",
		"idp: '<" + strings.Repeat("x", SamlMetadataLimit) + ">'\n",
		"idp:\n  <<: {unknown: true}\n",
	} {
		var conf Authorization
		require.Error(t, yaml.Unmarshal([]byte("type: saml\nmaxAuthenticationAge: 8h\n"+source), &conf))
	}
}

const samlTestHTTP = "http:\n  enabled: true\n  domains: [app.example.org, other.example.org]\n  addresses: [':443']\n  tls: {dummy: true}\n"

func samlTestLoad(t *testing.T, source string) Configuration {
	t.Helper()
	var conf Configuration
	require.NoError(t, conf.LoadFromYaml(strings.NewReader(source), filepath.Join(t.TempDir(), "configuration.yaml")))
	return conf
}

func TestSamlEntityIDDefaults(t *testing.T) {
	for _, tc := range []struct {
		name, source, expected string
	}{
		{"inline", samlTestHTTP + "flows:\n  - name: work\n    authorization:\n" + indentCodeConfiguration(indentCodeConfiguration(samlConfiguration)) + "    environment: {type: dummy}\n", "https://app.example.org/saml/work"},
		{"global", samlTestHTTP + "authorizations:\n  corporate:\n" + indentCodeConfiguration(samlConfiguration) + "flows:\n  - name: work\n    authorization: corporate\n    environment: {type: dummy}\n", "https://app.example.org/saml/corporate"},
		{"implicit-default", samlTestHTTP + "authorizations:\n  default:\n" + indentCodeConfiguration(samlConfiguration) + "flows:\n  - name: work\n    environment: {type: dummy}\n", "https://app.example.org/saml/default"},
		{"escaped-global-name", samlTestHTTP + "authorizations:\n  corporate/operations:\n" + indentCodeConfiguration(samlConfiguration) + "flows:\n  - name: work\n    authorization: corporate/operations\n    environment: {type: dummy}\n", "https://app.example.org/saml/corporate%2Foperations"},
		{"override", samlTestHTTP + "flows:\n  - name: work\n    authorization:\n" + indentCodeConfiguration(indentCodeConfiguration(samlConfiguration+"entityId: urn:example:bifroest\n")) + "    environment: {type: dummy}\n", "urn:example:bifroest"},
		{"domain-port-prefix", "http:\n  enabled: true\n  domains: [app.example.org, other.example.org]\n  addresses: [':8080']\n  upstream:\n    mode: reverseProxy\n    trustedPeers: [127.0.0.1]\n    defaultPort: 8443\n    defaultPrefix: /gateway\nflows:\n  - name: work\n    authorization:\n" + indentCodeConfiguration(indentCodeConfiguration(samlConfiguration+"domain: other.example.org\n")) + "    environment: {type: dummy}\n", "https://other.example.org:8443/gateway/saml/work"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conf := samlTestLoad(t, tc.source)
			auth := conf.Flows[0].Authorization.V.(*AuthorizationSaml)
			require.Equal(t, tc.expected, auth.EffectiveEntityID())
			require.Equal(t, filepath.Join(filepath.Dir(conf.Filename), "idp.xml"), auth.ResolveFile(auth.IDPFile))
			require.NoError(t, conf.Validate())
			require.Equal(t, tc.expected, conf.Flows[0].Authorization.V.(*AuthorizationSaml).EffectiveEntityID())
			raw, err := yaml.Marshal(conf)
			require.NoError(t, err)
			var restored Configuration
			require.NoError(t, restored.LoadFromYaml(bytes.NewReader(raw), conf.Filename))
			require.True(t, conf.IsEqualTo(restored))
			if tc.name != "override" {
				require.NotContains(t, string(raw), "entityId:")
			}
			require.Equal(t, tc.expected, restored.Flows[0].Authorization.V.(*AuthorizationSaml).EffectiveEntityID())
		})
	}
}

func TestSamlEntityIDCollisions(t *testing.T) {
	global := "authorizations:\n  corporate:\n" + indentCodeConfiguration(samlConfiguration) +
		"  other:\n" + indentCodeConfiguration(samlConfiguration+"entityId: https://app.example.org/saml/corporate\n")
	first := "flows:\n  - name: one\n    authorization: corporate\n    environment: {type: dummy}\n"
	for _, second := range []string{
		"  - name: two\n    authorization: other\n    environment: {type: dummy}\n",
		"  - name: corporate\n    authorization:\n" + indentCodeConfiguration(indentCodeConfiguration(samlConfiguration)) + "    environment: {type: dummy}\n",
	} {
		var conf Configuration
		require.ErrorContains(t, conf.LoadFromYaml(strings.NewReader(samlTestHTTP+global+first+second), ""), "collides")
	}
}

func TestSamlSharedEntityReloadAndSnapshotIsolation(t *testing.T) {
	source := samlTestHTTP + "authorizations:\n  default:\n" + indentCodeConfiguration(samlConfiguration) +
		"flows:\n  - name: one\n    environment: {type: dummy}\n"
	first, err := NewSnapshot(samlTestLoad(t, source))
	require.NoError(t, err)
	renamed, err := NewSnapshot(samlTestLoad(t, strings.ReplaceAll(source, "default:", "corporate:")+"    authorization: corporate\n"))
	require.NoError(t, err)
	changes := first.ChangesTo(renamed)
	require.Len(t, changes.ModifiedFlows, 1)
	require.True(t, changes.ModifiedFlows[0].Authorization, "a global rename changes the derived identity")
	beforeDigest, err := first.RuntimeDigests(bytes.Repeat([]byte{1}, 32))
	require.NoError(t, err)
	afterDigest, err := renamed.RuntimeDigests(bytes.Repeat([]byte{1}, 32))
	require.NoError(t, err)
	require.NotEqual(t, beforeDigest["one"].Owner, afterDigest["one"].Owner)
	second, err := NewSnapshot(samlTestLoad(t, source+"  - name: two\n    environment: {type: dummy}\n"))
	require.NoError(t, err)
	changes = first.ChangesTo(second)
	require.Len(t, changes.ModifiedFlows, 1)
	require.True(t, changes.ModifiedFlows[0].Authorization, "adding an ACS must rebuild the shared SP metadata")
	require.Equal(t, []FlowName{"two"}, changes.AddedFlows)
	copy := second.Configuration()
	settings := copy.Flows[0].Authorization.V.(*AuthorizationSaml)
	urls := settings.ACSURLs()
	urls[0] = "changed"
	require.NotContains(t, settings.ACSURLs(), "changed")
	require.Equal(t, "https://app.example.org/saml/default", settings.EffectiveEntityID())
	settings.IDPFile = "changed.xml"
	require.NotEqual(t, settings.IDPFile, second.Configuration().Flows[0].Authorization.V.(*AuthorizationSaml).IDPFile)
}

func TestSamlIDPChangesAffectEqualityReloadAndRuntimeOwnership(t *testing.T) {
	sources := []string{
		"idpFile: ./idp.xml\n",
		"idpFile: ./rotated.xml\n",
		"idp: '<EntityDescriptor/>'\n",
		"idp: '<EntityDescriptor />'\n",
		"idp: {entityId: urn:example:idp, ssoUrl: https://idp.example.org/sso, signingCertificates: [one, two]}\n",
		"idp: {entityId: urn:other:idp, ssoUrl: https://idp.example.org/sso, signingCertificates: [one, two]}\n",
		"idp: {entityId: urn:example:idp, ssoUrl: https://idp.example.org/other, signingCertificates: [one, two]}\n",
		"idp: {entityId: urn:example:idp, ssoUrl: https://idp.example.org/sso, signingCertificates: [one, rotated]}\n",
		"idp: {entityId: urn:example:idp, ssoUrl: https://idp.example.org/sso, signingCertificates: [one, two], wantAuthnRequestsSigned: true}\n",
	}
	var snapshots []*Snapshot
	var digests []string
	for _, source := range sources {
		conf := samlTestLoad(t, samlTestHTTP+"authorizations:\n  default:\n"+
			indentCodeConfiguration("type: saml\nmaxAuthenticationAge: 8h\n"+source)+
			"flows:\n  - name: one\n    environment: {type: dummy}\n")
		snapshot, err := NewSnapshot(conf)
		require.NoError(t, err)
		snapshots = append(snapshots, snapshot)
		hashes, err := snapshot.RuntimeDigests(bytes.Repeat([]byte{1}, 32))
		require.NoError(t, err)
		digests = append(digests, hashes["one"].Owner)
	}
	for left, snapshot := range snapshots {
		for right, other := range snapshots {
			changes := snapshot.ChangesTo(other)
			if left == right {
				require.False(t, changes.Changed)
				require.False(t, changes.RuntimeChanged())
				continue
			}
			require.True(t, changes.Changed)
			require.Len(t, changes.ModifiedFlows, 1)
			require.True(t, changes.ModifiedFlows[0].Authorization)
			require.NotEqual(t, digests[left], digests[right])
		}
	}
	object := snapshots[4]
	copy := object.Configuration()
	copy.Flows[0].Authorization.V.(*AuthorizationSaml).IDP.SigningCertificates[0] = "changed"
	copy.Authorizations["default"].V.(*AuthorizationSaml).IDP.SigningCertificates[1] = "changed"
	require.Equal(t, []string{"one", "two"}, object.Configuration().Flows[0].Authorization.V.(*AuthorizationSaml).IDP.SigningCertificates)
}
