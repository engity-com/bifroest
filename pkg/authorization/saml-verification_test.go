package authorization

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"encoding/xml"
	"fmt"
	"math/big"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/crewjam/saml"
	"github.com/stretchr/testify/require"

	"github.com/engity-com/bifroest/internal/samltest"
	"github.com/engity-com/bifroest/pkg/configuration"
)

func samlVerifierFixture(t *testing.T) (*SamlAuthorizer, *samltest.Fixture) {
	t.Helper()
	idp := samltest.New(t)
	idp.WriteMetadata(t)
	var conf configuration.Configuration
	raw := fmt.Sprintf(`http:
  enabled: true
  domains: [app.example.org]
  tls: {dummy: true}
flows:
  - name: work
    authorization:
      type: saml
      idpFile: %s
      attributes: {groups: Groups}
      maxAuthenticationAge: 8h
    environment: {type: dummy}
`, idp.MetadataFile)
	require.NoError(t, conf.LoadFromYaml(strings.NewReader(raw), ""))
	authorizer, err := NewSamlAuthorizer(t.Context(), "work", conf.Flows[0].Authorization.V.(*configuration.AuthorizationSaml))
	require.NoError(t, err)
	return authorizer, idp
}

func TestSamlVerifiesSignedAssertionAndMultivaluedGroups(t *testing.T) {
	verifier, idp := samlVerifierFixture(t)
	assertion := idp.Assertion(verifier.conf, "request-one")
	raw := idp.Response(t, verifier.conf, "request-one", assertion, true)
	_, shapeErr := inspectSamlXML(raw, true)
	require.NoError(t, shapeErr)
	_, libraryErr := verifier.sp.ParseXMLResponse(raw, []string{"request-one"}, verifier.sp.AcsURL)
	if detail, ok := libraryErr.(*saml.InvalidResponseError); ok {
		require.NoError(t, detail.PrivateErr)
	}
	require.NoError(t, libraryErr)
	result, err := verifier.VerifyResponse(t.Context(), raw, "request-one")
	require.NoError(t, err)
	require.Equal(t, "alice@example.org", result.Identity().Principal)
	require.Equal(t, idp.Issuer, result.Identity().Issuer)
	require.True(t, strings.HasPrefix(result.Identity().Subject, "saml:v1:"))
	groups, _, err := result.GetField("groups")
	require.NoError(t, err)
	require.Equal(t, []string{"bifroest-ssh", "another-group"}, groups)
	groups.([]string)[0] = "changed"
	require.Equal(t, "bifroest-ssh", result.groups[0])
	require.WithinDuration(t, assertion.AuthnStatements[0].AuthnInstant.Add(8*time.Hour), result.ExpiresAt(), time.Millisecond)
	_, err = verifier.VerifyResponse(t.Context(), raw, "request-one")
	require.Error(t, err)
}

func TestSamlRejectsInvalidSignedAssertions(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*saml.Assertion)
	}{
		{"issuer", func(a *saml.Assertion) { a.Issuer.Value = "https://foreign.example.org" }},
		{"audience", func(a *saml.Assertion) { a.Conditions.AudienceRestrictions[0].Audience.Value = "foreign" }},
		{"recipient", func(a *saml.Assertion) {
			a.Subject.SubjectConfirmations[0].SubjectConfirmationData.Recipient = "https://foreign.example.org"
		}},
		{"request", func(a *saml.Assertion) {
			a.Subject.SubjectConfirmations[0].SubjectConfirmationData.InResponseTo = "another-request"
		}},
		{"expired", func(a *saml.Assertion) { a.Conditions.NotOnOrAfter = time.Now().Add(-31 * time.Second) }},
		{"future", func(a *saml.Assertion) { a.Conditions.NotBefore = time.Now().Add(time.Minute) }},
		{"authentication-age", func(a *saml.Assertion) { a.AuthnStatements[0].AuthnInstant = time.Now().Add(-9 * time.Hour) }},
		{"session-expired", func(a *saml.Assertion) {
			value := time.Now().Add(-time.Second)
			a.AuthnStatements[0].SessionNotOnOrAfter = &value
		}},
		{"duplicate-attribute", func(a *saml.Assertion) {
			a.AttributeStatements[0].Attributes = append(a.AttributeStatements[0].Attributes, a.AttributeStatements[0].Attributes[0])
		}},
		{"multiple-confirmations", func(a *saml.Assertion) {
			a.Subject.SubjectConfirmations = append(a.Subject.SubjectConfirmations, a.Subject.SubjectConfirmations[0])
		}},
		{"empty-name-id", func(a *saml.Assertion) { a.Subject.NameID.Value = "" }},
		{"wrong-qualifier", func(a *saml.Assertion) { a.Subject.NameID.NameQualifier = "another-authority" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			verifier, idp := samlVerifierFixture(t)
			assertion := idp.Assertion(verifier.conf, "request")
			tc.change(assertion)
			raw := idp.Response(t, verifier.conf, "request", assertion, true)
			_, err := verifier.VerifyResponse(t.Context(), raw, "request")
			require.Error(t, err)
			require.NotContains(t, err.Error(), "alice@example.org")
		})
	}
}

func TestSamlRejectsTamperingUnsignedWrappingAndMalformedXML(t *testing.T) {
	verifier, idp := samlVerifierFixture(t)
	assertion := idp.Assertion(verifier.conf, "request")
	raw := idp.Response(t, verifier.conf, "request", assertion, true)
	for _, invalid := range [][]byte{
		idp.Response(t, verifier.conf, "request", assertion, false),
		bytes.ReplaceAll(raw, []byte("alice@example.org"), []byte("mallory@example.org")),
		bytes.ReplaceAll(raw, []byte(`</samlp:Response>`), []byte(`<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="evil"/></samlp:Response>`)),
		bytes.ReplaceAll(raw, []byte(`Version="2.0"`), []byte(`Version="1.0"`)),
		append([]byte(`<!DOCTYPE a [<!ENTITY x SYSTEM "file:///etc/passwd">]>`), raw...),
		bytes.Repeat([]byte("x"), SamlXMLLimit+1),
		[]byte("<not-xml"),
	} {
		_, err := verifier.VerifyResponse(t.Context(), invalid, "request")
		require.Error(t, err)
	}
	_, err := verifier.VerifyResponse(t.Context(), raw, "")
	require.Error(t, err, "unsolicited responses are never accepted")
}

func TestSamlParallelReplayAcceptsAtMostOnce(t *testing.T) {
	verifier, idp := samlVerifierFixture(t)
	raw := idp.Response(t, verifier.conf, "request", idp.Assertion(verifier.conf, "request"), true)
	var accepted atomic.Int32
	var workers sync.WaitGroup
	for range 12 {
		workers.Go(func() {
			if _, err := verifier.VerifyResponse(context.Background(), raw, "request"); err == nil {
				accepted.Add(1)
			}
		})
	}
	workers.Wait()
	require.EqualValues(t, 1, accepted.Load())
}

func TestSamlRequestsAndMetadataAdvertiseOnlySupportedProfile(t *testing.T) {
	verifier, _ := samlVerifierFixture(t)
	id, target, err := verifier.AuthenticationRequest(strings.Repeat("a", 43))
	require.NoError(t, err)
	require.NotEmpty(t, id)
	require.Contains(t, target, "SAMLRequest=")
	raw, err := verifier.Metadata()
	require.NoError(t, err)
	require.Contains(t, string(raw), verifier.conf.ACSURL())
	require.NotContains(t, string(raw), "HTTP-Artifact")
	require.NotContains(t, string(raw), "use=\"encryption\"")
	require.NotContains(t, string(raw), "PRIVATE")
}

func TestSamlMetadataRotationDoesNotMutateAnExistingTrustSnapshot(t *testing.T) {
	old, first := samlVerifierFixture(t)
	second := samltest.New(t)
	second.Issuer = first.Issuer
	raw := second.Response(t, old.conf, "request", second.Assertion(old.conf, "request"), true)
	_, err := old.VerifyResponse(t.Context(), raw, "request")
	require.Error(t, err, "a certificate in untrusted KeyInfo is not a trust source")
	metadata, err := os.ReadFile(first.MetadataFile)
	require.NoError(t, err)
	additional := fmt.Sprintf(`<KeyDescriptor use="signing"><KeyInfo xmlns="http://www.w3.org/2000/09/xmldsig#"><X509Data><X509Certificate>%s</X509Certificate></X509Data></KeyInfo></KeyDescriptor>`, base64.StdEncoding.EncodeToString(second.Certificate))
	metadata = bytes.ReplaceAll(metadata, []byte("</IDPSSODescriptor>"), []byte(additional+"</IDPSSODescriptor>"))
	require.NoError(t, os.WriteFile(first.MetadataFile, metadata, 0600))
	_, err = old.VerifyResponse(t.Context(), raw, "request")
	require.Error(t, err, "metadata changes do not mutate a prepared provider")
	ctx := context.WithValue(t.Context(), samlReplaysContextKey{}, old.replays)
	rotated, err := NewSamlAuthorizer(ctx, old.flow, old.conf)
	require.NoError(t, err)
	_, err = rotated.VerifyResponse(t.Context(), raw, "request")
	require.NoError(t, err)
	_, err = old.VerifyResponse(t.Context(), first.Response(t, old.conf, "request", first.Assertion(old.conf, "request"), true), "request")
	require.Error(t, err, "replay evidence is shared across trust generations")
}

func TestSamlSubjectFormatsAndExactAttributeSelection(t *testing.T) {
	verifier, idp := samlVerifierFixture(t)
	first, err := verifier.VerifyResponse(t.Context(), idp.Response(t, verifier.conf, "one", idp.Assertion(verifier.conf, "one"), true), "one")
	require.NoError(t, err)
	assertion := idp.Assertion(verifier.conf, "two")
	assertion.Subject.NameID.Format = string(saml.PersistentNameIDFormat)
	second, err := verifier.VerifyResponse(t.Context(), idp.Response(t, verifier.conf, "two", assertion, true), "two")
	require.NoError(t, err)
	require.NotEqual(t, first.Identity().Subject, second.Identity().Subject)
	verifier.conf.Subject = configuration.SamlSubject{Attribute: "urn:fixture:subject", NameFormat: "urn:fixture:format"}
	assertion = idp.Assertion(verifier.conf, "three")
	assertion.AttributeStatements[0].Attributes = append(assertion.AttributeStatements[0].Attributes,
		saml.Attribute{Name: "urn:fixture:subject", NameFormat: "urn:fixture:format", Values: []saml.AttributeValue{{Value: "immutable-fixture-user"}}})
	third, err := verifier.VerifyResponse(t.Context(), idp.Response(t, verifier.conf, "three", assertion, true), "three")
	require.NoError(t, err)
	require.Equal(t, "immutable-fixture-user", third.Identity().Principal)
}

func TestSamlReplayCacheCapacityAndCleanupFailClosed(t *testing.T) {
	cache := &SamlReplayCache{used: make(map[[32]byte]time.Time)}
	now := time.Now()
	for index := range 12288 {
		cache.used[[32]byte{byte(index), byte(index >> 8)}] = now.Add(time.Hour)
	}
	require.Error(t, cache.consume("issuer", "request", "response", "assertion", now))
	require.Len(t, cache.used, 12288)
	require.NoError(t, cache.consume("issuer", "request", "response", "assertion", now.Add(2*time.Hour)))
	require.Len(t, cache.used, 3)
}

func samlSourceConfiguration(t *testing.T, base *configuration.AuthorizationSaml, idp *samltest.Fixture, source string) *configuration.AuthorizationSaml {
	t.Helper()
	conf := *base
	conf.IDP, conf.IDPFile = nil, ""
	switch source {
	case "file":
		conf.IDPFile = idp.MetadataFile
	case "inline":
		raw, err := os.ReadFile(idp.MetadataFile)
		require.NoError(t, err)
		conf.IDP = &configuration.SamlIDP{XML: string(raw)}
	case "object":
		conf.IDP = &configuration.SamlIDP{
			EntityID: idp.Issuer, SSOURL: idp.SSOURL,
			SigningCertificates: []string{string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: idp.Certificate}))},
		}
	default:
		t.Fatal("unknown fixture source")
	}
	return &conf
}

func TestSamlAllIDPSourcesVerifyTheSameTrustAndIssuer(t *testing.T) {
	base, idp := samlVerifierFixture(t)
	for _, source := range []string{"file", "inline", "object"} {
		t.Run(source, func(t *testing.T) {
			conf := samlSourceConfiguration(t, base.conf, idp, source)
			verifier, err := NewSamlAuthorizer(t.Context(), base.flow, conf)
			require.NoError(t, err)
			require.Equal(t, base.sp.IDPMetadata, verifier.sp.IDPMetadata)
			assertion := idp.Assertion(conf, "request")
			assertion.Subject.NameID.NameQualifier = idp.Issuer
			assertion.Subject.NameID.SPNameQualifier = conf.EffectiveEntityID()
			result, err := verifier.VerifyResponse(t.Context(), idp.Response(t, conf, "request", assertion, true), "request")
			require.NoError(t, err)
			require.Equal(t, idp.Issuer, result.Identity().Issuer)
			foreign := samltest.New(t)
			_, err = verifier.VerifyResponse(t.Context(), foreign.Response(t, conf, "foreign", foreign.Assertion(conf, "foreign"), true), "foreign")
			require.Error(t, err, "embedded KeyInfo never supplies trust")
		})
	}
}

func TestSamlAllIDPSourcesRejectUnusableTrust(t *testing.T) {
	base, original := samlVerifierFixture(t)
	for _, test := range []struct {
		name   string
		change func(*samltest.Fixture)
	}{
		{"expired", func(idp *samltest.Fixture) {
			certificate := &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: time.Now().Add(-2 * time.Hour), NotAfter: time.Now().Add(-time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
			var err error
			idp.Certificate, err = x509.CreateCertificate(rand.Reader, certificate, certificate, &idp.Key.PublicKey, idp.Key)
			require.NoError(t, err)
		}},
		{"not-yet-valid", func(idp *samltest.Fixture) {
			certificate := &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: time.Now().Add(time.Hour), NotAfter: time.Now().Add(2 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
			var err error
			idp.Certificate, err = x509.CreateCertificate(rand.Reader, certificate, certificate, &idp.Key.PublicKey, idp.Key)
			require.NoError(t, err)
		}},
		{"wrong-key-usage", func(idp *samltest.Fixture) {
			certificate := &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageKeyEncipherment}
			var err error
			idp.Certificate, err = x509.CreateCertificate(rand.Reader, certificate, certificate, &idp.Key.PublicKey, idp.Key)
			require.NoError(t, err)
		}},
		{"weak-key", func(idp *samltest.Fixture) {
			key, err := rsa.GenerateKey(rand.Reader, 1024)
			require.NoError(t, err)
			certificate := &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
			idp.Certificate, err = x509.CreateCertificate(rand.Reader, certificate, certificate, &key.PublicKey, key)
			require.NoError(t, err)
		}},
		{"malformed-certificate", func(idp *samltest.Fixture) { idp.Certificate = []byte("not DER") }},
		{"wrong-issuer-shape", func(idp *samltest.Fixture) { idp.Issuer = "relative" }},
		{"foreign-http-endpoint", func(idp *samltest.Fixture) { idp.SSOURL = "http://idp.example.org/sso" }},
		{"loopback-downgrade", func(idp *samltest.Fixture) { idp.SSOURL = "http://127.0.0.1/sso" }},
		{"endpoint-credentials", func(idp *samltest.Fixture) { idp.SSOURL = "https://user:DO-NOT-LEAK@idp.example.org" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			idp := *original
			test.change(&idp)
			idp.WriteMetadata(t)
			for _, source := range []string{"file", "inline", "object"} {
				t.Run(source, func(t *testing.T) {
					conf := samlSourceConfiguration(t, base.conf, &idp, source)
					_, err := NewSamlAuthorizer(t.Context(), base.flow, conf)
					require.Error(t, err)
					require.NotContains(t, err.Error(), "DO-NOT-LEAK")
				})
			}
		})
	}
}

func TestSamlXMLSourcesRejectAmbiguousAndUnsafeMetadata(t *testing.T) {
	base, idp := samlVerifierFixture(t)
	metadata, err := os.ReadFile(idp.MetadataFile)
	require.NoError(t, err)
	key := "<KeyDescriptor" + strings.SplitN(strings.SplitN(string(metadata), "<KeyDescriptor", 2)[1], "</KeyDescriptor>", 2)[0] + "</KeyDescriptor>"
	for _, test := range []struct{ name, raw string }{
		{"no-idp", `<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="urn:sp"/>`},
		{"multiple-idps", `<EntitiesDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata">` + string(metadata) + strings.ReplaceAll(string(metadata), idp.Issuer, "urn:other:idp") + `</EntitiesDescriptor>`},
		{"multiple-roles", strings.ReplaceAll(string(metadata), "</EntityDescriptor>", `<IDPSSODescriptor/></EntityDescriptor>`)},
		{"expired-aggregate", `<EntitiesDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" validUntil="2000-01-01T00:00:00Z"><EntitiesDescriptor>` + string(metadata) + `</EntitiesDescriptor></EntitiesDescriptor>`},
		{"expired-role", strings.ReplaceAll(string(metadata), "<IDPSSODescriptor ", `<IDPSSODescriptor validUntil="2000-01-01T00:00:00Z" `)},
		{"doctype", `<!DOCTYPE a [<!ENTITY x SYSTEM "file:///etc/passwd">]>` + string(metadata)},
		{"oversized", "<!--" + strings.Repeat("x", SamlXMLLimit) + "-->" + string(metadata)},
		{"wrong-protocol", strings.ReplaceAll(string(metadata), samlProtocolNS, "urn:other:protocol")},
		{"no-signing-certificates", strings.ReplaceAll(string(metadata), `use="signing"`, `use="encryption"`)},
		{"too-many-certificates", strings.ReplaceAll(string(metadata), "</IDPSSODescriptor>", strings.Repeat(key, 8)+"</IDPSSODescriptor>")},
	} {
		t.Run(test.name, func(t *testing.T) {
			require.NoError(t, os.WriteFile(idp.MetadataFile, []byte(test.raw), 0600))
			for _, source := range []string{"file", "inline"} {
				conf := samlSourceConfiguration(t, base.conf, idp, source)
				_, err := NewSamlAuthorizer(t.Context(), base.flow, conf)
				require.Error(t, err)
			}
		})
	}
}

func TestSamlMetadataAggregateSelectsItsOnlyIDP(t *testing.T) {
	base, idp := samlVerifierFixture(t)
	raw, err := os.ReadFile(idp.MetadataFile)
	require.NoError(t, err)
	aggregate := `<EntitiesDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata"><EntityDescriptor entityID="urn:unrelated:sp"><SPSSODescriptor/></EntityDescriptor><EntitiesDescriptor>` + string(raw) + `</EntitiesDescriptor></EntitiesDescriptor>`
	require.NoError(t, os.WriteFile(idp.MetadataFile, []byte(aggregate), 0600))
	for _, source := range []string{"file", "inline"} {
		verifier, err := NewSamlAuthorizer(t.Context(), base.flow, samlSourceConfiguration(t, base.conf, idp, source))
		require.NoError(t, err)
		require.Equal(t, idp.Issuer, verifier.sp.IDPMetadata.EntityID)
	}
}

func TestSamlDirectCertificatesAndRequestSigningRequirements(t *testing.T) {
	base, idp := samlVerifierFixture(t)
	conf := samlSourceConfiguration(t, base.conf, idp, "object")
	cert := conf.IDP.SigningCertificates[0]
	for _, value := range []string{cert + cert, "prefix\n" + cert, cert + "\ntrailing", "./cert.pem", "https://idp.example.org/cert", string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("private")}))} {
		conf.IDP.SigningCertificates[0] = value
		_, err := NewSamlAuthorizer(t.Context(), base.flow, conf)
		require.Error(t, err)
	}
	conf.IDP.SigningCertificates[0] = cert
	conf.IDP.WantAuthnRequestsSigned = true
	_, err := NewSamlAuthorizer(t.Context(), base.flow, conf)
	require.ErrorContains(t, err, "requires signed SAML requests")
	conf.SigningCertificateFile, conf.SigningKeyFile = samltest.New(t).WriteSigningPair(t)
	signed, err := NewSamlAuthorizer(t.Context(), base.flow, conf)
	require.NoError(t, err)
	_, target, err := signed.AuthenticationRequest(strings.Repeat("a", 43))
	require.NoError(t, err)
	require.Contains(t, target, "Signature=")
}

func TestSamlDirectCertificateRotationDoesNotMutateTrust(t *testing.T) {
	base, first := samlVerifierFixture(t)
	second := samltest.New(t)
	second.Issuer = first.Issuer
	conf := samlSourceConfiguration(t, base.conf, first, "object")
	old, err := NewSamlAuthorizer(t.Context(), base.flow, conf)
	require.NoError(t, err)
	response := second.Response(t, conf, "rotated", second.Assertion(conf, "rotated"), true)
	_, err = old.VerifyResponse(t.Context(), response, "rotated")
	require.Error(t, err)
	conf.IDP.SigningCertificates = append(conf.IDP.SigningCertificates,
		string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: second.Certificate})))
	_, err = old.VerifyResponse(t.Context(), response, "rotated")
	require.Error(t, err)
	rotated, err := NewSamlAuthorizer(t.Context(), base.flow, conf)
	require.NoError(t, err)
	_, err = rotated.VerifyResponse(t.Context(), response, "rotated")
	require.NoError(t, err)
	_, err = rotated.VerifyResponse(t.Context(), first.Response(t, conf, "overlap", first.Assertion(conf, "overlap"), true), "overlap")
	require.NoError(t, err, "both overlapping certificates remain trusted")
}

func TestSamlSharedGlobalSPMetadataKeepsFlowAndRequestBinding(t *testing.T) {
	idp := samltest.New(t)
	idp.WriteMetadata(t)
	var conf configuration.Configuration
	raw := fmt.Sprintf(`http:
  enabled: true
  domains: [app.example.org]
  addresses: [":443"]
  tls: {dummy: true}
authorizations:
  corporate:
    type: saml
    idpFile: %s
    maxAuthenticationAge: 8h
flows:
  - name: one
    authorization: corporate
    environment: {type: dummy}
  - name: two
    authorization: corporate
    environment: {type: dummy}
`, idp.MetadataFile)
	require.NoError(t, conf.LoadFromYaml(strings.NewReader(raw), ""))
	ctx := context.WithValue(t.Context(), samlReplaysContextKey{}, &SamlReplayCache{})
	var providers []*SamlAuthorizer
	var endpoints []saml.IndexedEndpoint
	for _, flow := range conf.Flows {
		provider, err := NewSamlAuthorizer(ctx, flow.Name, flow.Authorization.V.(*configuration.AuthorizationSaml))
		require.NoError(t, err)
		providers = append(providers, provider)
		raw, err := provider.Metadata()
		require.NoError(t, err)
		var metadata saml.EntityDescriptor
		require.NoError(t, xml.Unmarshal(raw, &metadata))
		require.Equal(t, "https://app.example.org/saml/corporate", metadata.EntityID)
		actual := metadata.SPSSODescriptors[0].AssertionConsumerServices
		require.Len(t, actual, 2)
		if endpoints == nil {
			endpoints = actual
		} else {
			require.Equal(t, endpoints, actual)
		}
	}
	one, two := providers[0], providers[1]
	assertion := idp.Assertion(one.conf, "request-one")
	response := idp.Response(t, one.conf, "request-one", assertion, true)
	_, err := two.VerifyResponse(t.Context(), response, "request-one")
	require.Error(t, err, "shared SP identity does not share ACS destinations")
	response = idp.Response(t, two.conf, "request-one", assertion, true)
	_, err = two.VerifyResponse(t.Context(), response, "request-one")
	require.Error(t, err, "the signed recipient remains flow-bound")
	_, err = one.VerifyResponse(t.Context(), idp.Response(t, one.conf, "request-one", assertion, true), "request-two")
	require.Error(t, err, "responses cannot complete another request")
	_, err = one.VerifyResponse(t.Context(), idp.Response(t, one.conf, "request-one", assertion, true), "request-one")
	require.NoError(t, err)
	assertion = idp.Assertion(two.conf, "request-two")
	_, err = two.VerifyResponse(t.Context(), idp.Response(t, two.conf, "request-two", assertion, true), "request-two")
	require.NoError(t, err)
}
