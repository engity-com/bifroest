// Package samltest issues synthetic signed SAML messages for offline tests.
// The generated private keys and assertions are never production credentials.
package samltest

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/crewjam/saml"
	dsig "github.com/russellhaering/goxmldsig"
	"github.com/stretchr/testify/require"

	"github.com/engity-com/bifroest/pkg/configuration"
	bcrypto "github.com/engity-com/bifroest/pkg/crypto"
)

type Fixture struct {
	Key          *rsa.PrivateKey
	Certificate  []byte
	MetadataFile string
	Issuer       string
	SSOURL       string
}

func New(t testing.TB) *Fixture {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
	}
	cert, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	return &Fixture{Key: key, Certificate: cert, MetadataFile: filepath.Join(t.TempDir(), "idp.xml"),
		Issuer: "https://idp.example.net", SSOURL: "https://idp.example.net/sso"}
}

func (this *Fixture) WriteMetadata(t testing.TB) {
	t.Helper()
	raw := fmt.Sprintf(`<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="%s">
<IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
<KeyDescriptor use="signing"><KeyInfo xmlns="http://www.w3.org/2000/09/xmldsig#"><X509Data><X509Certificate>%s</X509Certificate></X509Data></KeyInfo></KeyDescriptor>
<SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="%s"/>
</IDPSSODescriptor></EntityDescriptor>`, this.Issuer, base64.StdEncoding.EncodeToString(this.Certificate), this.SSOURL)
	require.NoError(t, os.WriteFile(this.MetadataFile, []byte(raw), 0600))
}

func (this *Fixture) WriteSigningPair(t testing.TB) (certificateFile, keyFile string) {
	t.Helper()
	directory := t.TempDir()
	certificateFile = filepath.Join(directory, "signing.crt")
	require.NoError(t, os.WriteFile(certificateFile, pem.EncodeToMemory(&pem.Block{
		Type: "CERTIFICATE", Bytes: this.Certificate,
	}), 0600))
	key, err := bcrypto.CreateProtectedTempFile(directory, "signing-key-*", 0600)
	require.NoError(t, err)
	raw, err := x509.MarshalPKCS8PrivateKey(this.Key)
	require.NoError(t, err)
	require.NoError(t, pem.Encode(key, &pem.Block{Type: "PRIVATE KEY", Bytes: raw}))
	require.NoError(t, key.Close())
	return certificateFile, key.Name()
}

func (this *Fixture) Assertion(conf *configuration.AuthorizationSaml, requestID string) *saml.Assertion {
	now := time.Now().UTC().Truncate(time.Millisecond)
	return &saml.Assertion{
		ID: "assertion-" + randomID(), Version: "2.0", IssueInstant: now,
		Issuer: saml.Issuer{Value: this.Issuer},
		Subject: &saml.Subject{
			NameID: &saml.NameID{Format: string(saml.EmailAddressNameIDFormat), Value: "alice@example.org"},
			SubjectConfirmations: []saml.SubjectConfirmation{{
				Method: "urn:oasis:names:tc:SAML:2.0:cm:bearer",
				SubjectConfirmationData: &saml.SubjectConfirmationData{
					Recipient: conf.ACSURL(), InResponseTo: requestID, NotOnOrAfter: now.Add(time.Minute),
				},
			}},
		},
		Conditions: &saml.Conditions{NotBefore: now.Add(-time.Second), NotOnOrAfter: now.Add(time.Minute),
			AudienceRestrictions: []saml.AudienceRestriction{{Audience: saml.Audience{Value: conf.EffectiveEntityID()}}}},
		AuthnStatements: []saml.AuthnStatement{{AuthnInstant: now, SessionIndex: "synthetic-session"}},
		AttributeStatements: []saml.AttributeStatement{{Attributes: []saml.Attribute{{
			Name: "Groups", Values: []saml.AttributeValue{{Value: "bifroest-ssh"}, {Value: "another-group"}},
		}}}},
	}
}

func randomID() string {
	var value [20]byte
	_, _ = rand.Read(value[:])
	return fmt.Sprintf("%x", value)
}

func (this *Fixture) Response(t testing.TB, conf *configuration.AuthorizationSaml, requestID string, assertion *saml.Assertion, signed bool) []byte {
	t.Helper()
	element := assertion.Element()
	if signed {
		signer, err := dsig.NewSigningContext(this.Key, [][]byte{this.Certificate})
		require.NoError(t, err)
		require.NoError(t, signer.SetSignatureMethod(dsig.RSASHA256SignatureMethod))
		signer.Canonicalizer = dsig.MakeC14N10ExclusiveCanonicalizerWithPrefixList("")
		element, err = signer.SignEnveloped(element)
		require.NoError(t, err)
	}
	root := etree.NewElement("samlp:Response")
	root.CreateAttr("xmlns:samlp", "urn:oasis:names:tc:SAML:2.0:protocol")
	root.CreateAttr("ID", "response-"+randomID())
	root.CreateAttr("Version", "2.0")
	root.CreateAttr("IssueInstant", time.Now().UTC().Format(time.RFC3339Nano))
	root.CreateAttr("Destination", conf.ACSURL())
	root.CreateAttr("InResponseTo", requestID)
	issuer := root.CreateElement("saml:Issuer")
	issuer.CreateAttr("xmlns:saml", "urn:oasis:names:tc:SAML:2.0:assertion")
	issuer.SetText(this.Issuer)
	root.CreateElement("samlp:Status").CreateElement("samlp:StatusCode").CreateAttr("Value", saml.StatusSuccess)
	root.AddChild(element)
	document := etree.NewDocument()
	document.SetRoot(root)
	raw, err := document.WriteToBytes()
	require.NoError(t, err)
	return raw
}
