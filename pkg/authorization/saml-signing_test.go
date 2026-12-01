package authorization

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/engity-com/bifroest/internal/samltest"
)

func TestSamlRequestSigningAndPublicMetadata(t *testing.T) {
	verifier, idp := samlVerifierFixture(t)
	signer := samltest.New(t)
	verifier.conf.SigningCertificateFile, verifier.conf.SigningKeyFile = signer.WriteSigningPair(t)
	metadata, err := os.ReadFile(idp.MetadataFile)
	require.NoError(t, err)
	metadata = []byte(strings.Replace(string(metadata), "<IDPSSODescriptor ", `<IDPSSODescriptor WantAuthnRequestsSigned="true" `, 1))
	require.NoError(t, os.WriteFile(idp.MetadataFile, metadata, 0600))
	signed, err := NewSamlAuthorizer(t.Context(), verifier.flow, verifier.conf)
	require.NoError(t, err)
	_, target, err := signed.AuthenticationRequest(strings.Repeat("a", 43))
	require.NoError(t, err)
	location, err := url.Parse(target)
	require.NoError(t, err)
	require.Equal(t, "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256", location.Query().Get("SigAlg"))
	require.Equal(t, strings.Repeat("a", 43), location.Query().Get("RelayState"))
	signature, err := base64.StdEncoding.DecodeString(location.Query().Get("Signature"))
	require.NoError(t, err)
	input, _, found := strings.Cut(location.RawQuery, "&Signature=")
	require.True(t, found)
	digest := sha256.Sum256([]byte(input))
	require.NoError(t, rsa.VerifyPKCS1v15(&signer.Key.PublicKey, crypto.SHA256, digest[:], signature))
	require.Equal(t, &signer.Key.PublicKey, signed.SigningPublicKey())
	raw, err := signed.Metadata()
	require.NoError(t, err)
	require.Contains(t, string(raw), `AuthnRequestsSigned="true"`)
	require.Contains(t, string(raw), base64.StdEncoding.EncodeToString(signer.Certificate))
	require.NotContains(t, string(raw), `use="encryption"`)
	require.NotContains(t, string(raw), "PRIVATE")
	verifier.conf.SigningCertificateFile, verifier.conf.SigningKeyFile = "", ""
	_, err = NewSamlAuthorizer(t.Context(), verifier.flow, verifier.conf)
	require.ErrorContains(t, err, "requires signed SAML requests")
}

func TestSamlRejectsMismatchedAndExpiredSPKeyPairs(t *testing.T) {
	for _, mode := range []string{"mismatch", "expired"} {
		t.Run(mode, func(t *testing.T) {
			verifier, _ := samlVerifierFixture(t)
			signer := samltest.New(t)
			if mode == "expired" {
				cert, err := x509.ParseCertificate(signer.Certificate)
				require.NoError(t, err)
				cert.NotAfter = time.Now().Add(-time.Minute)
				signer.Certificate, err = x509.CreateCertificate(rand.Reader, cert, cert, &signer.Key.PublicKey, signer.Key)
				require.NoError(t, err)
			}
			verifier.conf.SigningCertificateFile, verifier.conf.SigningKeyFile = signer.WriteSigningPair(t)
			if mode == "mismatch" {
				other := samltest.New(t)
				_, verifier.conf.SigningKeyFile = other.WriteSigningPair(t)
			}
			_, err := NewSamlAuthorizer(t.Context(), verifier.flow, verifier.conf)
			require.Error(t, err)
			require.NotContains(t, err.Error(), verifier.conf.SigningKeyFile)
		})
	}
}
