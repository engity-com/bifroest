package authorization

import (
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"encoding/xml"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/require"

	"github.com/engity-com/bifroest/internal/samltest"
	"github.com/engity-com/bifroest/pkg/configuration"
)

func samlCertificateValidity(t *testing.T, idp *samltest.Fixture, notBefore, notAfter time.Time) {
	t.Helper()
	cert, err := x509.ParseCertificate(idp.Certificate)
	require.NoError(t, err)
	cert.NotBefore, cert.NotAfter = notBefore, notAfter
	idp.Certificate, err = x509.CreateCertificate(rand.Reader, cert, cert, &idp.Key.PublicKey, idp.Key)
	require.NoError(t, err)
}

func samlCertificateConfiguration(t *testing.T, base *SamlAuthorizer, certificates []*samltest.Fixture, source string, sharedDescriptor bool) *configuration.AuthorizationSaml {
	t.Helper()
	conf := samlSourceConfiguration(t, base.conf, certificates[0], source)
	if source == "object" {
		conf.IDP.SigningCertificates = nil
		for _, idp := range certificates {
			conf.IDP.SigningCertificates = append(conf.IDP.SigningCertificates,
				string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: idp.Certificate})))
		}
		return conf
	}
	raw, err := xml.Marshal(base.sp.IDPMetadata)
	require.NoError(t, err)
	metadata := string(raw)
	for _, idp := range certificates[1:] {
		encoded := "<X509Certificate>" + base64.StdEncoding.EncodeToString(idp.Certificate) + "</X509Certificate>"
		if sharedDescriptor {
			require.Contains(t, metadata, "</X509Data>")
			metadata = strings.Replace(metadata, "</X509Data>", encoded+"</X509Data>", 1)
		} else {
			descriptor := `<KeyDescriptor use="signing"><KeyInfo xmlns="` + samlSignatureNS + `"><X509Data>` + encoded + `</X509Data></KeyInfo></KeyDescriptor>`
			metadata = strings.Replace(metadata, "</IDPSSODescriptor>", descriptor+"</IDPSSODescriptor>", 1)
		}
	}
	if source == "inline" {
		conf.IDP.XML = metadata
	} else {
		require.NoError(t, os.WriteFile(certificates[0].MetadataFile, []byte(metadata), 0600))
	}
	return conf
}

func samlWithoutKeyInfo(t *testing.T, raw []byte) []byte {
	t.Helper()
	document := etree.NewDocument()
	require.NoError(t, document.ReadFromBytes(raw))
	var strip func(*etree.Element)
	strip = func(element *etree.Element) {
		for _, child := range element.ChildElements() {
			if element.Tag == "Signature" && element.NamespaceURI() == samlSignatureNS &&
				child.Tag == "KeyInfo" && child.NamespaceURI() == samlSignatureNS {
				element.RemoveChild(child)
			} else {
				strip(child)
			}
		}
	}
	strip(document.Root())
	result, err := document.WriteToBytes()
	require.NoError(t, err)
	return result
}

func TestSamlMixedValiditySigningCertificates(t *testing.T) {
	base, current := samlVerifierFixture(t)
	now := time.Now()
	expired, future, overlap := samltest.New(t), samltest.New(t), samltest.New(t)
	samlCertificateValidity(t, expired, now.Add(-2*time.Hour), now.Add(-time.Hour))
	samlCertificateValidity(t, future, now.Add(time.Hour), now.Add(2*time.Hour))
	for _, idp := range []*samltest.Fixture{expired, future, overlap} {
		idp.Issuer = current.Issuer
	}
	certificates := []*samltest.Fixture{current, expired, future, overlap}
	for _, source := range []string{"file", "inline", "object"} {
		for _, shared := range []bool{false, true} {
			if source == "object" && shared {
				continue
			}
			name := source + "/separate-descriptors"
			if shared {
				name = source + "/shared-descriptor"
			}
			t.Run(name, func(t *testing.T) {
				conf := samlCertificateConfiguration(t, base, certificates, source, shared)
				verifier, err := NewSamlAuthorizer(t.Context(), base.flow, conf)
				require.NoError(t, err)
				for _, signer := range []struct {
					name    string
					idp     *samltest.Fixture
					allowed bool
				}{
					{"current", current, true},
					{"expired", expired, false},
					{"future", future, false},
					{"overlap", overlap, true},
				} {
					for _, keyInfo := range []bool{true, false} {
						name := signer.name + "/with-key-info"
						if !keyInfo {
							name = signer.name + "/without-key-info"
						}
						t.Run(name, func(t *testing.T) {
							response := signer.idp.Response(t, conf, name, signer.idp.Assertion(conf, name), true)
							if !keyInfo {
								response = samlWithoutKeyInfo(t, response)
							}
							result, err := verifier.VerifyResponse(t.Context(), response, name)
							if signer.allowed {
								require.NoError(t, err)
								require.NotNil(t, result)
							} else {
								require.ErrorIs(t, err, errSamlVerification)
								require.Nil(t, result)
							}
						})
					}
				}
			})
		}
	}
}

func samlRolloverFixture(t *testing.T) (*SamlAuthorizer, *samltest.Fixture, *samltest.Fixture, time.Time) {
	t.Helper()
	base, current := samlVerifierFixture(t)
	next := samltest.New(t)
	next.Issuer = current.Issuer
	rollover := time.Now().Truncate(time.Second).Add(time.Minute)
	samlCertificateValidity(t, current, rollover.Add(-time.Hour), rollover)
	samlCertificateValidity(t, next, rollover, rollover.Add(time.Minute))
	current.WriteMetadata(t)
	base, err := NewSamlAuthorizer(t.Context(), base.flow, base.conf)
	require.NoError(t, err)
	return base, current, next, rollover
}

func TestSamlSigningCertificateValidityBoundariesAndPrivateSnapshots(t *testing.T) {
	base, current, next, rollover := samlRolloverFixture(t)
	currentData := base64.StdEncoding.EncodeToString(current.Certificate)
	nextData := base64.StdEncoding.EncodeToString(next.Certificate)
	for _, source := range []string{"file", "inline", "object"} {
		for _, shared := range []bool{false, true} {
			if source == "object" && shared {
				continue
			}
			t.Run(fmt.Sprintf("%s/shared=%t", source, shared), func(t *testing.T) {
				conf := samlCertificateConfiguration(t, base, []*samltest.Fixture{current, next}, source, shared)
				verifier, err := NewSamlAuthorizer(t.Context(), base.flow, conf)
				require.NoError(t, err)
				original, err := xml.Marshal(verifier.sp.IDPMetadata)
				require.NoError(t, err)
				for _, tc := range []struct {
					name string
					at   time.Time
					want []string
				}{
					{"before-not-before", rollover.Add(-time.Hour - time.Nanosecond), nil},
					{"at-not-before", rollover.Add(-time.Hour), []string{currentData}},
					{"before-rollover", rollover.Add(-time.Nanosecond), []string{currentData}},
					{"at-rollover", rollover, []string{nextData}},
					{"before-not-after", rollover.Add(time.Minute - time.Nanosecond), []string{nextData}},
					{"at-not-after", rollover.Add(time.Minute), nil},
				} {
					t.Run(tc.name, func(t *testing.T) {
						snapshot, err := samlProviderForVerification(verifier.sp, tc.at)
						if tc.want == nil {
							require.ErrorIs(t, err, errSamlVerification)
							require.Nil(t, snapshot)
						} else {
							require.NoError(t, err)
							require.NotSame(t, verifier.sp, snapshot)
							require.NotSame(t, verifier.sp.IDPMetadata, snapshot.IDPMetadata)
							var actual []string
							for _, key := range snapshot.IDPMetadata.IDPSSODescriptors[0].KeyDescriptors {
								for _, cert := range key.KeyInfo.X509Data.X509Certificates {
									actual = append(actual, cert.Data)
								}
							}
							require.Equal(t, tc.want, actual)
							// Mutating every copied layer must leave the loaded trust set intact.
							snapshot.IDPMetadata.EntityID = "changed"
							role := &snapshot.IDPMetadata.IDPSSODescriptors[0]
							role.ProtocolSupportEnumeration = "changed"
							role.KeyDescriptors[0].Use = "changed"
							role.KeyDescriptors[0].KeyInfo.X509Data.X509Certificates[0].Data = "changed"
						}
						unchanged, err := xml.Marshal(verifier.sp.IDPMetadata)
						require.NoError(t, err)
						require.Equal(t, original, unchanged)
					})
				}
			})
		}
	}
}

func TestSamlSigningCertificateRolloverRechecksLoadedTrustAtEveryLogin(t *testing.T) {
	for _, source := range []string{"file", "inline", "object"} {
		t.Run(source, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				base, current, next, rollover := samlRolloverFixture(t)
				conf := samlCertificateConfiguration(t, base, []*samltest.Fixture{current, next}, source, source != "object")
				verifier, err := NewSamlAuthorizer(t.Context(), base.flow, conf)
				require.NoError(t, err)
				original, err := xml.Marshal(verifier.sp.IDPMetadata)
				require.NoError(t, err)
				for phase := range 3 {
					if phase > 0 {
						synctest.Sleep(time.Until(rollover.Add(time.Duration(phase-1) * time.Minute)))
					}
					for index, signer := range []*samltest.Fixture{current, next} {
						for _, keyInfo := range []bool{true, false} {
							request := fmt.Sprintf("phase-%d-signer-%d-key-info-%t", phase, index, keyInfo)
							response := signer.Response(t, conf, request, signer.Assertion(conf, request), true)
							if !keyInfo {
								response = samlWithoutKeyInfo(t, response)
							}
							result, err := verifier.VerifyResponse(t.Context(), response, request)
							if phase == index {
								require.NoError(t, err, request)
								require.NotNil(t, result, request)
							} else {
								require.ErrorIs(t, err, errSamlVerification, request)
								require.Nil(t, result, request)
							}
						}
					}
					unchanged, err := xml.Marshal(verifier.sp.IDPMetadata)
					require.NoError(t, err)
					require.Equal(t, original, unchanged, "verification must retain preloaded future certificates")
				}
			})
		})
	}
}

func TestSamlParallelLoginsKeepLoadedSigningCertificatesImmutable(t *testing.T) {
	base, current, next, _ := samlRolloverFixture(t)
	conf := samlCertificateConfiguration(t, base, []*samltest.Fixture{current, next}, "object", false)
	verifier, err := NewSamlAuthorizer(t.Context(), base.flow, conf)
	require.NoError(t, err)
	original, err := xml.Marshal(verifier.sp.IDPMetadata)
	require.NoError(t, err)
	type login struct {
		request  string
		response []byte
		allowed  bool
	}
	var inputs []login
	for index := range 16 {
		for signerIndex, signer := range []*samltest.Fixture{current, next} {
			request := fmt.Sprintf("parallel-%d-signer-%d", index, signerIndex)
			response := signer.Response(t, conf, request, signer.Assertion(conf, request), true)
			if index%2 == 0 {
				response = samlWithoutKeyInfo(t, response)
			}
			inputs = append(inputs, login{request, response, signerIndex == 0})
		}
	}
	results := make(chan error, len(inputs))
	var workers sync.WaitGroup
	for _, input := range inputs {
		workers.Go(func() {
			result, err := verifier.VerifyResponse(t.Context(), input.response, input.request)
			if input.allowed {
				if err != nil || result == nil {
					results <- fmt.Errorf("valid parallel login rejected: %s", input.request)
				}
			} else if err != errSamlVerification || result != nil {
				results <- fmt.Errorf("future parallel signer not rejected: %s", input.request)
			}
		})
	}
	workers.Wait()
	close(results)
	for err := range results {
		require.NoError(t, err)
	}
	unchanged, err := xml.Marshal(verifier.sp.IDPMetadata)
	require.NoError(t, err)
	require.Equal(t, original, unchanged)
}
