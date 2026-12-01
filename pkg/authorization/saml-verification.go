package authorization

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/crewjam/saml"

	"github.com/engity-com/bifroest/pkg/authentication"
	"github.com/engity-com/bifroest/pkg/configuration"
	bcrypto "github.com/engity-com/bifroest/pkg/crypto"
	bnet "github.com/engity-com/bifroest/pkg/net"
	"github.com/engity-com/bifroest/pkg/sys"
)

const (
	samlAssertionNS = "urn:oasis:names:tc:SAML:2.0:assertion"
	samlProtocolNS  = "urn:oasis:names:tc:SAML:2.0:protocol"
	samlMetadataNS  = "urn:oasis:names:tc:SAML:2.0:metadata"
	samlSignatureNS = "http://www.w3.org/2000/09/xmldsig#"
	samlBearer      = "urn:oasis:names:tc:SAML:2.0:cm:bearer"
	SamlXMLLimit    = configuration.SamlMetadataLimit
	samlClockSkew   = 30 * time.Second
)

var errSamlVerification = errors.New("SAML response verification failed")

// SamlResult is produced only by VerifyResponse. It contains neither raw XML
// nor browser-supplied identity. Callers receive copies of mutable attributes.
type SamlResult struct {
	identity        authentication.Identity
	attributes      map[string][]string
	groups          []string
	nameID          saml.NameID
	authenticatedAt time.Time
	expiresAt       time.Time
}

func (this *SamlResult) Identity() authentication.Identity { return this.identity }
func (this *SamlResult) ExpiresAt() time.Time              { return this.expiresAt }

// SamlReplayCache is process-owned and shared across flows and reloads. Every
// insertion is atomic for the whole request/response/assertion triple. A full
// cache refuses authentication; it never evicts still-usable replay evidence.
type SamlReplayCache struct {
	mutex sync.Mutex
	used  map[[32]byte]time.Time
}

func (this *SamlReplayCache) consume(issuer, request, response, assertion string, now time.Time) error {
	this.mutex.Lock()
	defer this.mutex.Unlock()
	if this.used == nil {
		this.used = make(map[[32]byte]time.Time)
	}
	for key, expires := range this.used {
		if !now.Before(expires) {
			delete(this.used, key)
		}
	}
	var keys [3][32]byte
	for index, id := range []string{request, response, assertion} {
		encoded, _ := json.Marshal([]any{"saml-replay-v1", issuer, index, id})
		keys[index] = sha256.Sum256(encoded)
		if id == "" || !this.used[keys[index]].IsZero() {
			return errSamlVerification
		}
	}
	if len(this.used)+len(keys) > 12288 {
		return errors.New("SAML replay capacity unavailable")
	}
	// This outlives both our bounded issue window and the maximum login budget.
	for _, key := range keys {
		this.used[key] = now.Add(11 * time.Minute)
	}
	return nil
}

type samlXMLShape struct {
	root                xml.Name
	responseID          string
	requestID           string
	destination         string
	issueInstant        time.Time
	assertions          int
	assertionSignatures int
}

// Preflight only rejects unsupported/ambiguous shapes and bounds parser work.
// It never establishes trust. Identity is read only from the library's verified
// signed element, not by decoding these original bytes again.
func inspectSamlXML(raw []byte, response bool) (samlXMLShape, error) {
	var shape samlXMLShape
	if len(raw) == 0 || len(raw) > SamlXMLLimit {
		return shape, errSamlVerification
	}
	decoder := xml.NewDecoder(bytes.NewReader(raw))
	ids := make(map[string]bool)
	singletons := make(map[string]bool)
	var stack []xml.Name
	tokens, roots := 0, 0
	for {
		token, err := decoder.Token()
		if err == io.EOF {
			break
		}
		tokens++
		if err != nil || tokens > 20000 {
			return shape, errSamlVerification
		}
		switch token := token.(type) {
		case xml.Directive:
			return shape, errSamlVerification
		case xml.ProcInst:
			if token.Target != "xml" || roots != 0 {
				return shape, errSamlVerification
			}
		case xml.CharData:
			if len(stack) == 0 && strings.TrimSpace(string(token)) != "" {
				return shape, errSamlVerification
			}
		case xml.StartElement:
			if len(stack) >= 48 || len(token.Attr) > 64 {
				return shape, errSamlVerification
			}
			if len(stack) == 0 {
				roots++
				shape.root = token.Name
			}
			for _, attribute := range token.Attr {
				if len(attribute.Value) > 8192 {
					return shape, errSamlVerification
				}
				if strings.EqualFold(attribute.Name.Local, "id") {
					if attribute.Value == "" || ids[attribute.Value] {
						return shape, errSamlVerification
					}
					ids[attribute.Value] = true
				}
				if response && len(stack) == 0 && attribute.Name.Space == "" {
					switch attribute.Name.Local {
					case "ID":
						shape.responseID = attribute.Value
					case "InResponseTo":
						shape.requestID = attribute.Value
					case "Destination":
						shape.destination = attribute.Value
					case "IssueInstant":
						shape.issueInstant, err = time.Parse(time.RFC3339Nano, attribute.Value)
						if err != nil {
							return shape, errSamlVerification
						}
					}
				}
				if response && token.Name.Space == samlSignatureNS && attribute.Name.Local == "Algorithm" {
					switch token.Name.Local {
					case "SignatureMethod":
						if !samlSignatureAlgorithm(attribute.Value) {
							return shape, errSamlVerification
						}
					case "DigestMethod":
						if attribute.Value != "http://www.w3.org/2001/04/xmlenc#sha256" &&
							attribute.Value != "http://www.w3.org/2001/04/xmldsig-more#sha384" &&
							attribute.Value != "http://www.w3.org/2001/04/xmlenc#sha512" {
							return shape, errSamlVerification
						}
					}
				}
			}
			if response {
				if len(stack) > 0 {
					parent := stack[len(stack)-1]
					singleton := parent == (xml.Name{Space: samlProtocolNS, Local: "Response"}) &&
						(token.Name == (xml.Name{Space: samlAssertionNS, Local: "Issuer"}) ||
							token.Name == (xml.Name{Space: samlProtocolNS, Local: "Status"})) ||
						parent == (xml.Name{Space: samlAssertionNS, Local: "Assertion"}) &&
							token.Name.Space == samlAssertionNS &&
							(token.Name.Local == "Issuer" || token.Name.Local == "Conditions" || token.Name.Local == "Subject") ||
						parent == (xml.Name{Space: samlAssertionNS, Local: "Subject"}) &&
							token.Name == (xml.Name{Space: samlAssertionNS, Local: "NameID"})
					if singleton {
						key := parent.Space + ":" + parent.Local + "/" + token.Name.Space + ":" + token.Name.Local
						if singletons[key] {
							return shape, errSamlVerification
						}
						singletons[key] = true
					}
				}
				if len(stack) > 0 && stack[len(stack)-1] == (xml.Name{Space: samlAssertionNS, Local: "AttributeValue"}) {
					return shape, errSamlVerification
				}
				if token.Name.Space == samlAssertionNS {
					switch token.Name.Local {
					case "EncryptedAssertion", "EncryptedID", "EncryptedAttribute", "Advice":
						return shape, errSamlVerification
					case "Assertion":
						shape.assertions++
						if len(stack) != 1 {
							return shape, errSamlVerification
						}
					}
				}
				if token.Name == (xml.Name{Space: samlSignatureNS, Local: "Signature"}) &&
					len(stack) == 2 && stack[1] == (xml.Name{Space: samlAssertionNS, Local: "Assertion"}) {
					shape.assertionSignatures++
				}
			}
			stack = append(stack, token.Name)
		case xml.EndElement:
			if len(stack) == 0 {
				return shape, errSamlVerification
			}
			stack = stack[:len(stack)-1]
		}
	}
	if roots != 1 || len(stack) != 0 || response && (shape.root != (xml.Name{Space: samlProtocolNS, Local: "Response"}) ||
		shape.assertions != 1 || shape.assertionSignatures != 1) {
		return shape, errSamlVerification
	}
	return shape, nil
}

func (this *SamlAuthorizer) SigningPublicKey() crypto.PublicKey {
	if this.sp.Certificate == nil {
		return nil
	}
	return this.sp.Certificate.PublicKey
}

func samlSignatureAlgorithm(value string) bool {
	for _, suffix := range []string{"rsa-sha256", "rsa-sha384", "rsa-sha512", "ecdsa-sha256", "ecdsa-sha384", "ecdsa-sha512"} {
		if value == "http://www.w3.org/2001/04/xmldsig-more#"+suffix {
			return true
		}
	}
	return false
}

func readSamlFile(name string) ([]byte, error) {
	canonical, err := sys.CanonicalPath(name)
	if err != nil {
		return nil, errors.New("cannot resolve SAML configuration file")
	}
	info, err := os.Stat(canonical)
	if err != nil || !info.Mode().IsRegular() || info.Size() < 0 || info.Size() > SamlXMLLimit {
		return nil, errors.New("SAML configuration requires a bounded regular file")
	}
	file, err := sys.OpenFileForRotation(canonical)
	if err != nil {
		return nil, errors.New("cannot open SAML configuration file")
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil || !opened.Mode().IsRegular() || !os.SameFile(info, opened) {
		return nil, errors.New("SAML configuration file changed while opening")
	}
	raw, err := io.ReadAll(io.LimitReader(file, SamlXMLLimit+1))
	if err != nil || len(raw) > SamlXMLLimit {
		return nil, errors.New("invalid or oversized SAML configuration file")
	}
	after, err := file.Stat()
	if err != nil || opened.Size() != after.Size() || !opened.ModTime().Equal(after.ModTime()) {
		return nil, errors.New("SAML configuration file changed while reading")
	}
	return raw, nil
}

func samlSigningKeySupported(key crypto.PublicKey) bool {
	switch key := key.(type) {
	case *rsa.PublicKey:
		return key.N.BitLen() >= 2048
	case *ecdsa.PublicKey:
		return key.Curve.Params().BitSize >= 256
	default:
		return false
	}
}

func parseSamlSigningCertificate(value string) (*x509.Certificate, error) {
	der, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(value), ""))
	if err != nil {
		return nil, errors.New("invalid IdP signing certificate")
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, errors.New("invalid IdP signing certificate")
	}
	if !samlSigningKeySupported(cert.PublicKey) {
		return nil, errors.New("SAML signing keys require RSA with at least 2048 bits or ECDSA with at least 256 bits")
	}
	if cert.KeyUsage != 0 && cert.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return nil, errors.New("IdP signing certificate does not permit digital signatures")
	}
	return cert, nil
}

// Each verification gets a private, time-filtered trust set. Keep the loaded
// snapshot intact so preloaded rollover certificates can become valid later,
// without mutating metadata shared by concurrent logins.
func samlProviderForVerification(sp *saml.ServiceProvider, now time.Time) (*saml.ServiceProvider, error) {
	if sp == nil || sp.IDPMetadata == nil {
		return nil, errSamlVerification
	}
	metadata := *sp.IDPMetadata
	metadata.IDPSSODescriptors = slices.Clone(metadata.IDPSSODescriptors)
	usable := 0
	for index := range metadata.IDPSSODescriptors {
		role := &metadata.IDPSSODescriptors[index]
		keys := role.KeyDescriptors
		role.KeyDescriptors = nil
		for _, key := range keys {
			if key.Use != "" && key.Use != "signing" {
				continue
			}
			certificates := key.KeyInfo.X509Data.X509Certificates
			key.KeyInfo.X509Data.X509Certificates = nil
			for _, encoded := range certificates {
				cert, err := parseSamlSigningCertificate(encoded.Data)
				if err != nil {
					return nil, errSamlVerification
				}
				if !now.Before(cert.NotBefore) && now.Before(cert.NotAfter) {
					key.KeyInfo.X509Data.X509Certificates = append(key.KeyInfo.X509Data.X509Certificates, encoded)
					usable++
				}
			}
			if len(key.KeyInfo.X509Data.X509Certificates) != 0 {
				role.KeyDescriptors = append(role.KeyDescriptors, key)
			}
		}
	}
	if usable == 0 {
		return nil, errSamlVerification
	}
	verification := *sp
	verification.IDPMetadata = &metadata
	return &verification, nil
}

// Normalize every declaration to the same bounded XML/trust validation path.
// Direct certificates are PEM values, never paths, URLs or private key blocks.
func samlIDPXML(conf *configuration.AuthorizationSaml) ([]byte, error) {
	if conf.IDPFile != "" {
		return readSamlFile(conf.ResolveFile(conf.IDPFile))
	}
	idp := conf.IDP
	if idp.XML != "" {
		return []byte(idp.XML), nil
	}
	role := saml.IDPSSODescriptor{
		SingleSignOnServices: []saml.Endpoint{{Binding: saml.HTTPRedirectBinding, Location: idp.SSOURL}},
	}
	if idp.WantAuthnRequestsSigned {
		role.WantAuthnRequestsSigned = &idp.WantAuthnRequestsSigned
	}
	role.ProtocolSupportEnumeration = samlProtocolNS
	for _, certificate := range idp.SigningCertificates {
		raw := bytes.TrimSpace([]byte(certificate))
		block, rest := pem.Decode(raw)
		if !bytes.HasPrefix(raw, []byte("-----BEGIN CERTIFICATE-----")) ||
			block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 {
			return nil, errors.New("idp.signingCertificates requires one PEM certificate per list item")
		}
		role.KeyDescriptors = append(role.KeyDescriptors, saml.KeyDescriptor{
			Use: "signing", KeyInfo: saml.KeyInfo{X509Data: saml.X509Data{
				X509Certificates: []saml.X509Certificate{{Data: base64.StdEncoding.EncodeToString(block.Bytes)}},
			}},
		})
	}
	raw, err := xml.Marshal(saml.EntityDescriptor{EntityID: idp.EntityID, IDPSSODescriptors: []saml.IDPSSODescriptor{role}})
	if err != nil {
		return nil, errors.New("cannot normalize direct SAML IdP settings")
	}
	return raw, nil
}

func loadSamlProvider(conf *configuration.AuthorizationSaml) (*saml.ServiceProvider, error) {
	raw, err := samlIDPXML(conf)
	if err != nil {
		return nil, err
	}
	shape, err := inspectSamlXML(raw, false)
	if err != nil {
		return nil, errors.New("invalid SAML metadata")
	}
	var matches []saml.EntityDescriptor
	switch shape.root {
	case xml.Name{Space: samlMetadataNS, Local: "EntityDescriptor"}:
		var entity saml.EntityDescriptor
		if err := xml.Unmarshal(raw, &entity); err != nil {
			return nil, errors.New("invalid SAML metadata")
		}
		if len(entity.IDPSSODescriptors) != 0 {
			matches = append(matches, entity)
		}
	case xml.Name{Space: samlMetadataNS, Local: "EntitiesDescriptor"}:
		var aggregate saml.EntitiesDescriptor
		if err := xml.Unmarshal(raw, &aggregate); err != nil {
			return nil, errors.New("invalid SAML metadata")
		}
		var collect func(saml.EntitiesDescriptor, time.Time)
		collect = func(parent saml.EntitiesDescriptor, deadline time.Time) {
			if parent.ValidUntil != nil && (deadline.IsZero() || parent.ValidUntil.Before(deadline)) {
				deadline = *parent.ValidUntil
			}
			for _, entity := range parent.EntityDescriptors {
				if len(entity.IDPSSODescriptors) != 0 {
					if !deadline.IsZero() && (entity.ValidUntil.IsZero() || deadline.Before(entity.ValidUntil)) {
						entity.ValidUntil = deadline
					}
					matches = append(matches, entity)
				}
			}
			for _, child := range parent.EntitiesDescriptors {
				collect(child, deadline)
			}
		}
		collect(aggregate, time.Time{})
	}
	if len(matches) != 1 || len(matches[0].IDPSSODescriptors) != 1 {
		return nil, errors.New("SAML metadata must contain exactly one unambiguous IdP")
	}
	entity := &matches[0]
	role := &entity.IDPSSODescriptors[0]
	issuer, err := url.Parse(entity.EntityID)
	if err != nil || !issuer.IsAbs() || issuer.User != nil || issuer.Fragment != "" || len(entity.EntityID) > 1024 ||
		!slices.Contains(strings.Fields(role.ProtocolSupportEnumeration), samlProtocolNS) {
		return nil, errors.New("SAML metadata requires an absolute IdP entity ID and the SAML 2.0 protocol")
	}
	now := time.Now()
	if !entity.ValidUntil.IsZero() && !now.Before(entity.ValidUntil) ||
		role.ValidUntil != nil && !now.Before(*role.ValidUntil) {
		return nil, errors.New("expired SAML metadata")
	}
	certificates, usable := 0, 0
	for _, key := range role.KeyDescriptors {
		if key.Use != "" && key.Use != "signing" {
			continue
		}
		for _, encoded := range key.KeyInfo.X509Data.X509Certificates {
			certificates++
			cert, err := parseSamlSigningCertificate(encoded.Data)
			if err != nil {
				return nil, err
			}
			if !now.Before(cert.NotBefore) && now.Before(cert.NotAfter) {
				usable++
			}
		}
	}
	if usable == 0 || certificates > 8 {
		return nil, errors.New("SAML metadata needs one to eight trusted signing certificates, including a currently valid certificate")
	}
	acs, _ := url.Parse(conf.ACSURL())
	metadata, _ := url.Parse(conf.MetadataURL())
	if acs == nil || acs.Host == "" || metadata == nil || !bnet.IsBrowserTransportURL(acs) || conf.EffectiveEntityID() == "" {
		return nil, errors.New("SAML public endpoints have not been configured")
	}
	sp := &saml.ServiceProvider{
		EntityID: conf.EffectiveEntityID(), AcsURL: *acs, MetadataURL: *metadata, IDPMetadata: entity,
		RejectSHA1Signatures: true, RejectUnknownConditions: true, RejectExpiredIDPMetadata: true,
		LimitRelayStateLength:            true,
		AssertionConsumerServiceBindings: []string{saml.HTTPPostBinding},
	}
	if conf.SigningKeyFile != "" {
		certificate, err := readSamlFile(conf.ResolveFile(conf.SigningCertificateFile))
		if err != nil {
			return nil, err
		}
		keyPath, err := sys.CanonicalPath(conf.ResolveFile(conf.SigningKeyFile))
		if err != nil {
			return nil, errors.New("cannot resolve SAML SP signing key")
		}
		key, err := bcrypto.LoadServicePrivateKeyFile(keyPath, SamlXMLLimit)
		if err != nil {
			return nil, errors.New("cannot load protected SAML SP signing key")
		}
		// Accept only a bounded certificate PEM chain; never private material,
		// ignored prefixes or unrelated trailing PEM blocks.
		for remaining, count := bytes.TrimSpace(certificate), 0; len(remaining) != 0; count++ {
			if count >= 8 || !bytes.HasPrefix(remaining, []byte("-----BEGIN CERTIFICATE-----")) {
				return nil, errors.New("invalid SAML SP signing certificate")
			}
			block, rest := pem.Decode(remaining)
			if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
				return nil, errors.New("invalid SAML SP signing certificate")
			}
			cert, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				return nil, errors.New("invalid SAML SP signing certificate")
			}
			if count == 0 {
				sp.Certificate = cert
			}
			remaining = bytes.TrimSpace(rest)
		}
		sp.Key = key.ToSdk()
		if sp.Certificate == nil || sp.Key == nil || !samlSigningKeySupported(sp.Key.Public()) {
			return nil, errors.New("invalid SAML SP signing key pair")
		}
		public, err := bcrypto.PublicKeyFromSdk(sp.Certificate.PublicKey)
		if err != nil || !key.PublicKey().IsEqualTo(public) {
			return nil, errors.New("SAML SP signing certificate and key do not match")
		}
		if now.Before(sp.Certificate.NotBefore) || !now.Before(sp.Certificate.NotAfter) ||
			sp.Certificate.KeyUsage != 0 && sp.Certificate.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
			return nil, errors.New("SAML SP signing certificate is not valid for signing now")
		}
		switch sp.Certificate.PublicKeyAlgorithm {
		case x509.RSA:
			sp.SignatureMethod = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"
		case x509.ECDSA:
			sp.SignatureMethod = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256"
		default:
			return nil, errors.New("SAML request signing requires RSA or ECDSA")
		}
	}
	if role.WantAuthnRequestsSigned != nil && *role.WantAuthnRequestsSigned && sp.Key == nil {
		return nil, errors.New("IdP requires signed SAML requests; configure a separate SP signing key pair")
	}
	target, err := url.Parse(sp.GetSSOBindingLocation(saml.HTTPRedirectBinding))
	if err != nil || !bnet.IsBrowserTransportURL(target) || target.User != nil || target.Fragment != "" {
		return nil, errors.New("IdP requires a trusted HTTPS Redirect SSO endpoint")
	}
	if target.Scheme == "http" && acs.Scheme != "http" {
		return nil, errors.New("HTTP IdP endpoints are only permitted in explicit loopback development mode")
	}
	return sp, nil
}

// AuthenticationRequest stores the exact generated request ID, not merely a
// relay hint. RelayState remains an opaque independent transaction handle.
func (this *SamlAuthorizer) AuthenticationRequest(relay string) (string, string, error) {
	if len(relay) != 43 || !samlText(relay, 80) {
		return "", "", errSamlVerification
	}
	now := time.Now()
	if cert := this.sp.Certificate; cert != nil && (now.Before(cert.NotBefore) || !now.Before(cert.NotAfter)) {
		return "", "", errors.New("SAML SP signing certificate is not currently valid")
	}
	request, err := this.sp.MakeAuthenticationRequest(this.sp.GetSSOBindingLocation(saml.HTTPRedirectBinding), saml.HTTPRedirectBinding, saml.HTTPPostBinding)
	if err != nil {
		return "", "", errors.New("cannot create SAML authentication request")
	}
	target, err := request.Redirect(relay, this.sp)
	if err != nil {
		return "", "", errors.New("cannot sign SAML authentication request")
	}
	return request.ID, target.String(), nil
}

func (this *SamlAuthorizer) Metadata() ([]byte, error) {
	metadata := this.sp.Metadata()
	for index := range metadata.SPSSODescriptors {
		role := &metadata.SPSSODescriptors[index]
		keys := role.KeyDescriptors[:0]
		for _, key := range role.KeyDescriptors {
			if key.Use == "signing" {
				keys = append(keys, key)
			}
		}
		role.KeyDescriptors = keys
		role.AssertionConsumerServices = nil
		for index, location := range this.conf.ACSURLs() {
			role.AssertionConsumerServices = append(role.AssertionConsumerServices, saml.IndexedEndpoint{
				Binding: saml.HTTPPostBinding, Location: location, Index: index,
			})
		}
	}
	return xml.Marshal(metadata)
}

func samlText(value string, maximum int) bool {
	return len(value) <= maximum && utf8.ValidString(value) && !strings.ContainsFunc(value, unicode.IsControl)
}

// VerifyResponse does no network I/O. Only assertion-signed POST responses to
// one known request are accepted; a response signature is optional but, when
// present, is also checked by the library.
func (this *SamlAuthorizer) VerifyResponse(ctx context.Context, raw []byte, requestID string) (*SamlResult, error) {
	shape, err := inspectSamlXML(raw, true)
	now := time.Now()
	if err != nil || ctx.Err() != nil || requestID == "" || shape.requestID != requestID ||
		shape.responseID == "" || shape.destination != this.conf.ACSURL() ||
		shape.issueInstant.IsZero() || shape.issueInstant.After(now.Add(samlClockSkew)) ||
		shape.issueInstant.Before(now.Add(-90*time.Second)) {
		return nil, errSamlVerification
	}
	verification, err := samlProviderForVerification(this.sp, now)
	if err != nil {
		return nil, errSamlVerification
	}
	assertion, err := verification.ParseXMLResponse(raw, []string{requestID}, verification.AcsURL)
	if err != nil || ctx.Err() != nil {
		// Library errors can carry the complete assertion. Never wrap them.
		return nil, errSamlVerification
	}
	if assertion.ID == "" || assertion.Issuer.Value != this.sp.IDPMetadata.EntityID ||
		assertion.Subject == nil || assertion.Subject.NameID == nil ||
		assertion.Conditions == nil || len(assertion.AuthnStatements) != 1 ||
		len(assertion.Subject.SubjectConfirmations) != 1 ||
		assertion.IssueInstant.After(now.Add(samlClockSkew)) ||
		assertion.Conditions.NotBefore.After(now.Add(samlClockSkew)) ||
		assertion.Conditions.NotOnOrAfter.IsZero() ||
		!now.Before(assertion.Conditions.NotOnOrAfter.Add(samlClockSkew)) {
		return nil, errSamlVerification
	}
	confirmation := assertion.Subject.SubjectConfirmations[0]
	data := confirmation.SubjectConfirmationData
	if confirmation.Method != samlBearer || data == nil || data.InResponseTo != requestID ||
		data.Recipient != this.conf.ACSURL() || data.NotOnOrAfter.IsZero() ||
		!now.Before(data.NotOnOrAfter.Add(samlClockSkew)) || !data.NotBefore.IsZero() ||
		data.Address != "" {
		// The initial profile doesn't silently ignore address restrictions.
		return nil, errSamlVerification
	}
	statement := assertion.AuthnStatements[0]
	if statement.AuthnInstant.IsZero() || statement.AuthnInstant.After(now.Add(samlClockSkew)) {
		return nil, errSamlVerification
	}
	result := &SamlResult{
		attributes: make(map[string][]string), nameID: *assertion.Subject.NameID,
		authenticatedAt: statement.AuthnInstant,
		expiresAt:       statement.AuthnInstant.Add(this.conf.MaxAuthenticationAge.Native()),
	}
	if statement.SessionNotOnOrAfter != nil && statement.SessionNotOnOrAfter.Before(result.expiresAt) {
		result.expiresAt = *statement.SessionNotOnOrAfter
	}
	if !now.Before(result.expiresAt) {
		return nil, errSamlVerification
	}
	formats := make(map[string]string)
	values := 0
	for _, attributes := range assertion.AttributeStatements {
		for _, attribute := range attributes.Attributes {
			if attribute.Name == "" || !samlText(attribute.Name, 1024) || len(result.attributes) >= 128 {
				return nil, errSamlVerification
			}
			if _, duplicate := formats[attribute.Name]; duplicate {
				return nil, errSamlVerification
			}
			formats[attribute.Name] = attribute.NameFormat
			result.attributes[attribute.Name] = []string{}
			for _, value := range attribute.Values {
				values++
				if values > 1024 || value.Nil || value.NameID != nil || !samlText(value.Value, 4096) {
					return nil, errSamlVerification
				}
				result.attributes[attribute.Name] = append(result.attributes[attribute.Name], value.Value)
			}
		}
	}
	if name := this.conf.Attributes.Groups; name != "" {
		if format := this.conf.Attributes.GroupsNameFormat; format != "" && formats[name] != format {
			return nil, errSamlVerification
		}
		result.groups = append([]string{}, result.attributes[name]...)
	}
	nameID := result.nameID
	principal := nameID.Value
	var subject any = []string{"name-id", nameID.Format, nameID.NameQualifier, nameID.SPNameQualifier, nameID.SPProvidedID, nameID.Value}
	if name := this.conf.Subject.Attribute; name != "" {
		values := result.attributes[name]
		if len(values) != 1 || values[0] == "" ||
			this.conf.Subject.NameFormat != "" && formats[name] != this.conf.Subject.NameFormat {
			return nil, errSamlVerification
		}
		principal = values[0]
		subject = []string{"attribute", name, formats[name], values[0]}
	}
	if principal == "" || nameID.NameQualifier != "" && nameID.NameQualifier != this.sp.IDPMetadata.EntityID ||
		nameID.SPNameQualifier != "" && nameID.SPNameQualifier != this.sp.EntityID {
		return nil, errSamlVerification
	}
	encoded, _ := json.Marshal(subject)
	// A structured, protocol-labeled identity prevents NameID qualifier
	// collisions. Session reuse additionally requires credential provenance.
	result.identity = authentication.Identity{
		Principal: principal, Issuer: this.sp.IDPMetadata.EntityID,
		Subject: "saml:v1:" + base64.RawURLEncoding.EncodeToString(encoded),
	}
	if result.identity.Validate() != nil || ctx.Err() != nil {
		return nil, errSamlVerification
	}
	if err := this.replays.consume(this.sp.IDPMetadata.EntityID, requestID, shape.responseID, assertion.ID, now); err != nil {
		return nil, errSamlVerification
	}
	return result, nil
}

func (this *SamlResult) GetField(name string) (any, bool, error) {
	switch name {
	case "attributes":
		copy := make(map[string][]string, len(this.attributes))
		for name, values := range this.attributes {
			copy[name] = append([]string{}, values...)
		}
		return copy, true, nil
	case "groups":
		return append([]string{}, this.groups...), true, nil
	case "nameId":
		return this.nameID.Value, true, nil
	case "nameIdFormat":
		return this.nameID.Format, true, nil
	case "authenticatedAt":
		return this.authenticatedAt, true, nil
	case "expiresAt":
		return this.expiresAt, true, nil
	default:
		return nil, false, fmt.Errorf("unknown SAML field %q", name)
	}
}
