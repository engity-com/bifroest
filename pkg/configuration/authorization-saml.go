package configuration

import (
	"fmt"
	stdnet "net"
	"net/url"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/engity-com/bifroest/pkg/common"
	bnet "github.com/engity-com/bifroest/pkg/net"
)

const (
	SamlBrowserPrefix = "/login/saml/"
	SamlMetadataLimit = 256 << 10
)

var _ = RegisterAuthorizationV(func() AuthorizationV { return &AuthorizationSaml{} })

// AuthorizationSaml configures SP-initiated Redirect/POST browser SSO.
// Authentication age is deliberately required: assertion acceptance windows,
// local session lifetimes and OAuth refresh policies are different contracts.
type AuthorizationSaml struct {
	EntityID               string          `yaml:"entityId,omitempty"`
	Domain                 string          `yaml:"domain,omitempty"`
	PathPrefix             *string         `yaml:"pathPrefix,omitempty"`
	IDP                    *SamlIDP        `yaml:"idp,omitempty"`
	IDPFile                string          `yaml:"idpFile,omitempty"`
	Subject                SamlSubject     `yaml:"subject,omitempty"`
	Attributes             SamlAttributes  `yaml:"attributes,omitempty"`
	SigningCertificateFile string          `yaml:"signingCertificateFile,omitempty"`
	SigningKeyFile         string          `yaml:"signingKeyFile,omitempty"`
	LoginTimeout           common.Duration `yaml:"loginTimeout,omitempty"`
	MaxAuthenticationAge   common.Duration `yaml:"maxAuthenticationAge"`
	origin, prefix         string
	flow                   FlowName
	baseDirectory          string
	entityID               string
	acsURLs                []string
}

// XML and direct settings are alternative declarations, never merged.
type SamlIDP struct {
	XML                     string   `yaml:"-"`
	EntityID                string   `yaml:"entityId"`
	SSOURL                  string   `yaml:"ssoUrl"`
	SigningCertificates     []string `yaml:"signingCertificates"`
	WantAuthnRequestsSigned bool     `yaml:"wantAuthnRequestsSigned,omitempty"`
}

// An absent attribute selects NameID, including its format and qualifiers.
type SamlSubject struct {
	Attribute  string `yaml:"attribute,omitempty"`
	NameFormat string `yaml:"nameFormat,omitempty"`
}

type SamlAttributes struct {
	Groups           string `yaml:"groups,omitempty"`
	GroupsNameFormat string `yaml:"groupsNameFormat,omitempty"`
}

func (this *AuthorizationSaml) SetDefaults() error {
	*this = AuthorizationSaml{LoginTimeout: common.DurationOf(2 * time.Minute)}
	return nil
}

func (this *AuthorizationSaml) Trim() error {
	this.EntityID = strings.TrimSpace(this.EntityID)
	this.Domain = strings.TrimSpace(this.Domain)
	this.IDPFile = strings.TrimSpace(this.IDPFile)
	if this.IDP != nil {
		this.IDP.EntityID = strings.TrimSpace(this.IDP.EntityID)
		this.IDP.SSOURL = strings.TrimSpace(this.IDP.SSOURL)
	}
	this.SigningCertificateFile = strings.TrimSpace(this.SigningCertificateFile)
	this.SigningKeyFile = strings.TrimSpace(this.SigningKeyFile)
	return this.Validate()
}

func (this *AuthorizationSaml) Validate() error {
	if this.EntityID != "" && !validSamlEntityID(this.EntityID) {
		return fmt.Errorf("[entityId] requires an absolute entity identifier without credentials or fragment")
	}
	if (this.IDP != nil) == (this.IDPFile != "") {
		return fmt.Errorf("configure exactly one of idp or idpFile")
	}
	if strings.Contains(this.IDPFile, "://") || strings.HasPrefix(this.IDPFile, "<") {
		return fmt.Errorf("[idpFile] requires a local XML metadata file path, not XML or a URL")
	}
	if this.IDP != nil {
		if err := this.IDP.Validate(); err != nil {
			return fmt.Errorf("[idp] %w", err)
		}
	}
	if this.Domain != "" {
		if _, err := (HttpDomains{this.Domain}).Canonical(); err != nil {
			return fmt.Errorf("[domain] must be an HTTP domain without scheme, port or path")
		}
	}
	if this.PathPrefix != nil && *this.PathPrefix != "<default>" {
		if err := ValidateHttpPathPrefix(*this.PathPrefix); err != nil {
			return fmt.Errorf("[pathPrefix] %w", err)
		}
	}
	if (this.SigningKeyFile == "") != (this.SigningCertificateFile == "") {
		return fmt.Errorf("signingKeyFile and signingCertificateFile must be configured together")
	}
	if this.Subject.Attribute == "" && this.Subject.NameFormat != "" {
		return fmt.Errorf("[subject.nameFormat] requires subject.attribute")
	}
	if this.Attributes.Groups == "" && this.Attributes.GroupsNameFormat != "" {
		return fmt.Errorf("[attributes.groupsNameFormat] requires attributes.groups")
	}
	if age := this.MaxAuthenticationAge.Native(); age <= 0 || age > 30*24*time.Hour {
		return fmt.Errorf("[maxAuthenticationAge] explicitly required; must be positive and at most 720h")
	}
	if timeout := this.LoginTimeout.Native(); timeout <= 0 || timeout > 10*time.Minute {
		return fmt.Errorf("[loginTimeout] must be positive and at most 10m")
	}
	return nil
}

func (this *AuthorizationSaml) UnmarshalYAML(node *yaml.Node) error {
	return unmarshalYAML(this, node, func(target *AuthorizationSaml, node *yaml.Node) error {
		type raw AuthorizationSaml
		if err := rejectUnknownConfigurationFields(node, (*raw)(target), "type", "principal"); err != nil {
			return err
		}
		fields, err := effectiveHttpFields(node)
		if err != nil {
			return err
		}
		idp, hasIDP := fields["idp"]
		file, hasFile := fields["idpFile"]
		if hasIDP == hasFile {
			return fmt.Errorf("configure exactly one of idp or idpFile")
		}
		if hasIDP && idp.Tag == "!!null" {
			return fmt.Errorf("[idp] requires XML or an IdP object")
		}
		if hasFile && (file.Kind != yaml.ScalarNode || file.Tag != "!!str" || strings.TrimSpace(file.Value) == "") {
			return fmt.Errorf("[idpFile] requires a local XML metadata file path")
		}
		return node.Decode((*raw)(target))
	})
}

func (this *SamlIDP) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind == yaml.ScalarNode && node.Tag == "!!str" {
		*this = SamlIDP{XML: node.Value}
		if strings.TrimSpace(this.XML) == "" {
			return fmt.Errorf("idp requires inline XML, not an empty string")
		}
		return this.Validate()
	}
	type raw SamlIDP
	if err := rejectUnknownConfigurationFields(node, (*raw)(this)); err != nil {
		return err
	}
	return node.Decode((*raw)(this))
}

func (this SamlIDP) MarshalYAML() (any, error) {
	if this.XML != "" {
		return this.XML, nil
	}
	type raw SamlIDP
	return raw(this), nil
}

func validSamlEntityID(value string) bool {
	u, err := url.Parse(value)
	return err == nil && u.IsAbs() && u.Fragment == "" && u.User == nil && len(value) <= 1024
}

func (this *SamlIDP) Validate() error {
	if this.XML != "" {
		if this.EntityID != "" || this.SSOURL != "" || len(this.SigningCertificates) != 0 || this.WantAuthnRequestsSigned {
			return fmt.Errorf("inline XML cannot be combined with direct IdP settings")
		}
		if len(this.XML) > SamlMetadataLimit || !strings.HasPrefix(strings.TrimSpace(this.XML), "<") {
			return fmt.Errorf("idp string requires bounded inline XML, not a path or URL")
		}
		return nil
	}
	if !validSamlEntityID(this.EntityID) {
		return fmt.Errorf("[entityId] requires an absolute IdP identifier without credentials or fragment")
	}
	u, err := url.Parse(this.SSOURL)
	if err != nil || !bnet.IsBrowserTransportURL(u) || u.User != nil || u.Fragment != "" || len(this.SSOURL) > 8192 {
		return fmt.Errorf("[ssoUrl] requires a trusted HTTPS Redirect SSO endpoint")
	}
	size := 0
	for _, certificate := range this.SigningCertificates {
		size += len(certificate)
	}
	if len(this.SigningCertificates) < 1 || len(this.SigningCertificates) > 8 || size > SamlMetadataLimit {
		return fmt.Errorf("[signingCertificates] requires one to eight bounded PEM certificates")
	}
	return nil
}

func (this *SamlSubject) UnmarshalYAML(node *yaml.Node) error {
	type raw SamlSubject
	if err := rejectUnknownConfigurationFields(node, (*raw)(this)); err != nil {
		return err
	}
	return node.Decode((*raw)(this))
}

func (this *SamlAttributes) UnmarshalYAML(node *yaml.Node) error {
	type raw SamlAttributes
	if err := rejectUnknownConfigurationFields(node, (*raw)(this)); err != nil {
		return err
	}
	return node.Decode((*raw)(this))
}

func (this AuthorizationSaml) IsEqualTo(other any) bool {
	var value *AuthorizationSaml
	switch v := other.(type) {
	case AuthorizationSaml:
		value = &v
	case *AuthorizationSaml:
		value = v
	}
	if value == nil {
		return false
	}
	left, right := this, *value
	idpEqual := left.IDP == nil && right.IDP == nil
	if left.IDP != nil && right.IDP != nil {
		idpEqual = left.IDP.XML == right.IDP.XML && left.IDP.EntityID == right.IDP.EntityID &&
			left.IDP.SSOURL == right.IDP.SSOURL && left.IDP.WantAuthnRequestsSigned == right.IDP.WantAuthnRequestsSigned &&
			slices.Equal(left.IDP.SigningCertificates, right.IDP.SigningCertificates)
	}
	prefixEqual := left.PathPrefix == nil && right.PathPrefix == nil ||
		left.PathPrefix != nil && right.PathPrefix != nil && *left.PathPrefix == *right.PathPrefix
	// Compare declarations, not root-derived runtime values.
	return idpEqual && prefixEqual &&
		left.EntityID == right.EntityID && left.Domain == right.Domain && left.IDPFile == right.IDPFile &&
		left.Subject == right.Subject && left.Attributes == right.Attributes &&
		left.SigningCertificateFile == right.SigningCertificateFile && left.SigningKeyFile == right.SigningKeyFile &&
		left.LoginTimeout == right.LoginTimeout && left.MaxAuthenticationAge == right.MaxAuthenticationAge
}

func (AuthorizationSaml) Types() []string                   { return []string{"saml"} }
func (AuthorizationSaml) FeatureFlags() []string            { return []string{"saml"} }
func (this *AuthorizationSaml) Origin() string              { return this.origin }
func (this *AuthorizationSaml) EffectivePathPrefix() string { return this.prefix }
func (this *AuthorizationSaml) EffectiveEntityID() string {
	if this.EntityID != "" {
		return this.EntityID
	}
	return this.entityID
}
func (this *AuthorizationSaml) ACSURLs() []string { return slices.Clone(this.acsURLs) }
func (this *AuthorizationSaml) ACSPath() string {
	return SamlBrowserPrefix + this.flow.String() + "/acs"
}
func (this *AuthorizationSaml) MetadataPath() string {
	return SamlBrowserPrefix + this.flow.String() + "/metadata"
}
func (this *AuthorizationSaml) ACSURL() string {
	return this.origin + this.prefix + this.ACSPath()
}
func (this *AuthorizationSaml) MetadataURL() string {
	return this.origin + this.prefix + this.MetadataPath()
}
func (this *AuthorizationSaml) ResolveFile(name string) string {
	if filepath.IsAbs(name) {
		return name
	}
	return filepath.Join(this.baseDirectory, name)
}

func (this *Configuration) validateSamlDomains() error {
	type sharedEntity struct {
		name  string
		flows []*AuthorizationSaml
	}
	entities := make(map[string]*sharedEntity)
	for _, flow := range this.Flows {
		conf, ok := flow.Authorization.V.(*AuthorizationSaml)
		if !ok {
			continue
		}
		if !this.Http.IsEnabled() || !this.Http.LoginFlow.IsEnabled() {
			return fmt.Errorf("[flows][%s] SAML requires HTTP and http.loginFlow.enabled", flow.Name)
		}
		domains, err := this.Http.Domains.Canonical()
		if err != nil || len(domains) == 0 || len(this.Http.Addresses) == 0 {
			return fmt.Errorf("[flows][%s] SAML requires configured HTTP domains and a listener", flow.Name)
		}
		host := domains[0]
		if conf.Domain != "" {
			host, err = bnet.CanonicalHttpHost(conf.Domain)
			if err != nil || !slices.Contains(domains, host) {
				return fmt.Errorf("[flows][%s] SAML domain is not a configured HTTP domain", flow.Name)
			}
		}
		conf.prefix = this.Http.Upstream.DefaultPrefix
		if conf.PathPrefix != nil && *conf.PathPrefix != "<default>" {
			conf.prefix = *conf.PathPrefix
		}
		if conf.prefix != "" && !this.Http.Upstream.IsReverseProxy() {
			return fmt.Errorf("[flows][%s] SAML pathPrefix requires reverseProxy mode", flow.Name)
		}
		port := int(this.Http.Upstream.DefaultPort)
		if port == 0 && this.Http.Upstream.IsReverseProxy() {
			port = 443
		}
		if port == 0 {
			address, ok := this.Http.Addresses[0].Get().(*stdnet.TCPAddr)
			if !ok || address.Port <= 0 {
				return fmt.Errorf("[flows][%s] SAML requires a fixed public HTTP port", flow.Name)
			}
			port = address.Port
		}
		scheme, defaultPort := "https", 443
		if this.Http.IsLoopbackHttp() {
			scheme, defaultPort = "http", 80
		}
		if port != defaultPort {
			host += ":" + strconv.Itoa(port)
		}
		conf.origin, conf.flow = scheme+"://"+host, flow.Name
		conf.baseDirectory = filepath.Dir(this.Filename)
		name, global := flow.Name.String(), ""
		if flow.Authorization.resolved {
			global = flow.Authorization.Reference
			if global == "" {
				global = "default"
			}
			name = global
		}
		conf.entityID = conf.origin + conf.prefix + "/saml/" + url.PathEscape(name)
		if !validSamlEntityID(conf.EffectiveEntityID()) {
			return fmt.Errorf("[flows][%s] derived SAML entityId is invalid; configure an explicit entityId", flow.Name)
		}
		entity := entities[conf.EffectiveEntityID()]
		if entity == nil {
			entity = &sharedEntity{name: global}
			entities[conf.EffectiveEntityID()] = entity
		} else if global == "" || global != entity.name {
			return fmt.Errorf("[flows][%s] SAML entityId collides with another authorization", flow.Name)
		}
		entity.flows = append(entity.flows, conf)
	}
	for _, entity := range entities {
		urls := make([]string, 0, len(entity.flows))
		for _, conf := range entity.flows {
			urls = append(urls, conf.ACSURL())
		}
		slices.Sort(urls)
		for _, conf := range entity.flows {
			conf.acsURLs = urls
		}
	}
	return nil
}
