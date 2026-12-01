package configuration

import (
	"io"
	"os"

	"gopkg.in/yaml.v3"

	"github.com/engity-com/bifroest/pkg/common"
	"github.com/engity-com/bifroest/pkg/errors"
	"github.com/engity-com/bifroest/pkg/sys"
	"github.com/engity-com/bifroest/pkg/template"
)

var (
	DefaultStartMessage = template.MustNewString("")
)

type Configuration struct {
	Environments   Environments   `yaml:"environments,omitempty"`
	Authorizations Authorizations `yaml:"authorizations,omitempty"`
	Auditlogs      Auditlogs      `yaml:"auditlogs,omitempty"`

	Ssh Ssh `yaml:"ssh"`

	Http       *Http          `yaml:"http,omitempty"`
	Monitoring *Monitoring    `yaml:"monitoring,omitempty"`
	Tls        TlsDefinitions `yaml:"tls,omitempty"`

	// Session defines how new and existing sessions (a connection relates to) should be treated by the service.
	// These session should not be mixed up with [ssh sessions].
	//
	// [ssh sessions]: https://datatracker.ietf.org/doc/html/rfc4254#section-6
	Session Session `yaml:"session"`

	Flows Flows `yaml:"flows"`

	HouseKeeping HouseKeeping `yaml:"housekeeping"`

	Alternatives Alternatives `yaml:"alternatives"`

	StartMessage template.String `yaml:"startMessage,omitempty"`

	Filename string `yaml:"-"`
}

func (this *Configuration) SetDefaults() error {
	return setDefaults(this,
		func(v *Configuration) (string, defaulter) { return "environments", &v.Environments },
		func(v *Configuration) (string, defaulter) { return "authorizations", &v.Authorizations },
		func(v *Configuration) (string, defaulter) { return "auditlogs", &v.Auditlogs },
		func(v *Configuration) (string, defaulter) { return "ssh", &v.Ssh },
		fixedDefault("http", func(v *Configuration) **Http { return &v.Http }, (*Http)(nil)),
		fixedDefault("monitoring", func(v *Configuration) **Monitoring { return &v.Monitoring }, (*Monitoring)(nil)),
		func(v *Configuration) (string, defaulter) { return "tls", &v.Tls },
		func(v *Configuration) (string, defaulter) { return "session", &v.Session },
		func(v *Configuration) (string, defaulter) { return "flows", &v.Flows },
		func(v *Configuration) (string, defaulter) { return "houseKeeping", &v.HouseKeeping },
		func(v *Configuration) (string, defaulter) { return "alternatives", &v.Alternatives },
		fixedDefault("startMessage", func(v *Configuration) *template.String { return &v.StartMessage }, DefaultStartMessage),
	)
}

func (this *Configuration) Trim() error {
	if err := this.Tls.Trim(); err != nil {
		return errors.Config.Newf("[tls] %w", err)
	}
	if err := this.resolveTlsReferences(); err != nil {
		return err
	}
	if err := this.Environments.Trim(); err != nil {
		return errors.Config.Newf("[environments] %w", err)
	}
	if err := this.Authorizations.Trim(); err != nil {
		return errors.Config.Newf("[authorizations] %w", err)
	}
	if err := this.resolveFlowReferences(); err != nil {
		return err
	}
	return trim(this,
		func(v *Configuration) (string, trimmer) { return "auditlogs", &v.Auditlogs },
		func(v *Configuration) (string, trimmer) { return "ssh", &v.Ssh },
		func(v *Configuration) (string, trimmer) { return "http", v.Http },
		func(v *Configuration) (string, trimmer) { return "monitoring", v.Monitoring },
		func(v *Configuration) (string, trimmer) { return "session", &v.Session },
		func(v *Configuration) (string, trimmer) { return "flows", &v.Flows },
		func(v *Configuration) (string, trimmer) { return "houseKeeping", &v.HouseKeeping },
		func(v *Configuration) (string, trimmer) { return "alternatives", &v.Alternatives },
		noopTrim[Configuration]("startMessage"),
	)
}

func (this *Configuration) Validate() error {
	if err := this.resolveTlsReferences(); err != nil {
		return err
	}
	if err := this.Environments.Validate(); err != nil {
		return errors.Config.Newf("[environments] %w", err)
	}
	if err := this.Authorizations.Validate(); err != nil {
		return errors.Config.Newf("[authorizations] %w", err)
	}
	if err := this.resolveFlowReferences(); err != nil {
		return err
	}
	if err := validate(this,
		func(v *Configuration) (string, validator) { return "auditlogs", &v.Auditlogs },
		func(v *Configuration) (string, validator) { return "ssh", &v.Ssh },
		func(v *Configuration) (string, validator) { return "http", v.Http },
		func(v *Configuration) (string, validator) { return "monitoring", v.Monitoring },
		func(v *Configuration) (string, validator) { return "session", &v.Session },
		func(v *Configuration) (string, validator) { return "flows", &v.Flows },
		notZeroValidate("flows", func(v *Configuration) *Flows { return &v.Flows }),
		func(v *Configuration) (string, validator) { return "houseKeeping", &v.HouseKeeping },
		func(v *Configuration) (string, validator) { return "alternatives", &v.Alternatives },
		func(v *Configuration) (string, validator) { return "startMessage", &v.StartMessage },
	); err != nil {
		return err
	}
	if err := this.validateTlsListener(); err != nil {
		return err
	}
	if err := this.validateAuditlogReferences(); err != nil {
		return err
	}
	if this.Http.IsEnabled() && this.Http.WebUi.IsEnabled() {
		if err := this.Flows.ValidateHttpDiscovery(this.Http.Domains); err != nil {
			return errors.Config.Newf("[http][domains] invalid flow discovery: %w", err)
		}
	}
	if err := this.validateOidcDomains(); err != nil {
		return err
	}
	if err := this.validateSamlDomains(); err != nil {
		return err
	}
	return this.validateRecordingSessionStoragePathOverlaps()
}

func (this *Configuration) validateAuditlogReferences() error {
	configuredAuditlogs := make(map[AuditlogName]struct{}, len(this.Auditlogs))
	for _, auditlog := range this.Auditlogs {
		configuredAuditlogs[auditlog.Name] = struct{}{}
	}
	for index, flow := range this.Flows {
		if flow.Auditlog == "" {
			continue
		}
		if _, exists := configuredAuditlogs[flow.Auditlog]; !exists {
			return errors.Config.Newf("[flows][%d][auditlog] references unknown auditlog %q", index, flow.Auditlog)
		}
	}
	return nil
}

func (this *Configuration) validateRecordingSessionStoragePathOverlaps() error {
	sessionFs, ok := this.Session.V.(*SessionFs)
	if !ok || sessionFs == nil || sessionFs.Storage == "" {
		return nil
	}
	for index, auditlog := range this.Auditlogs {
		if !auditlog.Recording.Enabled {
			continue
		}
		if pathsOverlap(auditlog.Recording.Directory, sessionFs.Storage) {
			return errors.Config.Newf("[auditlogs][%d][recording][directory] overlaps [session][storage]", index)
		}
	}
	return nil
}

func (this *Configuration) UnmarshalYAML(node *yaml.Node) error {
	return unmarshalYAML(this, node, func(target *Configuration, node *yaml.Node) error {
		if err := rejectUnknownConfigurationFields(node, target); err != nil {
			return err
		}
		fields, err := effectiveHttpFields(node)
		if err != nil {
			return err
		}
		for _, name := range []string{"http", "monitoring", "tls"} {
			if value, exists := fields[name]; exists && value.Kind != yaml.MappingNode {
				return reportYamlRelatedErrf(&value, "[%s] must be a mapping", name)
			}
		}
		for _, name := range []string{"environments", "authorizations", "auditlogs"} {
			if value, exists := fields[name]; exists && value.Kind != yaml.MappingNode {
				return reportYamlRelatedErrf(&value, "[%s] must be a mapping", name)
			}
		}
		type raw Configuration
		return node.Decode((*raw)(target))
	})
}

func (this *Configuration) LoadFromFile(fn string) error {
	f, err := os.Open(fn)
	if sys.IsNotExist(err) {
		return errors.Newf(errors.Config, "configuration file %q does not exist", fn)
	}
	if err != nil {
		return errors.Newf(errors.Config, "cannot open configuration file %q: %w", fn, err)
	}
	defer common.IgnoreCloseError(f)

	return this.LoadFromYaml(f, fn)
}

func (this *Configuration) LoadFromYaml(reader io.Reader, fn string) error {
	if fn == "" {
		fn = "<anonymous>"
	}

	decoder := yaml.NewDecoder(reader)
	decoder.KnownFields(true)
	var buf Configuration
	if err := decoder.Decode(&buf); err != nil {
		return errors.Newf(errors.Config, "cannot parse configuration file %q: %w", fn, err)
	}
	var extra yaml.Node
	if err := decoder.Decode(&extra); err != io.EOF {
		if err != nil {
			return errors.Newf(errors.Config, "cannot parse configuration file %q: %w", fn, err)
		}
		return errors.Newf(errors.Config, "configuration file %q must contain exactly one YAML document", fn)
	}

	switch fn {
	case "<anonymous>":
		buf.Filename = ""
	default:
		buf.Filename = fn
	}

	if err := buf.Validate(); err != nil {
		return errors.Newf(errors.Config, "configuration file %q contains problems: %w", fn, err)
	}

	*this = buf
	return nil
}

func (this Configuration) IsEqualTo(other any) bool {
	if other == nil {
		return false
	}
	switch v := other.(type) {
	case Configuration:
		return this.isEqualTo(&v)
	case *Configuration:
		return this.isEqualTo(v)
	default:
		return false
	}
}

func (this Configuration) isEqualTo(other *Configuration) bool {
	return other != nil && isEqual(&this.Environments, &other.Environments) &&
		isEqual(&this.Authorizations, &other.Authorizations) &&
		isEqual(&this.Auditlogs, &other.Auditlogs) &&
		isEqual(&this.Ssh, &other.Ssh) &&
		this.Http.IsEqualTo(other.Http) &&
		this.Monitoring.IsEqualTo(other.Monitoring) &&
		this.Tls.IsEqualTo(other.Tls) &&
		isEqual(&this.Session, &other.Session) &&
		isEqual(&this.Flows, &other.Flows) &&
		isEqual(&this.HouseKeeping, &other.HouseKeeping) &&
		isEqual(&this.Alternatives, &other.Alternatives) &&
		isEqual(&this.StartMessage, &other.StartMessage)
}

func (this Configuration) GetFilename() string {
	return this.Filename
}
