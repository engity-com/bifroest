//go:build windows

package configuration

import (
	"os"

	"gopkg.in/yaml.v3"

	"github.com/engity-com/bifroest/pkg/template"
)

var (
	DefaultShell = func() string {
		v, ok := os.LookupEnv("COMSPEC")
		if ok && v != "" {
			return v
		}
		return `C:\WINDOWS\system32\cmd.exe`
	}()

	DefaultEnvironmentLocalShellCommand      = template.MustNewStrings(DefaultShell)
	DefaultEnvironmentLocalExecCommandPrefix = template.MustNewStrings(DefaultShell, "/C")
	DefaultEnvironmentLocalDirectory         = template.String{}
	DefaultEnvironmentLocalDisplayName       = template.String{}
	DefaultEnvironmentLocalPrivilegeLevel    = MustNewPrivilegeLevelTemplate("standard")
)

type EnvironmentLocal struct {
	WindowsUserRequirementTemplate `yaml:",inline"`
	EnvironmentLocalCommon         `yaml:",inline"`
	PrivilegeLevel                 PrivilegeLevelTemplate `yaml:"privilegeLevel,omitempty"`
}

func (this *EnvironmentLocal) SetDefaults() error {
	return setDefaults(this,
		func(v *EnvironmentLocal) (string, defaulter) { return "", &v.WindowsUserRequirementTemplate },
		func(v *EnvironmentLocal) (string, defaulter) { return "", &v.EnvironmentLocalCommon },
		fixedDefault("privilegeLevel", func(v *EnvironmentLocal) *PrivilegeLevelTemplate { return &v.PrivilegeLevel }, DefaultEnvironmentLocalPrivilegeLevel),
	)
}

func (this *EnvironmentLocal) Trim() error {
	return trim(this,
		func(v *EnvironmentLocal) (string, trimmer) { return "", &v.WindowsUserRequirementTemplate },
		func(v *EnvironmentLocal) (string, trimmer) { return "", &v.EnvironmentLocalCommon },
	)
}

func (this *EnvironmentLocal) Validate() error {
	return validate(this,
		func(v *EnvironmentLocal) (string, validator) { return "", &v.WindowsUserRequirementTemplate },
		func(v *EnvironmentLocal) (string, validator) { return "", &v.EnvironmentLocalCommon },
		func(v *EnvironmentLocal) (string, validator) { return "privilegeLevel", &v.PrivilegeLevel },
	)
}

func (this *EnvironmentLocal) UnmarshalYAML(node *yaml.Node) error {
	return unmarshalYAML(this, node, func(target *EnvironmentLocal, node *yaml.Node) error {
		type raw EnvironmentLocal
		return node.Decode((*raw)(target))
	})
}

func (this EnvironmentLocal) IsEqualTo(other any) bool {
	if other == nil {
		return false
	}
	switch v := other.(type) {
	case EnvironmentLocal:
		return this.isEqualTo(&v)
	case *EnvironmentLocal:
		return this.isEqualTo(v)
	default:
		return false
	}
}

func (this EnvironmentLocal) isEqualTo(other *EnvironmentLocal) bool {
	return isEqual(&this.WindowsUserRequirementTemplate, &other.WindowsUserRequirementTemplate) &&
		isEqual(&this.EnvironmentLocalCommon, &other.EnvironmentLocalCommon) &&
		isEqual(&this.PrivilegeLevel, &other.PrivilegeLevel)
}

func (this EnvironmentLocal) Types() []string {
	return []string{"local"}
}

func (this EnvironmentLocal) FeatureFlags() []string {
	return []string{"local[pty,impersonate]"}
}

func (this EnvironmentLocal) SupportsEnvironmentVariables() bool { return true }
