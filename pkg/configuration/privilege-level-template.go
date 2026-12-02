package configuration

import (
	"fmt"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/engity-com/bifroest/pkg/template"
)

func NewPrivilegeLevelTemplate(plain string) (PrivilegeLevelTemplate, error) {
	var result PrivilegeLevelTemplate
	if err := result.Set(plain); err != nil {
		return PrivilegeLevelTemplate{}, err
	}
	return result, nil
}

func MustNewPrivilegeLevelTemplate(plain string) PrivilegeLevelTemplate {
	result, err := NewPrivilegeLevelTemplate(plain)
	if err != nil {
		panic(err)
	}
	return result
}

// PrivilegeLevelTemplate preserves the operator's template, but only accepts
// standard/full as its evaluated value. The zero value remains restricted.
type PrivilegeLevelTemplate struct {
	value template.String
}

func (this PrivilegeLevelTemplate) Render(data any) (PrivilegeLevel, error) {
	if this.IsZero() {
		return PrivilegeLevelStandard, nil
	}
	plain, err := this.value.Render(data)
	if err != nil {
		return PrivilegeLevelStandard, err
	}
	var result PrivilegeLevel
	if err := result.UnmarshalText([]byte(strings.TrimSpace(plain))); err != nil {
		return PrivilegeLevelStandard, fmt.Errorf("templated privilege level cannot be parsed: %w", err)
	}
	return result, nil
}

func (this PrivilegeLevelTemplate) String() string { return this.value.String() }
func (this PrivilegeLevelTemplate) IsZero() bool   { return this.value.IsZero() }

func (this PrivilegeLevelTemplate) MarshalText() ([]byte, error) {
	if err := this.Validate(); err != nil {
		return nil, err
	}
	return this.value.MarshalText()
}

func (this *PrivilegeLevelTemplate) UnmarshalText(text []byte) error {
	value, err := template.NewString(string(text))
	if err != nil {
		return fmt.Errorf("illegal privilege level template: %w", err)
	}
	candidate := PrivilegeLevelTemplate{value: value}
	if value.IsHardCoded() {
		var parsed PrivilegeLevel
		if err := parsed.UnmarshalText([]byte(strings.TrimSpace(value.String()))); err != nil {
			return err
		}
	}
	*this = candidate
	return nil
}

func (this *PrivilegeLevelTemplate) Set(plain string) error {
	return this.UnmarshalText([]byte(plain))
}

func (this *PrivilegeLevelTemplate) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind != yaml.ScalarNode || node.Tag != "!!str" {
		return fmt.Errorf("privilege level must be standard, full or a string template")
	}
	return this.UnmarshalText([]byte(node.Value))
}

func (this PrivilegeLevelTemplate) Validate() error {
	if this.value.IsHardCoded() && !this.IsZero() {
		_, err := this.Render(nil)
		return err
	}
	return this.value.Validate()
}

func (this PrivilegeLevelTemplate) IsEqualTo(other any) bool {
	switch value := other.(type) {
	case PrivilegeLevelTemplate:
		return this.value.IsEqualTo(value.value)
	case *PrivilegeLevelTemplate:
		return value != nil && this.value.IsEqualTo(value.value)
	default:
		return false
	}
}
