package configuration

import (
	"fmt"

	"gopkg.in/yaml.v3"
)

// PrivilegeLevel selects session privileges, not account group memberships.
type PrivilegeLevel uint8

const (
	PrivilegeLevelStandard PrivilegeLevel = iota
	PrivilegeLevelFull
)

func (this PrivilegeLevel) String() string {
	switch this {
	case PrivilegeLevelStandard:
		return "standard"
	case PrivilegeLevelFull:
		return "full"
	default:
		return fmt.Sprintf("illegal-privilege-level-%d", this)
	}
}

func (this PrivilegeLevel) Validate() error {
	switch this {
	case PrivilegeLevelStandard, PrivilegeLevelFull:
		return nil
	default:
		return fmt.Errorf("privilege level must be standard or full")
	}
}

func (this PrivilegeLevel) MarshalText() ([]byte, error) {
	if err := this.Validate(); err != nil {
		return nil, err
	}
	return []byte(this.String()), nil
}

func (this *PrivilegeLevel) UnmarshalText(text []byte) error {
	switch string(text) {
	case "standard":
		*this = PrivilegeLevelStandard
	case "full":
		*this = PrivilegeLevelFull
	default:
		return fmt.Errorf("privilege level must be standard or full, got %q", text)
	}
	return nil
}

func (this *PrivilegeLevel) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind != yaml.ScalarNode || node.Tag != "!!str" {
		return fmt.Errorf("privilege level must be standard or full")
	}
	return this.UnmarshalText([]byte(node.Value))
}

func (this PrivilegeLevel) IsZero() bool { return false }

func (this PrivilegeLevel) IsEqualTo(other any) bool {
	switch value := other.(type) {
	case PrivilegeLevel:
		return this == value
	case *PrivilegeLevel:
		return value != nil && this == *value
	default:
		return false
	}
}
