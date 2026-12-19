package configuration

import "github.com/engity-com/bifroest/pkg/template"

// ClientVariablePolicy preserves the distinction between an omitted policy and
// an explicit false policy. The boolean itself behaves like loginAllowed.
type ClientVariablePolicy struct {
	template.Bool
	configured bool
}

func NewClientVariablePolicy(value template.Bool) ClientVariablePolicy {
	return ClientVariablePolicy{Bool: value, configured: true}
}

func (this ClientVariablePolicy) IsZero() bool { return !this.configured }

func (this *ClientVariablePolicy) UnmarshalText(text []byte) error {
	var value template.Bool
	if err := value.UnmarshalText(text); err != nil {
		return err
	}
	*this = NewClientVariablePolicy(value)
	return nil
}

func (this ClientVariablePolicy) isEqualTo(other ClientVariablePolicy) bool {
	return this.configured == other.configured && this.Bool.IsEqualTo(other.Bool)
}
