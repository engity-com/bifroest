package crypto

import (
	"fmt"
	"strings"

	"golang.org/x/crypto/ssh"
)

type Mldsa44Ed25519Restriction uint8

const (
	Mldsa44Ed25519RestrictionNone Mldsa44Ed25519Restriction = iota
	Mldsa44Ed25519RestrictionAll

	DefaultMldsa44Ed25519Restriction = Mldsa44Ed25519RestrictionAll
)

func (this Mldsa44Ed25519Restriction) Validate() error {
	_, err := this.MarshalText()
	return err
}

func (this Mldsa44Ed25519Restriction) MarshalText() ([]byte, error) {
	switch this {
	case Mldsa44Ed25519RestrictionNone:
		return []byte("none"), nil
	case Mldsa44Ed25519RestrictionAll:
		return []byte("all"), nil
	default:
		return nil, fmt.Errorf("illegal ML-DSA-44/Ed25519 key restriction: %d", this)
	}
}

func (this *Mldsa44Ed25519Restriction) UnmarshalText(text []byte) error {
	switch strings.ToLower(string(text)) {
	case "", "none", "forbidden":
		*this = Mldsa44Ed25519RestrictionNone
	case "all", "unrestricted":
		*this = Mldsa44Ed25519RestrictionAll
	default:
		return fmt.Errorf("illegal ML-DSA-44/Ed25519 key restriction: %q", text)
	}
	return nil
}

func (this Mldsa44Ed25519Restriction) IsEqualTo(other any) bool {
	switch v := other.(type) {
	case Mldsa44Ed25519Restriction:
		return this == v
	case *Mldsa44Ed25519Restriction:
		return v != nil && this == *v
	default:
		return false
	}
}

func (this Mldsa44Ed25519Restriction) KeyAllowed(in any) (bool, error) {
	if this != Mldsa44Ed25519RestrictionAll {
		return false, nil
	}
	switch v := in.(type) {
	case PrivateKey:
		return this.KeyAllowed(v.ToSdk())
	case PublicKey:
		return this.KeyAllowed(v.ToSdk())
	case ssh.Signer:
		return this.KeyAllowed(v.PublicKey())
	case ssh.CryptoPublicKey:
		return this.KeyAllowed(v.CryptoPublicKey())
	case *ssh.CompositePublicKey:
		return v != nil && v.Algorithm() == ssh.KeyAlgoMLDSA44Ed25519, nil
	case *ssh.CompositePrivateKey:
		return v != nil && v.Algorithm() == ssh.KeyAlgoMLDSA44Ed25519, nil
	default:
		return false, nil
	}
}
