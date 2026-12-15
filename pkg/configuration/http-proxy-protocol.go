package configuration

import (
	"fmt"
	"slices"

	"gopkg.in/yaml.v3"
)

// HttpProxyProtocol trusts source addresses only from explicitly listed TCP peers.
type HttpProxyProtocol struct {
	Enabled      bool             `yaml:"enabled,omitempty"`
	TrustedPeers HttpTrustedPeers `yaml:"trustedPeers,omitempty"`
}

func (this *HttpProxyProtocol) SetDefaults() error { *this = HttpProxyProtocol{}; return nil }
func (this *HttpProxyProtocol) Trim() error        { return this.Validate() }

func (this HttpProxyProtocol) Validate() error {
	if this.Enabled && len(this.TrustedPeers) == 0 {
		return fmt.Errorf("[trustedPeers] required when PROXY protocol is enabled")
	}
	if err := this.TrustedPeers.validate(false); err != nil {
		return fmt.Errorf("[trustedPeers]%w", err)
	}
	return nil
}

func (this HttpProxyProtocol) IsEqualTo(other HttpProxyProtocol) bool {
	return this.Enabled == other.Enabled && slices.Equal(this.TrustedPeers, other.TrustedPeers)
}

func (this *HttpProxyProtocol) UnmarshalYAML(node *yaml.Node) error {
	return unmarshalYAML(this, node, func(target *HttpProxyProtocol, node *yaml.Node) error {
		type raw HttpProxyProtocol
		return decodeHttpFields(node, (*raw)(target), map[string]string{"enabled": "!!bool", "trustedPeers": "!!seq/!!str"})
	})
}
