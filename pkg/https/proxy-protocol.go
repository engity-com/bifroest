package https

import (
	"fmt"
	"net"
	"time"

	"github.com/pires/go-proxyproto"

	"github.com/engity-com/bifroest/pkg/configuration"
)

// WithProxyProtocol wraps a public TCP listener before application TLS or
// TLS-ALPN-01. It never trusts a peer based on information from the header.
func WithProxyProtocol(listener net.Listener, conf configuration.HttpProxyProtocol, timeout time.Duration) net.Listener {
	if !conf.Enabled {
		return listener
	}
	return proxyProtocolListener{Listener: listener, trusted: conf.TrustedPeers, timeout: timeout}
}

type proxyProtocolListener struct {
	net.Listener
	trusted configuration.HttpTrustedPeers
	timeout time.Duration
}

func (this proxyProtocolListener) Accept() (net.Conn, error) {
	for {
		raw, err := this.Listener.Accept()
		if err != nil {
			return nil, err
		}
		peer, ok := raw.RemoteAddr().(*net.TCPAddr)
		if !ok || peer == nil || !this.trusted.Contains(peer.AddrPort().Addr()) {
			_ = raw.Close()
			continue
		}
		// Header parsing is lazy and bounded: it runs in the connection
		// goroutine, not in Accept where a slow proxy could stall every peer.
		parsed := proxyproto.NewConn(raw, proxyproto.WithPolicy(proxyproto.REQUIRE),
			proxyproto.SetReadHeaderTimeout(this.timeout), proxyproto.ValidateHeader(validateProxyHeader))
		return proxyProtocolConn{parsed}, nil
	}
}

type proxyProtocolConn struct{ *proxyproto.Conn }

// The header supplies the client address, not the backend's local address.
func (this proxyProtocolConn) LocalAddr() net.Addr { return this.Raw().LocalAddr() }

func validateProxyHeader(header *proxyproto.Header) error {
	source, ok := header.SourceAddr.(*net.TCPAddr)
	if !header.Command.IsProxy() || (header.TransportProtocol != proxyproto.TCPv4 && header.TransportProtocol != proxyproto.TCPv6) || !ok || source == nil {
		return fmt.Errorf("PROXY header must contain a TCP client address")
	}
	addr := source.AddrPort().Addr().Unmap()
	if !addr.IsValid() || addr.IsUnspecified() || addr.IsMulticast() || source.Port == 0 {
		return fmt.Errorf("invalid PROXY client address")
	}
	return nil
}
