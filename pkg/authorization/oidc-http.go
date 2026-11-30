package authorization

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"

	"golang.org/x/oauth2"

	bnet "github.com/engity-com/bifroest/pkg/net"
)

func requireOidcEndpoint(name, raw string, allowLoopback bool) error {
	value, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("%s is invalid: %w", name, err)
	}
	if value.Host != "" && value.User == nil && value.Opaque == "" &&
		(value.Scheme == "https" || allowLoopback && bnet.IsLoopbackHTTPURL(value)) {
		return nil
	}
	return fmt.Errorf("%s must be an absolute HTTPS URL (HTTP loopback requires allowLoopbackHttp)", name)
}

// Every request, including discovery/JWKS/UserInfo and redirected requests,
// passes this policy. The original HTTPS transport and TLS checks are untouched.
type oidcHTTPTransport struct {
	base     http.RoundTripper
	loopback *http.Transport
	allow    bool
}

func (this *oidcHTTPTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if err := requireOidcEndpoint("OIDC endpoint", req.URL.String(), this.allow); err != nil {
		return nil, err
	}
	if req.URL.Scheme != "http" {
		return this.base.RoundTrip(req)
	}
	if this.loopback == nil {
		return nil, fmt.Errorf("HTTP loopback requires a standard HTTP transport")
	}
	return this.loopback.RoundTrip(req)
}

func oidcHTTPContext(ctx context.Context, allow bool) context.Context {
	client, _ := ctx.Value(oauth2.HTTPClient).(*http.Client)
	if client == nil {
		client = http.DefaultClient
	}
	copyOfClient := *client
	base := client.Transport
	if base == nil {
		base = http.DefaultTransport
	}
	policy := &oidcHTTPTransport{base: base, allow: allow}
	if transport, ok := base.(*http.Transport); ok && allow {
		local := transport.Clone()
		// Never send local client secrets/tokens to an environment HTTP proxy.
		local.Proxy = nil
		local.DisableKeepAlives = true
		dial := transport.DialContext
		if dial == nil {
			dial = (&net.Dialer{}).DialContext
		}
		local.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(address)
			if err != nil || !bnet.IsLoopbackHTTPHost(host) {
				return nil, fmt.Errorf("non-loopback HTTP dial rejected")
			}
			hosts := []string{host}
			if strings.EqualFold(host, "localhost") {
				// Do not trust DNS/hosts-file resolution for this exception.
				hosts = []string{"127.0.0.1", "::1"}
			}
			for _, host := range hosts {
				conn, dialErr := dial(ctx, network, net.JoinHostPort(host, port))
				if dialErr != nil {
					err = dialErr
					continue
				}
				tcp, ok := conn.RemoteAddr().(*net.TCPAddr)
				if ok {
					ip, _ := netip.AddrFromSlice(tcp.IP)
					if tcp.Zone == "" && bnet.IsLoopbackHTTPAddress(ip) {
						return conn, nil
					}
				}
				_ = conn.Close()
				return nil, fmt.Errorf("HTTP connection did not reach loopback")
			}
			return nil, err
		}
		policy.loopback = local
	}
	copyOfClient.Transport = policy
	return context.WithValue(ctx, oauth2.HTTPClient, &copyOfClient)
}

func (this *OidcDeviceAuthAuthorizer) httpContext(ctx context.Context) context.Context {
	client, _ := ctx.Value(oauth2.HTTPClient).(*http.Client)
	if client == nil && this.httpClient != nil {
		ctx = context.WithValue(ctx, oauth2.HTTPClient, this.httpClient)
		client = this.httpClient
	}
	if client != nil {
		if policy, ok := client.Transport.(*oidcHTTPTransport); ok && policy.allow == this.allowLoopbackHTTP() {
			return ctx
		}
	}
	return oidcHTTPContext(ctx, this.allowLoopbackHTTP())
}

func (this *OidcDeviceAuthAuthorizer) allowLoopbackHTTP() bool {
	return this.conf != nil && this.conf.AllowLoopbackHttp
}
