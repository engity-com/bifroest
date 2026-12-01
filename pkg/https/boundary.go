package https

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"

	"github.com/engity-com/bifroest/pkg/configuration"
	bnet "github.com/engity-com/bifroest/pkg/net"
)

// DocumentPolicy adds only a fresh server-generated nonce. Inline event handlers,
// eval, framing and remote script/style URLs remain disallowed; callers must not
// take this value from a request or persisted/browser authentication state.
func DocumentPolicy(nonce string) (string, error) {
	raw, err := base64.StdEncoding.Strict().DecodeString(nonce)
	if err != nil || len(raw) != 32 || base64.StdEncoding.EncodeToString(raw) != nonce {
		return "", fmt.Errorf("invalid document nonce")
	}
	return "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'; script-src 'self' 'nonce-" + nonce + "'; style-src 'self' 'nonce-" + nonce + "'; img-src 'self' data:; font-src 'self'; connect-src 'self'; worker-src 'self'; object-src 'none'", nil
}

// BrowserWasmWorkerPolicy applies only to explicitly selected external workers.
// It allows WASM compilation there, never JavaScript eval or child workers, and
// does not relax the owning document's policy.
const BrowserWasmWorkerPolicy = "default-src 'none'; base-uri 'none'; script-src 'self' 'wasm-unsafe-eval'; connect-src 'self'; worker-src 'none'; object-src 'none'"

const BrowserKeyWorkerPolicy = BrowserWasmWorkerPolicy

const SshTunnelPath = "/api/v1/ssh"

// Boundary enforces the directly terminated HTTPS authority and browser origin.
// Forwarded/X-Forwarded-* headers never substitute for TLS, SNI, Host or Origin.
func Boundary(domains configuration.HttpDomains, next http.Handler) (http.Handler, error) {
	return boundary(domains, next, false)
}

// BoundaryWithSaml permits cross-site POST only where the trusted matcher
// identifies a configured ACS. The handler must still verify the complete SAML
// exchange and original browser possession before granting any access.
func BoundaryWithSaml(domains configuration.HttpDomains, next http.Handler, acs func(*http.Request) bool) (http.Handler, error) {
	return httpBoundaryWithSaml(&configuration.Http{Domains: domains}, next, false, acs)
}

func boundary(domains configuration.HttpDomains, next http.Handler, tunnelEnabled bool, observers ...func(*http.Request, string)) (http.Handler, error) {
	return httpBoundary(&configuration.Http{Domains: domains}, next, tunnelEnabled, observers...)
}

func httpBoundary(conf *configuration.Http, next http.Handler, tunnelEnabled bool, observers ...func(*http.Request, string)) (http.Handler, error) {
	return httpBoundaryWithSaml(conf, next, tunnelEnabled, nil, observers...)
}

// samlACS is a trusted configuration-only matcher, not request-provided state.
func httpBoundaryWithSaml(conf *configuration.Http, next http.Handler, tunnelEnabled bool, samlACS func(*http.Request) bool, observers ...func(*http.Request, string)) (http.Handler, error) {
	canonical, err := conf.Domains.Canonical()
	if err != nil || len(canonical) == 0 {
		return nil, fmt.Errorf("HTTPS boundary needs configured domains")
	}
	allowed := make(map[string]bool, len(canonical))
	for _, domain := range canonical {
		allowed[domain] = true
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reject := func(reason string) {
			for _, observer := range observers {
				if observer != nil {
					observer(r, reason)
				}
			}
		}
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'")
		h.Set("X-Frame-Options", "DENY")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		loopback := conf.IsLoopbackHttp()
		if !loopback {
			h.Set("Strict-Transport-Security", "max-age=31536000")
		}
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		proxy := conf.Upstream.IsReverseProxy()
		if !loopback && (!proxy || conf.Tls.IsEnabled()) && (r.TLS == nil || r.TLS.Version < tls.VersionTLS12) || r.URL == nil || r.URL.IsAbs() || r.URL.Opaque != "" || r.URL.User != nil || r.Method == http.MethodConnect {
			reject("transport")
			http.Error(w, "direct HTTPS request required", http.StatusBadRequest)
			return
		}
		if loopback {
			peerHost, _, peerErr := net.SplitHostPort(r.RemoteAddr)
			peer, ipErr := netip.ParseAddr(peerHost)
			local, localOK := r.Context().Value(http.LocalAddrContextKey).(net.Addr)
			localHost := ""
			if localOK {
				localHost, _, _ = net.SplitHostPort(local.String())
			}
			localIP, localErr := netip.ParseAddr(localHost)
			authority, authorityErr := url.Parse("http://" + r.Host)
			if r.TLS != nil || peerErr != nil || ipErr != nil || !bnet.IsLoopbackHTTPAddress(peer) ||
				!localOK || localErr != nil || !bnet.IsLoopbackHTTPAddress(localIP) ||
				authorityErr != nil || !bnet.IsLoopbackHTTPURL(authority) {
				reject("transport")
				http.Error(w, "direct loopback HTTP request required", http.StatusBadRequest)
				return
			}
			r = r.WithContext(context.WithValue(r.Context(), loopbackHTTPContextKey{}, true))
		}
		if proxy {
			normalized, err := proxyRequest(conf.Upstream, r)
			if err != nil {
				reject("transport")
				http.Error(w, "invalid or untrusted upstream request", http.StatusBadRequest)
				return
			}
			r = normalized
		}
		host, err := bnet.CanonicalHttpHost(r.Host)
		if err != nil || !allowed[host] {
			reject("authority")
			http.Error(w, "request authority is not configured", http.StatusMisdirectedRequest)
			return
		}
		if !proxy && !loopback {
			name := r.TLS.ServerName
			if name == "" && len(canonical) == 1 {
				if _, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
					name = host
				}
			}
			sni, err := bnet.CanonicalHttpHost(name)
			if err != nil || sni != host {
				reject("authority")
				http.Error(w, "request authority differs from TLS", http.StatusMisdirectedRequest)
				return
			}
		}
		// Reject path aliases before a router can clean or discard RawPath.
		if strings.Contains(r.URL.EscapedPath(), "%") || (r.URL.RawPath != "" && r.URL.RawPath != r.URL.Path) || strings.Contains(r.URL.Path, "\\") {
			reject("path")
			http.Error(w, "invalid request path", http.StatusBadRequest)
			return
		}
		for _, part := range strings.Split(r.URL.Path, "/") {
			if part == "." || part == ".." {
				reject("path")
				http.Error(w, "invalid request path", http.StatusBadRequest)
				return
			}
		}
		origins := r.Header.Values("Origin")
		// Native SSH clients have no browser Origin. Only this dedicated stream
		// endpoint is exempt; supplied origins and browser fetch metadata still
		// undergo the normal checks. Authentication remains the SSH handshake.
		tunnel := tunnelEnabled && r.URL.Path == SshTunnelPath
		upgrade := r.Header.Get("Upgrade") != ""
		safe := r.Method == http.MethodGet || r.Method == http.MethodHead
		samlPOST := r.Method == http.MethodPost && !upgrade && samlACS != nil && samlACS(r)
		if len(origins) > 1 || ((!safe || upgrade) && len(origins) == 0 && !tunnel && !samlPOST) {
			reject("origin")
			http.Error(w, "same-origin proof required", http.StatusForbidden)
			return
		}
		oidcCallback := r.URL.Path == configuration.OidcCallbackPath && r.Method == http.MethodGet && !upgrade
		// Login documents are public and side-effect free. Opening one's own SSH
		// link from webmail must work, without exempting API calls, frames or fetches.
		oidcDocument := safe && !upgrade && (r.URL.Path == "/login" || r.URL.Path == "/login/") && r.Header.Get("Sec-Fetch-Mode") == "navigate" && r.Header.Get("Sec-Fetch-Dest") == "document"
		oidcNavigation := oidcCallback || oidcDocument
		samlDocument := safe && !upgrade && (r.URL.Path == configuration.SamlBrowserPrefix || r.URL.Path == configuration.SamlBrowserPrefix+"return") && r.Header.Get("Sec-Fetch-Mode") == "navigate" && r.Header.Get("Sec-Fetch-Dest") == "document"
		if len(origins) == 1 && !oidcNavigation && !samlPOST && !samlDocument {
			origin, err := url.Parse(origins[0])
			scheme := "https"
			if loopback {
				scheme = "http"
			}
			if err != nil || origin.Scheme != scheme || origin.User != nil || origin.Path != "" || origin.RawQuery != "" || origin.ForceQuery || strings.Contains(origins[0], "#") || origin.Opaque != "" || !sameHTTPAuthority(scheme, origin.Host, r.Host) {
				reject("origin")
				http.Error(w, "cross-origin request rejected", http.StatusForbidden)
				return
			}
		}
		if !oidcNavigation && !samlPOST && !samlDocument && r.Header.Get("Sec-Fetch-Site") == "cross-site" && (!safe || upgrade || r.URL.Path == "/api" || strings.HasPrefix(r.URL.Path, "/api/") || r.URL.Path == "/assets" || strings.HasPrefix(r.URL.Path, "/assets/") || r.URL.Path == "/login" || strings.HasPrefix(r.URL.Path, "/login/")) {
			reject("csrf")
			http.Error(w, "cross-site request rejected", http.StatusForbidden)
			return
		}
		// Individual future protocol handlers must impose their tighter limits.
		if !tunnel {
			r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		}
		next.ServeHTTP(w, r)
	}), nil
}

func sameHTTPAuthority(scheme, a, b string) bool {
	hostA, errA := bnet.CanonicalHttpHost(a)
	hostB, errB := bnet.CanonicalHttpHost(b)
	if errA != nil || errB != nil || hostA != hostB {
		return false
	}
	port := func(authority string) string {
		parsed, err := url.Parse(scheme + "://" + authority)
		if err != nil {
			return ""
		}
		if value := parsed.Port(); value != "" {
			return value
		}
		if scheme == "http" {
			return "80"
		}
		return "443"
	}
	return port(a) == port(b)
}
