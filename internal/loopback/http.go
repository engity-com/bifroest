// Package loopback contains portable URL syntax checks shared with WebAssembly.
// These checks never substitute for opt-in or validation of an actual socket.
package loopback

import (
	"net/netip"
	"net/url"
	"strings"
)

func Host(host string) bool {
	return strings.EqualFold(host, "localhost") || host == "127.0.0.1" || host == "::1" || host == "[::1]"
}

func Address(address netip.Addr) bool {
	address = address.Unmap()
	return address.Zone() == "" && (address == netip.MustParseAddr("127.0.0.1") || address == netip.IPv6Loopback())
}

func HTTPURL(value *url.URL) bool {
	return value != nil && value.Scheme == "http" && value.Opaque == "" &&
		value.User == nil && Host(value.Hostname()) && !strings.ContainsAny(value.Host, "%\\")
}

func BrowserTransportURL(value *url.URL) bool {
	return value != nil && (value.Scheme == "https" || HTTPURL(value))
}
