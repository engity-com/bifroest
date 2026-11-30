package net

import (
	"fmt"
	"net/netip"
	"net/url"
	"strconv"

	"github.com/engity-com/bifroest/internal/loopback"
)

// IsLoopbackHTTPHost deliberately excludes private networks, DNS aliases,
// localhost suffixes, nonstandard IPv4 encodings and scoped/mapped IPv6.
func IsLoopbackHTTPHost(host string) bool {
	return loopback.Host(host)
}

func IsLoopbackHTTPAddress(address netip.Addr) bool {
	return loopback.Address(address)
}

func IsLoopbackHTTPURL(value *url.URL) bool {
	return loopback.HTTPURL(value)
}

// IsBrowserTransportURL is a syntax check, NOT a transport admission policy.
// HTTP listeners/requests and OIDC clients must separately require their opt-in.
func IsBrowserTransportURL(value *url.URL) bool {
	return loopback.BrowserTransportURL(value)
}

func CanonicalLoopbackHTTPOrigin(authority string) (string, error) {
	host, err := CanonicalHttpHost(authority)
	if err != nil {
		return "", err
	}
	parsed, err := url.Parse("http://" + authority)
	if err != nil || !IsLoopbackHTTPURL(parsed) {
		return "", fmt.Errorf("HTTP origin must use localhost, 127.0.0.1 or [::1]")
	}
	if port := parsed.Port(); port != "" {
		number, _ := strconv.ParseUint(port, 10, 16)
		if number != 80 {
			host += ":" + strconv.FormatUint(number, 10)
		}
	}
	return "http://" + host, nil
}
