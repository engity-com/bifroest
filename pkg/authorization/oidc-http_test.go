package authorization

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"

	"github.com/engity-com/bifroest/pkg/configuration"
	"github.com/engity-com/bifroest/pkg/template"
)

func TestOidcLoopbackEndpointPolicy(t *testing.T) {
	for _, raw := range []string{"http://localhost:8080/realm", "http://127.0.0.1:8080/token", "http://[::1]:8080/jwks"} {
		require.NoError(t, requireOidcEndpoint("test", raw, true))
		require.Error(t, requireOidcEndpoint("test", raw, false))
	}
	for _, raw := range []string{"http://keycloak:8080", "http://localhost.evil.invalid", "http://localhost.", "http://192.168.1.1", "http://0.0.0.0", "http://127.1", "http://127.0.0.2", "http://[::ffff:127.0.0.1]", "http://user:secret@localhost"} {
		require.Error(t, requireOidcEndpoint("test", raw, true), raw)
	}
	require.NoError(t, requireOidcEndpoint("test", "https://idp.example", true))
}

func TestOidcLoopbackDiscoveryAndRequestGuard(t *testing.T) {
	var discovery atomic.Int32
	var poison atomic.Bool
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "http://192.0.2.1/must-not-reach", http.StatusFound)
			return
		}
		discovery.Add(1)
		jwks := server.URL + "/jwks"
		if poison.Load() {
			jwks = "http://192.0.2.1/jwks"
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer": server.URL, "authorization_endpoint": server.URL + "/authorize",
			"device_authorization_endpoint": server.URL + "/device",
			"token_endpoint":                server.URL + "/token", "jwks_uri": jwks,
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
	}))
	defer server.Close()
	conf := &configuration.AuthorizationOidcDeviceAuth{}
	require.NoError(t, conf.SetDefaults())
	conf.Issuer = template.MustNewUrl(server.URL)
	conf.ClientId, conf.ClientSecret = template.MustNewString("client"), template.MustNewString("secret")
	_, err := NewOidcDeviceAuth(t.Context(), "test", conf)
	require.Error(t, err)
	require.Zero(t, discovery.Load(), "default must reject HTTP before any request")

	var proxied atomic.Bool
	proxy := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { proxied.Store(true) }))
	defer proxy.Close()
	proxyURL, err := url.Parse(proxy.URL)
	require.NoError(t, err)
	transport := http.DefaultTransport.(*http.Transport).Clone()
	defer transport.CloseIdleConnections()
	transport.Proxy = http.ProxyURL(proxyURL)
	ctx := context.WithValue(t.Context(), oauth2.HTTPClient, &http.Client{Transport: transport})
	conf.AllowLoopbackHttp = true
	authorizer, err := NewOidcDeviceAuth(ctx, "test", conf)
	require.NoError(t, err)
	require.EqualValues(t, 1, discovery.Load())
	require.False(t, proxied.Load(), "HTTP loopback must not send credentials via a proxy")
	response, err := authorizer.httpClient.Get(server.URL + "/redirect")
	if response != nil {
		_ = response.Body.Close()
	}
	require.Error(t, err, "redirect cannot turn the opt-in into general HTTP access")

	poison.Store(true)
	_, err = NewOidcDeviceAuth(ctx, "test", conf)
	require.ErrorContains(t, err, "JWKS endpoint")
}

func TestOidcLoopbackOptInDoesNotTrustUnverifiedHTTPS(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("untrusted TLS must fail before serving discovery")
	}))
	defer server.Close()
	conf := &configuration.AuthorizationOidcDeviceAuth{}
	require.NoError(t, conf.SetDefaults())
	conf.AllowLoopbackHttp = true
	conf.Issuer = template.MustNewUrl(server.URL)
	conf.ClientId, conf.ClientSecret = template.MustNewString("client"), template.MustNewString("secret")
	_, err := NewOidcDeviceAuth(t.Context(), "test", conf)
	require.ErrorContains(t, err, "certificate")
}
