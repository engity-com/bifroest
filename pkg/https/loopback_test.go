package https

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/engity-com/bifroest/pkg/configuration"
)

func loopbackConfiguration(t *testing.T) *configuration.Http {
	t.Helper()
	var conf configuration.Configuration
	require.NoError(t, conf.LoadFromYaml(strings.NewReader(`
http:
  enabled: true
  allowLoopbackHttp: true
  addresses: ["127.0.0.1:8081"]
  domains: [localhost, 127.0.0.1]
  tls: null
flows:
  - name: demo
    authorization: {type: none}
    environment: {type: dummy}
`), ""))
	return conf.Http
}

func TestLoopbackBoundaryChecksActualAddressesAndOrigin(t *testing.T) {
	conf := loopbackConfiguration(t)
	handler, err := httpBoundary(conf, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.True(t, LoopbackHTTP(r))
		w.WriteHeader(http.StatusNoContent)
	}), false)
	require.NoError(t, err)
	for _, tc := range []struct {
		host, peer, local, origin string
		expected                  int
	}{
		{"localhost:8081", "127.0.0.1:1234", "127.0.0.1:8081", "http://localhost:8081", 204},
		{"127.0.0.1:8081", "[::1]:1234", "[::1]:8081", "http://127.0.0.1:8081", 204},
		{"localhost:8081", "192.0.2.1:1234", "127.0.0.1:8081", "http://localhost:8081", 400},
		{"localhost:8081", "127.0.0.1:1234", "192.0.2.1:8081", "http://localhost:8081", 400},
		{"example.org:8081", "127.0.0.1:1234", "127.0.0.1:8081", "http://example.org:8081", 400},
		{"localhost:8081", "127.0.0.1:1234", "127.0.0.1:8081", "https://localhost:8081", 403},
		{"localhost:8081", "127.0.0.1:1234", "127.0.0.1:8081", "http://localhost:8082", 403},
		{"localhost:8081", "127.0.0.1:1234", "127.0.0.1:8081", "http://hostile.invalid", 403},
		{"localhost:8081", "127.0.0.1:1234", "127.0.0.1:8081", "", 403},
	} {
		t.Run(tc.peer+tc.local+tc.origin, func(t *testing.T) {
			r := httptest.NewRequest("POST", "http://"+tc.host+"/api/v1/discovery", nil)
			r.URL.Scheme, r.URL.Host = "", ""
			r.RemoteAddr = tc.peer
			local, err := net.ResolveTCPAddr("tcp", tc.local)
			require.NoError(t, err)
			r = r.WithContext(context.WithValue(r.Context(), http.LocalAddrContextKey, local))
			r.Header.Set("Origin", tc.origin)
			r.Header.Set("X-Forwarded-Proto", "https")
			r.Header.Set("X-Forwarded-For", "127.0.0.1")
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, r)
			require.Equal(t, tc.expected, response.Code)
			require.Empty(t, response.Header().Get("Strict-Transport-Security"))
		})
	}
}

func TestEndpointServesOnlyBoundLoopbackHTTP(t *testing.T) {
	endpoint, err := NewEndpoint(loopbackConfiguration(t), EndpointOptions{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.True(t, LoopbackHTTP(r))
		_, _ = io.WriteString(w, "local")
	})})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, endpoint.Close()) })
	require.NoError(t, endpoint.Prepare(t.Context()))
	wildcard, err := net.Listen("tcp", "0.0.0.0:0")
	require.NoError(t, err)
	defer wildcard.Close()
	require.Error(t, endpoint.Serve(wildcard))
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	done := make(chan error, 1)
	go func() { done <- endpoint.Serve(listener) }()
	response, err := http.Get("http://" + listener.Addr().String() + "/")
	require.NoError(t, err)
	defer response.Body.Close()
	require.Equal(t, http.StatusOK, response.StatusCode)
	require.NoError(t, endpoint.Close())
	require.ErrorIs(t, <-done, http.ErrServerClosed)
}
