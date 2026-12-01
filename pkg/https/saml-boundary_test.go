package https

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/engity-com/bifroest/pkg/configuration"
)

func TestSamlBoundaryCrossSiteExceptionIsExact(t *testing.T) {
	for _, tc := range []struct {
		method, path, origin string
		status               int
	}{
		{"POST", "/login/saml/work/acs", "https://idp.example.net", 204},
		{"POST", "/login/saml/work/acs", "null", 204},
		{"POST", "/login/saml/work/acs", "", 204},
		{"PUT", "/login/saml/work/acs", "https://idp.example.net", 403},
		{"GET", "/login/saml/work/acs", "https://idp.example.net", 403},
		{"POST", "/login/saml/work/acs/", "https://idp.example.net", 403},
		{"POST", "/login/saml/other/acs", "https://idp.example.net", 403},
		{"POST", "/api/v1/saml/finalize", "https://idp.example.net", 403},
		{"POST", "/api/v1/login/password", "https://idp.example.net", 403},
	} {
		t.Run(tc.method+tc.path+tc.origin, func(t *testing.T) {
			handler, err := BoundaryWithSaml(configuration.HttpDomains{"app.example.org"}, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(204)
			}), func(r *http.Request) bool { return r.URL.Path == "/login/saml/work/acs" })
			require.NoError(t, err)
			r := httptest.NewRequest(tc.method, tc.path, nil)
			r.Host = "app.example.org"
			r.TLS = &tls.ConnectionState{Version: tls.VersionTLS13, ServerName: r.Host}
			r.Header.Set("Sec-Fetch-Site", "cross-site")
			if tc.origin != "" {
				r.Header.Set("Origin", tc.origin)
			}
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, r)
			require.Equal(t, tc.status, w.Code)
		})
	}
}
