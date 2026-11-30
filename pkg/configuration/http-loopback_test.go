package configuration

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

const loopbackHTTPConfiguration = `
http:
  enabled: true
  allowLoopbackHttp: true
  tls: null
  addresses: ["127.0.0.1:8081"]
  domains: [localhost]
flows:
  - name: test
    authorization:
      type: oidcAuthorizationCode
      allowLoopbackHttp: true
      issuer: http://127.0.0.1:8080/realms/demo
      clientId: test
      clientSecret: test
    environment: {type: dummy}
`

func TestHTTPRequiresExplicitLoopbackOptIn(t *testing.T) {
	var conf Configuration
	require.NoError(t, conf.LoadFromYaml(strings.NewReader(loopbackHTTPConfiguration), ""))
	require.True(t, conf.Http.IsLoopbackHttp())
	auth := conf.Flows[0].Authorization.V.(*AuthorizationOidcAuthorizationCode)
	require.True(t, auth.AllowLoopbackHttp)
	require.Equal(t, "http://localhost:8081/login/callback", auth.RedirectURL())
	encoded, err := yaml.Marshal(conf)
	require.NoError(t, err)
	var restored Configuration
	require.NoError(t, restored.LoadFromYaml(strings.NewReader(string(encoded)), ""))
	require.True(t, conf.IsEqualTo(restored))

	for _, replacement := range [][2]string{
		{"  allowLoopbackHttp: true", "  allowLoopbackHttp: false"},
		{`"127.0.0.1:8081"`, `":8081"`},
		{`"127.0.0.1:8081"`, `"0.0.0.0:8081"`},
		{`"127.0.0.1:8081"`, `"192.0.2.1:8081"`},
		{"domains: [localhost]", "domains: [localhost.example.org]"},
		{"domains: [localhost]", "domains: [localhost, example.org]"},
		{"  allowLoopbackHttp: true", "  allowLoopbackHttp: \"true\""},
		{"  tls: null", "  tls: null\n  upstream: {mode: reverseProxy, trustedPeers: [127.0.0.1]}"},
	} {
		t.Run(replacement[1], func(t *testing.T) {
			var invalid Configuration
			require.Error(t, invalid.LoadFromYaml(strings.NewReader(strings.Replace(loopbackHTTPConfiguration, replacement[0], replacement[1], 1)), ""))
		})
	}
	tls := strings.Replace(loopbackHTTPConfiguration, "tls: null", "tls: {dummy: true}", 1)
	require.NoError(t, restored.LoadFromYaml(strings.NewReader(tls), ""))
	require.False(t, restored.Http.IsLoopbackHttp())
	require.Equal(t, "https://localhost:8081/login/callback", restored.Flows[0].Authorization.V.(*AuthorizationOidcAuthorizationCode).RedirectURL())
	require.False(t, conf.IsEqualTo(restored))
}
