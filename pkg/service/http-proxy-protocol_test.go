package service

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	gossh "golang.org/x/crypto/ssh"

	"github.com/engity-com/bifroest/internal/testproxy"
	"github.com/engity-com/bifroest/pkg/common"
	"github.com/engity-com/bifroest/pkg/configuration"
	"github.com/engity-com/bifroest/pkg/crypto"
	"github.com/engity-com/bifroest/pkg/template"
)

func httpProxyProtocolTestAssets(t *testing.T) string {
	t.Helper()
	// Source-only builds run these tests without an embedded frontend bundle.
	dir := t.TempDir()
	index := []byte("<!doctype html><html><head><title>Proxy test</title></head><body>PROXY test document</body></html>")
	require.NoError(t, os.WriteFile(filepath.Join(dir, "index.html"), index, 0600))
	return dir
}

func TestHTTPProxyProtocolForwardsClientAddressToWebUIAndWSS(t *testing.T) {
	const source = "198.51.100.42"
	f := newSshTunnelFixture(t, false, true, true, false, func(conf *configuration.Configuration) {
		conf.Http.AssetsDirectory = httpProxyProtocolTestAssets(t)
		conf.Http.ProxyProtocol = configuration.HttpProxyProtocol{Enabled: true, TrustedPeers: configuration.HttpTrustedPeers{"127.0.0.1/32"}}
		conf.Ssh.ProxyProtocol = true
		conf.Flows[0].Requirement.Http.IncludedSlug = common.MustNewRegexp("^Work$")
		conf.Flows[0].Authorization.V = &configuration.AuthorizationSimple{Entries: configuration.AuthorizationSimpleEntries{
			{Name: "alice", Password: crypto.Password("plain:correct")},
			{Name: "test", Password: crypto.Password("plain:correct")},
		}}
		conf.Flows[0].Environment.V.(*configuration.EnvironmentDummy).ExitCode = template.MustNewInt64(
			fmt.Sprintf(`{{ if eq (printf "%%v" .connection.remote.host) %q }}0{{ else }}1{{ end }}`, source))
	})
	address := testproxy.Start(t, f.address, testproxy.Header(t, 2, source+":41234", "203.0.113.1:443"))
	f.transport.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", address)
	}
	res := f.request(t, http.MethodGet, "/", nil)
	require.Equal(t, http.StatusOK, res.StatusCode)
	document, err := io.ReadAll(res.Body)
	require.NoError(t, err)
	require.Contains(t, string(document), "PROXY test document")
	client := &http.Client{Transport: f.transport, Timeout: 3 * time.Second}
	code, data, _, version := runtimeHttpRequest(t, client, "login/password", `{"slug":"Work","user":"alice","password":"correct"}`, "")
	require.Equal(t, 2, version, "PROXY protocol must not interfere with ALPN")
	access := webTestAccess(t, f.svc, runtimeHttpToken(t, code, data), "Work")
	info, err := access.auth.FindSession().Info(t.Context())
	require.NoError(t, err)
	created, err := info.Created(t.Context())
	require.NoError(t, err)
	require.Equal(t, source, created.Remote().Host().String())

	require.Nil(t, f.svc.tunnelServer.ProxyProtocol)
	config := f.clientConfig()
	config.Auth = []gossh.AuthMethod{gossh.Password("correct")}
	conn := f.transportConn(t, "wss")
	sshConn, channels, requests, err := gossh.NewClientConn(conn, "app.example.org", config)
	require.NoError(t, err)
	ssh := gossh.NewClient(sshConn, channels, requests)
	t.Cleanup(func() { _ = ssh.Close() })
	session, err := ssh.NewSession()
	require.NoError(t, err)
	require.NoError(t, session.Run("check-remote-address"), "the SSH session must see the address supplied by the TCP proxy")
}

func TestHTTPProxyProtocolRejectsBadConnectionsWithoutStoppingHTTPS(t *testing.T) {
	const source = "198.51.100.42"
	assets := httpProxyProtocolTestAssets(t)
	type testCase struct {
		name    string
		trusted string
		prefix  []byte
		wantOK  bool
	}
	for _, tt := range []testCase{
		{name: "disabled, no header", wantOK: true},
		{name: "disabled, unsolicited header", prefix: testproxy.Header(t, 2, source+":41234", "203.0.113.1:443")},
		{name: "untrusted TCP peer claiming a trusted address", trusted: source, prefix: testproxy.Header(t, 2, source+":41234", "203.0.113.1:443")},
		{name: "trusted peer without a header", trusted: "127.0.0.1"},
		{name: "trusted peer with malformed header", trusted: "127.0.0.1", prefix: []byte("PROXY TCP4 invalid 203.0.113.1 41234 443\r\n")},
		{name: "trusted peer without a client address", trusted: "127.0.0.1", prefix: []byte("PROXY UNKNOWN\r\n")},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := newSshTunnelFixture(t, false, true, false, false, func(conf *configuration.Configuration) {
				conf.Http.AssetsDirectory = assets
				if tt.trusted != "" {
					conf.Http.ProxyProtocol = configuration.HttpProxyProtocol{Enabled: true, TrustedPeers: configuration.HttpTrustedPeers{tt.trusted}}
				}
			})
			get := func(address string) (*http.Response, error) {
				tr := f.transport.Clone()
				defer tr.CloseIdleConnections()
				tr.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
					return (&net.Dialer{}).DialContext(ctx, "tcp", address)
				}
				return (&http.Client{Transport: tr, Timeout: 3 * time.Second}).Get("https://app.example.org/")
			}
			address := f.address
			if len(tt.prefix) != 0 {
				address = testproxy.Start(t, address, tt.prefix)
			}
			res, err := get(address)
			if res != nil {
				_ = res.Body.Close()
			}
			if tt.wantOK {
				require.NoError(t, err)
				require.Equal(t, http.StatusOK, res.StatusCode)
			} else {
				require.Error(t, err)
				require.Nil(t, res, "rejected before an HTTP request reaches the application")
			}
			if tt.trusted == "127.0.0.1" {
				// A stalled peer must not block an independent connection, and a
				// bad prefix must not take down the listener.
				stalled, err := net.DialTimeout("tcp", f.address, time.Second)
				require.NoError(t, err)
				defer stalled.Close()
				_, err = io.WriteString(stalled, "PROXY ")
				require.NoError(t, err)
				valid := testproxy.Start(t, f.address, testproxy.Header(t, 1, source+":41234", "203.0.113.1:443"))
				res, err := get(valid)
				require.NoError(t, err)
				require.Equal(t, http.StatusOK, res.StatusCode)
				require.NoError(t, res.Body.Close())
			}
		})
	}
}

func TestHTTPProxyProtocolPolicyChangesRequireRestart(t *testing.T) {
	f := newSshTunnelFixture(t, false, true, false, false, func(conf *configuration.Configuration) {
		conf.Http.ProxyProtocol = configuration.HttpProxyProtocol{Enabled: true, TrustedPeers: configuration.HttpTrustedPeers{"127.0.0.1"}}
	})
	conf := f.svc.generation.snapshot.Configuration()
	conf.Http.ProxyProtocol.TrustedPeers[0] = "192.0.2.10"
	candidate, err := f.svc.prepareGeneration(t.Context(), conf)
	require.Nil(t, candidate)
	require.ErrorContains(t, err, "requires restart")
	require.ErrorContains(t, err, "http")
}
