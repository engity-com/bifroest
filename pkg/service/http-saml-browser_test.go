package service

import (
	"compress/flate"
	"context"
	"encoding/base64"
	"encoding/xml"
	"html/template"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"

	"github.com/engity-com/bifroest/internal/samltest"
	"github.com/engity-com/bifroest/pkg/common"
	"github.com/engity-com/bifroest/pkg/configuration"
	"github.com/engity-com/bifroest/pkg/https"
	bnet "github.com/engity-com/bifroest/pkg/net"
)

func TestBrowserSamlPostWithRealCookies(t *testing.T) {
	if os.Getenv("BIFROEST_TEST_BROWSER_CLIENT") != "1" {
		t.Skip("set BIFROEST_TEST_BROWSER_CLIENT=1 after building web/ and installing Chromium")
	}
	for _, mode := range []string{"web", "web-proxy", "ssh-login-only"} {
		t.Run(mode, func(t *testing.T) { browserSaml(t, mode) })
	}
}

func browserSaml(t *testing.T, mode string) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })
	backend := listener
	prefix := ""
	if mode == "web-proxy" {
		prefix = "/team/bifroest"
		backend, err = net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		t.Cleanup(func() { _ = backend.Close() })
	}
	idp := samltest.New(t)
	var settings *configuration.AuthorizationSaml
	form := template.Must(template.New("post").Parse(`<!doctype html><html><body>
<form method="post" action="{{.ACS}}"><input type="hidden" name="SAMLResponse" value="{{.Response}}">
<input type="hidden" name="RelayState" value="{{.Relay}}"></form>
<script>document.forms[0].submit()</script></body></html>`))
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		encoded, err := base64.StdEncoding.DecodeString(r.URL.Query().Get("SAMLRequest"))
		if err != nil {
			http.Error(w, "bad fixture request", 400)
			return
		}
		reader := flate.NewReader(strings.NewReader(string(encoded)))
		defer reader.Close()
		raw, err := io.ReadAll(io.LimitReader(reader, 32<<10))
		if err != nil {
			http.Error(w, "bad fixture request", 400)
			return
		}
		var request struct {
			ID  string `xml:",attr"`
			ACS string `xml:"AssertionConsumerServiceURL,attr"`
		}
		if xml.Unmarshal(raw, &request) != nil || request.ID == "" || request.ACS != settings.ACSURL() {
			http.Error(w, "bad fixture request", 400)
			return
		}
		response := idp.Response(t, settings, request.ID, idp.Assertion(settings, request.ID), true)
		w.Header().Set("Content-Type", "text/html")
		_ = form.Execute(w, map[string]string{
			"ACS": settings.ACSURL(), "Response": base64.StdEncoding.EncodeToString(response),
			"Relay": r.URL.Query().Get("RelayState"),
		})
	}))
	t.Cleanup(server.Close)
	idp.SSOURL = server.URL
	idp.WriteMetadata(t)
	svc, _, p, _ := oidcCodeFixture(t, func(conf *configuration.Configuration, _ *oidcCodeProvider) {
		settings = &configuration.AuthorizationSaml{}
		require.NoError(t, settings.SetDefaults())
		settings.IDPFile = idp.MetadataFile
		settings.MaxAuthenticationAge = common.DurationOf(time.Hour)
		settings.Attributes.Groups = "Groups"
		conf.Flows[0].Authorization = configuration.Authorization{V: settings}
		conf.Http.Addresses = bnet.NetAddresses{bnet.MustNewAddress(backend.Addr().String())}
		if prefix != "" {
			conf.Http.Tls = nil
			conf.Http.Upstream = configuration.HttpUpstream{
				Mode: "reverseProxy", TrustedPeers: configuration.HttpTrustedPeers{"127.0.0.1"},
				DefaultPrefix: prefix, DefaultPort: uint16(listener.Addr().(*net.TCPAddr).Port),
			}
		}
		if mode == "ssh-login-only" {
			conf.Http.WebUi.Enabled = new(false)
		}
	})
	settings = svc.Configuration.Flows[0].Authorization.V.(*configuration.AuthorizationSaml)
	postObserved := make(chan [2]string, 1)
	endpoint, err := https.NewEndpoint(svc.Configuration.Http, https.EndpointOptions{
		SamlACS: svc.isSamlACS,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == settings.ACSPath() && r.Method == http.MethodPost {
				// Chromium, not a forged header or a second localhost port,
				// decides whether the existing Lax cookies accompany this POST.
				for _, cookie := range r.Cookies() {
					require.False(t, strings.HasPrefix(cookie.Name, "__Host-bifroest-"))
				}
				postObserved <- [2]string{r.Header.Get("Sec-Fetch-Site"), r.Header.Get("Origin")}
			}
			svc.web.ServeHTTP(w, r)
		}),
	})
	require.NoError(t, err)
	require.NoError(t, endpoint.Prepare(t.Context()))
	served := make(chan error, 1)
	go func() { served <- endpoint.Serve(backend) }()
	t.Cleanup(func() {
		require.NoError(t, endpoint.Close())
		select {
		case err := <-served:
			require.ErrorIs(t, err, http.ErrServerClosed)
		case <-time.After(3 * time.Second):
			t.Error("SAML endpoint did not stop")
		}
	})
	if prefix != "" {
		target, err := url.Parse("http://" + backend.Addr().String())
		require.NoError(t, err)
		proxy := &httputil.ReverseProxy{Rewrite: func(request *httputil.ProxyRequest) {
			request.SetURL(target)
			request.SetXForwarded()
			request.Out.URL.Path = strings.TrimPrefix(request.In.URL.Path, prefix)
			request.Out.Header.Set("X-Forwarded-Prefix", prefix)
		}}
		ingress := httptest.NewUnstartedServer(proxy)
		require.NoError(t, ingress.Listener.Close())
		ingress.Listener = listener
		ingress.StartTLS()
		t.Cleanup(ingress.Close)
	}
	origin := "https://app.example.org:" + strconv.Itoa(listener.Addr().(*net.TCPAddr).Port)
	root, err := filepath.Abs(filepath.Join("..", ".."))
	require.NoError(t, err)
	arguments := []string{filepath.Join(root, "web", "test", "https-saml.ts"), origin, mode}
	if mode == "ssh-login-only" {
		address := serveOidcSSH(t, svc, p)
		instruction := make(chan string, 1)
		done := make(chan error, 1)
		go func() {
			client, err := ssh.Dial("tcp", address, &ssh.ClientConfig{
				User: "alice", HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 20 * time.Second,
				Auth: []ssh.AuthMethod{ssh.KeyboardInteractive(func(_, message string, prompts []string, _ []bool) ([]string, error) {
					instruction <- message
					return make([]string, len(prompts)), nil
				})},
			})
			if client != nil {
				_ = client.Close()
			}
			done <- err
		}()
		select {
		case message := <-instruction:
			link := regexp.MustCompile(`https://\S+`).FindString(message)
			code := regexp.MustCompile(`code ([3479CDFHJKMNPRTUVWXY]{2})`).FindStringSubmatch(message)
			require.Len(t, code, 2)
			arguments = append(arguments, link, code[1])
		case <-time.After(5 * time.Second):
			t.Fatal("no SSH SAML instruction")
		}
		t.Cleanup(func() {
			select {
			case err := <-done:
				require.NoError(t, err)
			case <-time.After(3 * time.Second):
				t.Error("SSH SAML login did not finish")
			}
		})
	}
	bun := os.Getenv("BIFROEST_TEST_BUN")
	if bun == "" {
		bun, err = exec.LookPath("bun")
		require.NoError(t, err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, bun, arguments...)
	command.Env = append(os.Environ(), "BIFROEST_TEST_HTTP_PREFIX="+prefix)
	output, err := command.CombinedOutput()
	require.NoError(t, err, string(output))
	require.Contains(t, string(output), "PASS: real cross-site SAML POST")
	select {
	case observed := <-postObserved:
		require.Equal(t, "cross-site", observed[0])
		require.Equal(t, server.URL, observed[1])
	default:
		t.Fatal("no cross-site SAML POST observed")
	}
}
