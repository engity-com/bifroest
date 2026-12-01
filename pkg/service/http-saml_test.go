package service

import (
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/crewjam/saml"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"

	"github.com/engity-com/bifroest/internal/samltest"
	"github.com/engity-com/bifroest/pkg/authorization"
	"github.com/engity-com/bifroest/pkg/common"
	"github.com/engity-com/bifroest/pkg/configuration"
	"github.com/engity-com/bifroest/pkg/https"
	"github.com/engity-com/bifroest/pkg/template"
)

func samlServiceFixture(t *testing.T, changes ...func(*configuration.Configuration)) (*service, http.Handler, *samltest.Fixture, *oidcCodeProvider) {
	t.Helper()
	idp := samltest.New(t)
	idp.WriteMetadata(t)
	svc, _, provider, _ := oidcCodeFixture(t, func(conf *configuration.Configuration, _ *oidcCodeProvider) {
		auth := &configuration.AuthorizationSaml{}
		require.NoError(t, auth.SetDefaults())
		auth.IDPFile = idp.MetadataFile
		auth.Attributes.Groups = "Groups"
		auth.MaxAuthenticationAge = common.DurationOf(8 * time.Hour)
		conf.Flows[0].Authorization.V = auth
		conf.Flows[0].Authorization.RememberMe = ""
		conf.Flows[0].Environment.V.(*configuration.EnvironmentDummy).LoginAllowed = template.MustNewBool(`{{ has "bifroest-ssh" .authorization.groups }}`)
		for _, change := range changes {
			change(conf)
		}
	})
	boundary, err := https.BoundaryWithSaml(svc.Configuration.Http.Domains, svc.web, svc.isSamlACS)
	require.NoError(t, err)
	return svc, boundary, idp, provider
}

func samlAPI(handler http.Handler, action string, fields map[string]string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	raw, _ := json.Marshal(fields)
	return oidcRequest(handler, "POST", webAPI+"saml/"+action, string(raw), cookies...)
}

func samlPost(handler http.Handler, path string, fields url.Values) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(fields.Encode()))
	r.Host, r.RemoteAddr = "app.example.org", "192.0.2.44:23456"
	r.TLS = &tls.ConnectionState{Version: tls.VersionTLS13, ServerName: r.Host}
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Origin", "https://idp.example.net")
	r.Header.Set("Sec-Fetch-Site", "cross-site")
	r.Header.Set("Sec-Fetch-Mode", "navigate")
	r.Header.Set("Sec-Fetch-Dest", "document")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	return w
}

type samlBrowserFixture struct {
	cookie     *http.Cookie
	id, handle string
}

func completeSamlBrowser(t *testing.T, svc *service, handler, unbound http.Handler, idp *samltest.Fixture, link string) samlBrowserFixture {
	t.Helper()
	ticket := strings.TrimPrefix(strings.SplitN(link, "#", 2)[1], "start/")
	response := samlAPI(handler, "start", map[string]string{"ticket": ticket})
	view := oidcView(t, response)
	var cookie *http.Cookie
	for _, current := range response.Result().Cookies() {
		if current.Name == oidcCookieName(view.ID) {
			cookie = current
		}
	}
	require.NotNil(t, cookie)
	svc.web.oidcMutex.Lock()
	tx := svc.web.oidcBrowsers[sha256.Sum256([]byte(view.ID))]
	request, relay := tx.samlRequest, tx.state
	conf := tx.samlClient.Configuration()
	svc.web.oidcMutex.Unlock()
	raw := idp.Response(t, conf, request, idp.Assertion(conf, request), true)
	post := samlPost(unbound, conf.ACSPath(), url.Values{
		"SAMLResponse": {base64.StdEncoding.EncodeToString(raw)}, "RelayState": {relay},
	})
	require.Equal(t, http.StatusSeeOther, post.Code, post.Body.String())
	require.Empty(t, post.Result().Cookies(), "cross-site POST cannot create or replace a binding")
	target, err := url.Parse(post.Header().Get("Location"))
	require.NoError(t, err)
	handle := strings.TrimPrefix(target.Fragment, "finish/")
	require.NotEmpty(t, handle)
	require.Equal(t, "returning", oidcView(t, samlAPI(handler, "status", map[string]string{"id": view.ID}, cookie)).Status)
	require.Equal(t, http.StatusUnauthorized, samlAPI(unbound, "finalize", map[string]string{"handle": handle}).Code)
	require.Equal(t, http.StatusSeeOther, post.Code)
	require.Equal(t, http.StatusUnauthorized, samlPost(unbound, conf.ACSPath(), url.Values{
		"SAMLResponse": {base64.StdEncoding.EncodeToString(raw)}, "RelayState": {relay},
	}).Code, "the response is reserved before finalization")
	return samlBrowserFixture{cookie: cookie, id: view.ID, handle: handle}
}

func TestSamlWebLoginRequiresBrowserBindingAndFinalAccessClaim(t *testing.T) {
	svc, handler, idp, _ := samlServiceFixture(t)
	login := func() *webAccess {
		start := webAttemptRequest(handler, "saml", "", map[string]string{"slug": "Work", "user": ""})
		require.Equal(t, 202, start.Code, start.Body.String())
		var pending webLoginPending
		require.NoError(t, json.Unmarshal(start.Body.Bytes(), &pending))
		browser := oidcTestInitiator(handler, start.Result().Cookies()[0])
		step := waitWebLoginStep(t, browser, pending.AttemptToken, "Work")
		link := regexp.MustCompile(`https://\S+`).FindString(step.Message)
		require.Equal(t, 202, answerWebStep(browser, pending.AttemptToken, "Work", step, "").Code)
		saml := completeSamlBrowser(t, svc, browser, handler, idp, link)
		require.Equal(t, 401, samlAPI(handler, "finalize", map[string]string{"handle": saml.handle}, saml.cookie).Code,
			"the initial browser cookie is also required")
		finalized := samlAPI(browser, "finalize", map[string]string{"handle": saml.handle}, saml.cookie)
		require.Equal(t, "authorizing", oidcView(t, finalized).Status)
		require.Equal(t, 401, samlAPI(browser, "finalize", map[string]string{"handle": saml.handle}, saml.cookie).Code)
		access := webTestAccess(t, svc, webTestToken(t, finishWebAttempt(t, browser, pending.AttemptToken, "Work")), "Work")
		require.Equal(t, "saml", authorization.KindOf(access.auth))
		require.Equal(t, "accepted", oidcView(t, samlAPI(browser, "status", map[string]string{"id": saml.id}, saml.cookie)).Status)
		require.NotContains(t, string(mustSamlSessionToken(t, access)), "SAMLResponse")
		return access
	}
	first, second := login(), login()
	require.NotEqual(t, first.auth.FindSession().Id(), second.auth.FindSession().Id(), "fresh SAML logins don't reuse sessions")
}

func mustSamlSessionToken(t *testing.T, access *webAccess) []byte {
	raw, err := access.auth.FindSession().AuthorizationToken(t.Context())
	require.NoError(t, err)
	return raw
}

func TestSamlWebPolicyAndReloadCannotPublishPendingReturn(t *testing.T) {
	for _, mode := range []string{"policy-denied", "reload"} {
		t.Run(mode, func(t *testing.T) {
			svc, handler, idp, _ := samlServiceFixture(t, func(conf *configuration.Configuration) {
				if mode == "policy-denied" {
					conf.Flows[0].Environment.V.(*configuration.EnvironmentDummy).LoginAllowed = template.BoolOf(false)
				}
			})
			start := webAttemptRequest(handler, "saml", "", map[string]string{"slug": "Work", "user": ""})
			require.Equal(t, 202, start.Code)
			var pending webLoginPending
			require.NoError(t, json.Unmarshal(start.Body.Bytes(), &pending))
			browser := oidcTestInitiator(handler, start.Result().Cookies()[0])
			step := waitWebLoginStep(t, browser, pending.AttemptToken, "Work")
			link := regexp.MustCompile(`https://\S+`).FindString(step.Message)
			require.Equal(t, 202, answerWebStep(browser, pending.AttemptToken, "Work", step, "").Code)
			saml := completeSamlBrowser(t, svc, browser, handler, idp, link)
			if mode == "reload" {
				next := runtimeSshCandidate(t, svc, func(conf *configuration.Configuration) {
					conf.Flows[0].Authorization.V.(*configuration.AuthorizationSaml).MaxAuthenticationAge = common.DurationOf(time.Hour)
				})
				runtimeSshActivate(t, svc, next)
				require.NotNil(t, next.web)
				require.Same(t, svc.web.webState, next.web.webState)
				require.Equal(t, 401, samlAPI(browser, "finalize", map[string]string{"handle": saml.handle}, saml.cookie).Code)
				require.Equal(t, 204, webAttemptRequest(browser, "cancel", pending.AttemptToken, map[string]string{"slug": "Work"}).Code)
			} else {
				require.Equal(t, "authorizing", oidcView(t, samlAPI(browser, "finalize", map[string]string{"handle": saml.handle}, saml.cookie)).Status)
				require.Equal(t, 401, finishWebAttempt(t, browser, pending.AttemptToken, "Work").Code)
				require.Equal(t, "denied", oidcView(t, samlAPI(browser, "status", map[string]string{"id": saml.id}, saml.cookie)).Status)
			}
			require.Zero(t, webSessionCount(t, svc))
		})
	}
}

func TestSamlACSRejectsMalformedFormsAndRetainsOtherBoundaries(t *testing.T) {
	svc, handler, _, _ := samlServiceFixture(t)
	conf := svc.Configuration.Flows[0].Authorization.V.(*configuration.AuthorizationSaml)
	for _, values := range []url.Values{
		{},
		{"SAMLResponse": {"x"}, "RelayState": {"x"}},
		{"SAMLResponse": {"x", "y"}, "RelayState": {strings.Repeat("a", 43)}},
		{"SAMLResponse": {"x"}, "RelayState": {strings.Repeat("a", 43), strings.Repeat("b", 43)}},
		{"SAMLResponse": {"<xml>"}, "RelayState": {strings.Repeat("a", 43)}},
		{"SAMLResponse": {"x"}, "RelayState": {strings.Repeat("a", 43)}, "unknown": {"x"}},
		{"SAMLResponse": {strings.Repeat("x", 512<<10)}, "RelayState": {strings.Repeat("a", 43)}},
	} {
		require.Equal(t, 400, samlPost(handler, conf.ACSPath(), values).Code)
	}
	require.Equal(t, 403, samlPost(handler, webAPI+"saml/finalize", url.Values{"handle": {"x"}}).Code)
	require.Equal(t, 400, samlPost(handler, conf.ACSPath()+"?RelayState=x", url.Values{}).Code)
	require.Equal(t, 400, oidcRequest(handler, "POST", conf.ACSPath(), "{}").Code)
}

func TestSamlFinalPublicationRejectsExpiredAuthenticationWithoutTimerDelivery(t *testing.T) {
	svc, handler, idp, _ := samlServiceFixture(t, func(conf *configuration.Configuration) {
		conf.Flows[0].Authorization.V.(*configuration.AuthorizationSaml).MaxAuthenticationAge = common.DurationOf(time.Second)
	})
	start := webAttemptRequest(handler, "saml", "", map[string]string{"slug": "Work", "user": ""})
	require.Equal(t, 202, start.Code)
	var pending webLoginPending
	require.NoError(t, json.Unmarshal(start.Body.Bytes(), &pending))
	browser := oidcTestInitiator(handler, start.Result().Cookies()[0])
	step := waitWebLoginStep(t, browser, pending.AttemptToken, "Work")
	link := regexp.MustCompile(`https://\S+`).FindString(step.Message)
	require.Equal(t, 202, answerWebStep(browser, pending.AttemptToken, "Work", step, "").Code)
	saml := completeSamlBrowser(t, svc, browser, handler, idp, link)
	require.Equal(t, "authorizing", oidcView(t, samlAPI(browser, "finalize", map[string]string{"handle": saml.handle}, saml.cookie)).Status)
	svc.web.oidcMutex.Lock()
	tx := svc.web.oidcBrowsers[sha256.Sum256([]byte(saml.id))]
	expires := tx.samlResult.ExpiresAt()
	svc.web.oidcMutex.Unlock()
	// No access claim has registered an expiry timer yet. Publication itself
	// must check authentication age, not just rely on a scheduled revocation.
	<-time.After(time.Until(expires))
	attempt := &oidcAuthentication{transactions: []*oidcBrowserTransaction{tx}, current: tx}
	require.False(t, svc.web.finishOidcAuthentication(attempt, true, "access_denied"))
	require.Equal(t, "denied", oidcView(t, samlAPI(browser, "status", map[string]string{"id": saml.id}, saml.cookie)).Status)
}

func TestSamlSSHApprovalAndHardAuthenticationExpiry(t *testing.T) {
	for _, decision := range []string{"approve", "wrong-code", "denied-policy"} {
		t.Run(decision, func(t *testing.T) {
			svc, handler, idp, p := samlServiceFixture(t, func(conf *configuration.Configuration) {
				conf.Flows[0].Authorization.V.(*configuration.AuthorizationSaml).MaxAuthenticationAge = common.DurationOf(2 * time.Second)
				if decision == "denied-policy" {
					conf.Flows[0].Environment.V.(*configuration.EnvironmentDummy).LoginAllowed = template.BoolOf(false)
				}
			})
			address := serveOidcSSH(t, svc, p)
			messages := make(chan string, 1)
			type connectionResult struct {
				client *ssh.Client
				err    error
			}
			done := make(chan connectionResult, 1)
			go func() {
				client, err := ssh.Dial("tcp", address, &ssh.ClientConfig{
					User: "alice", HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 5 * time.Second,
					Auth: []ssh.AuthMethod{ssh.KeyboardInteractive(func(_, message string, prompts []string, _ []bool) ([]string, error) {
						messages <- message
						return make([]string, len(prompts)), nil
					})},
				})
				done <- connectionResult{client, err}
			}()
			var message string
			select {
			case message = <-messages:
			case <-time.After(5 * time.Second):
				t.Fatal("no SSH SAML instruction")
			}
			link := regexp.MustCompile(`https://\S+`).FindString(message)
			code := regexp.MustCompile(`code ([3479CDFHJKMNPRTUVWXY]{2})`).FindStringSubmatch(message)
			require.Len(t, code, 2)
			browser := completeSamlBrowser(t, svc, handler, handler, idp, link)
			view := oidcView(t, samlAPI(handler, "finalize", map[string]string{"handle": browser.handle}, browser.cookie))
			require.Equal(t, "approval", view.Status)
			selected := code[1]
			if decision == "wrong-code" {
				selected = "wrong"
			}
			oidcView(t, samlAPI(handler, "approve", map[string]string{"id": view.ID, "csrf": view.CSRF, "code": selected}, browser.cookie))
			var result connectionResult
			select {
			case result = <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("SSH SAML authentication did not finish")
			}
			if decision != "approve" {
				require.Error(t, result.err)
				require.Zero(t, webSessionCount(t, svc))
				return
			}
			require.NoError(t, result.err)
			t.Cleanup(func() { _ = result.client.Close() })
			closed := make(chan error, 1)
			go func() { closed <- result.client.Wait() }()
			select {
			case err := <-closed:
				require.Error(t, err)
			case <-time.After(4 * time.Second):
				t.Fatal("authentication expiry did not close the open SSH connection")
			}
		})
	}
}

func TestSamlSharedGlobalMetadataAndReloadInvalidatesPendingLogin(t *testing.T) {
	svc, handler, idp, _ := samlServiceFixture(t, func(conf *configuration.Configuration) {
		conf.Authorizations = configuration.Authorizations{"corporate": conf.Flows[0].Authorization}
		conf.Flows[0].Authorization = configuration.Authorization{Reference: "corporate"}
		second := conf.Flows[0]
		second.Name, second.DiscoverAsSlug = "second", "Second"
		second.Requirement.Http.IncludedSlug = common.MustNewRegexp("^Second$")
		conf.Flows = append(conf.Flows, second)
	})
	var endpoints []saml.IndexedEndpoint
	for _, flow := range svc.Configuration.Flows {
		settings := flow.Authorization.V.(*configuration.AuthorizationSaml)
		response := oidcRequest(handler, "GET", settings.MetadataPath(), "")
		require.Equal(t, 200, response.Code, response.Body.String())
		var metadata saml.EntityDescriptor
		require.NoError(t, xml.Unmarshal(response.Body.Bytes(), &metadata))
		require.Equal(t, "https://app.example.org/saml/corporate", metadata.EntityID)
		actual := metadata.SPSSODescriptors[0].AssertionConsumerServices
		require.Len(t, actual, 2)
		if endpoints == nil {
			endpoints = actual
		} else {
			require.Equal(t, endpoints, actual)
		}
	}
	start := webAttemptRequest(handler, "saml", "", map[string]string{"slug": "Work", "user": ""})
	require.Equal(t, 202, start.Code, start.Body.String())
	var pending webLoginPending
	require.NoError(t, json.Unmarshal(start.Body.Bytes(), &pending))
	browser := oidcTestInitiator(handler, start.Result().Cookies()[0])
	step := waitWebLoginStep(t, browser, pending.AttemptToken, "Work")
	link := regexp.MustCompile(`https://\S+`).FindString(step.Message)
	require.Equal(t, 202, answerWebStep(browser, pending.AttemptToken, "Work", step, "").Code)
	attempt := completeSamlBrowser(t, svc, browser, handler, idp, link)
	next := runtimeSshCandidate(t, svc, func(conf *configuration.Configuration) {
		third := conf.Flows[0]
		third.Name, third.DiscoverAsSlug = "third", "Third"
		third.Requirement.Http.IncludedSlug = common.MustNewRegexp("^Third$")
		conf.Flows = append(conf.Flows, third)
	})
	runtimeSshActivate(t, svc, next)
	require.Equal(t, 401, samlAPI(browser, "finalize", map[string]string{"handle": attempt.handle}, attempt.cookie).Code)
	response := oidcRequest(handler, "GET", svc.Configuration.Flows[0].Authorization.V.(*configuration.AuthorizationSaml).MetadataPath(), "")
	require.Equal(t, 200, response.Code)
	var metadata saml.EntityDescriptor
	require.NoError(t, xml.Unmarshal(response.Body.Bytes(), &metadata))
	require.Len(t, metadata.SPSSODescriptors[0].AssertionConsumerServices, 3)
	require.Zero(t, webSessionCount(t, svc))
}
