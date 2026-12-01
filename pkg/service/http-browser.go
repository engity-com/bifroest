package service

import (
	"context"
	"encoding/base64"
	"encoding/json"
	goerrors "errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/ssh"

	"github.com/engity-com/bifroest/pkg/audit"
	"github.com/engity-com/bifroest/pkg/authentication"
	"github.com/engity-com/bifroest/pkg/authorization"
	"github.com/engity-com/bifroest/pkg/configuration"
	bconn "github.com/engity-com/bifroest/pkg/connection"
	"github.com/engity-com/bifroest/pkg/https"
	"github.com/engity-com/bifroest/pkg/webui"
)

const (
	webAPI                      = "/api/v1/"
	webMaximumAccess            = 1024
	webMaximumPeers             = 1024
	webMaximumWorkers           = 64
	webMaximumWorkersPerPeer    = 4
	webMaximumLoginsPerMinute   = 12
	webMaximumRequestsPerMinute = 120
	webLoginBodyLimit           = 16 << 10
)

type webPeerBudget struct {
	since                    time.Time
	requests, logins, active int
}

type webService struct {
	service *service
	ctx     context.Context
	*webState
	request *webRequestLifetime
}

// One process owns all browser budgets and ephemeral state. Generation/request
// views borrow this state, never copy its mutexes or restart its accounting.
type webState struct {
	cancel                 context.CancelFunc
	operations             *connectionLifecycle
	mutex                  sync.Mutex
	peers                  map[netip.Addr]*webPeerBudget
	active                 int
	access                 map[[32]byte]*webAccess
	attempts               map[[32]byte]*webLoginAttempt
	loginWorkers           *connectionLifecycle
	sockets                int
	socketPeers            map[netip.Addr]int
	terminalTimings        webTerminalTimings
	closeOnce              sync.Once
	closeErr               error
	remember               map[[32]byte]*webRememberAttempt
	rememberMutex          sync.Mutex // Durable binding commit/logout and linked-grant publication.
	assets                 *webui.Assets
	confirmations          map[[32]byte]*webManagementConfirmation
	oidcMutex              sync.Mutex
	oidcTickets            map[[32]byte]*oidcBrowserTransaction
	oidcStates             map[[32]byte]*oidcBrowserTransaction
	oidcBrowsers           map[[32]byte]*oidcBrowserTransaction
	oidcExchanges          int
	samlReplays            authorization.SamlReplayCache
	authenticationExpiries authenticationExpiries
}

func newWebService(svc *service) *webService {
	ctx, cancel := context.WithCancel(context.Background())
	return &webService{service: svc, ctx: ctx, webState: &webState{cancel: cancel, operations: newConnectionLifecycle(), loginWorkers: newConnectionLifecycle(), peers: make(map[netip.Addr]*webPeerBudget), access: make(map[[32]byte]*webAccess), attempts: make(map[[32]byte]*webLoginAttempt), socketPeers: make(map[netip.Addr]int), terminalTimings: defaultWebTerminalTimings(), remember: make(map[[32]byte]*webRememberAttempt), confirmations: make(map[[32]byte]*webManagementConfirmation)}}
}

func (this *webService) monitoring() *serviceMonitoring {
	if this.service == nil {
		return nil
	}
	return this.service.monitoring
}

// Lazy, bounded cleanup requires no per-token goroutines. Expired permissions
// with running children remain addressable for logout, never for new access.
func (this *webService) pruneLocked(now time.Time) {
	for key, permission := range this.confirmations {
		permission.access.mutex.Lock()
		closed := permission.access.closed
		permission.access.mutex.Unlock()
		if !permission.claiming && (closed || !now.Before(permission.expires)) {
			delete(this.confirmations, key)
		}
	}
	for key, attempt := range this.remember {
		if !attempt.claiming && !now.Before(attempt.proof.ExpiresAt()) {
			delete(this.remember, key)
		}
	}
	for key, attempt := range this.attempts {
		attempt.mutex.Lock()
		expired := !attempt.claiming && (attempt.consumed || attempt.conn.IsClosed())
		attempt.mutex.Unlock()
		if expired {
			select {
			case <-attempt.done:
				attempt.stop()
				delete(this.attempts, key)
			default:
			}
		}
	}
	for peer, budget := range this.peers {
		if budget.active == 0 && now.Sub(budget.since) >= time.Minute {
			delete(this.peers, peer)
		}
	}
	for key, access := range this.access {
		access.mutex.Lock()
		remove := access.closed || !now.Before(access.expires) && len(access.children) == 0
		access.mutex.Unlock()
		if remove {
			delete(this.access, key)
			access.releaseOwner()
		}
	}
}

func (this *webService) admit(peer netip.Addr, login bool, requests ...*http.Request) (func(), bool) {
	rejected := func(reason string) {
		if len(requests) > 0 {
			this.monitoring().httpRejected(requests[0], reason)
		}
	}
	release, ok := this.operations.register()
	if !ok {
		rejected("stopping")
		return nil, false
	}
	this.mutex.Lock()
	now := time.Now()
	this.pruneLocked(now)
	budget := this.peers[peer]
	if budget == nil && len(this.peers) < webMaximumPeers {
		budget = &webPeerBudget{since: now}
		this.peers[peer] = budget
	}
	if budget != nil && now.Sub(budget.since) >= time.Minute {
		budget.since = now
		budget.requests = 0
		budget.logins = 0
	}
	if budget == nil || this.active >= webMaximumWorkers || budget.active >= webMaximumWorkersPerPeer || budget.requests >= webMaximumRequestsPerMinute || login && (budget.logins >= webMaximumLoginsPerMinute || len(this.access)+len(this.attempts)+len(this.remember)+this.active >= webMaximumAccess) || this.ctx.Err() != nil {
		reason := "stopping"
		switch {
		case budget == nil:
			reason = "peers"
		case this.active >= webMaximumWorkers:
			reason = "workers"
		case budget.active >= webMaximumWorkersPerPeer:
			reason = "peer_workers"
		case budget.requests >= webMaximumRequestsPerMinute:
			reason = "request_rate"
		case login && budget.logins >= webMaximumLoginsPerMinute:
			reason = "login_rate"
		case login:
			reason = "login_capacity"
		}
		rejected(reason)
		this.mutex.Unlock()
		release()
		return nil, false
	}
	budget.requests++
	if login {
		budget.logins++
	}
	budget.active++
	this.active++
	this.mutex.Unlock()
	return func() { this.mutex.Lock(); budget.active--; this.active--; this.mutex.Unlock(); release() }, true
}

func (this *webService) Close() error {
	this.closeOnce.Do(func() {
		this.stop()
		this.mutex.Lock()
		access := make([]*webAccess, 0, len(this.access))
		for _, value := range this.access {
			access = append(access, value)
		}
		this.access = make(map[[32]byte]*webAccess)
		this.mutex.Unlock()
		for _, value := range access {
			this.closeErr = goerrors.Join(this.closeErr, value.close())
		}
		this.operations.waitUntilDrained()
		this.loginWorkers.waitUntilDrained()
		this.mutex.Lock()
		for _, attempt := range this.attempts {
			attempt.stop()
		}
		this.attempts = make(map[[32]byte]*webLoginAttempt)
		this.remember = make(map[[32]byte]*webRememberAttempt)
		this.confirmations = make(map[[32]byte]*webManagementConfirmation)
		this.mutex.Unlock()
		if this.assets != nil {
			this.closeErr = goerrors.Join(this.closeErr, this.assets.Close())
		}
	})
	return this.closeErr
}

func (this *webService) stop() { this.operations.stop(); this.loginWorkers.stop(); this.cancel() }

func (this *webService) serveHTTP(w http.ResponseWriter, r *http.Request) {
	conf := this.service.Configuration.Http
	if conf != nil && !conf.IsEnabled() {
		http.NotFound(w, r)
		return
	}
	loginRoute := r.URL.Path == "/login" || strings.HasPrefix(r.URL.Path, oidcBrowserPrefix) || strings.HasPrefix(r.URL.Path, webAPI+"oidc/") || strings.HasPrefix(r.URL.Path, webAPI+"saml/")
	if conf != nil && loginRoute && !conf.LoginFlow.IsEnabled() {
		http.NotFound(w, r)
		return
	}
	if conf != nil && !conf.WebUi.IsEnabled() && !loginRoute {
		if conf.LoginFlow.IsEnabled() && this.assets != nil && this.assets.LoginResourceAllowed(r.URL.Path) && r.URL.RawQuery == "" && !r.URL.ForceQuery {
			this.serveAsset(w, r)
		} else {
			http.NotFound(w, r)
		}
		return
	}
	if strings.HasPrefix(r.URL.Path, configuration.SamlBrowserPrefix) &&
		r.URL.Path != configuration.SamlBrowserPrefix && r.URL.Path != configuration.SamlBrowserPrefix+"return" {
		this.serveSaml(w, r)
		return
	}
	if r.URL.Path == "/login" || strings.HasPrefix(r.URL.Path, oidcBrowserPrefix) {
		this.serveOidc(w, r)
		return
	}
	// https.Boundary must already have validated TLS, authority and Origin. This
	// handler is installed only behind that boundary, never exposed standalone.
	api := r.URL.Path == "/api" || strings.HasPrefix(r.URL.Path, "/api/")
	asset := strings.HasPrefix(r.URL.Path, webui.Prefix)
	if (api || asset) && (r.URL.RawQuery != "" || r.URL.ForceQuery) {
		webError(w, http.StatusBadRequest, "query parameters are not accepted")
		return
	}
	if r.URL.Path == webAPI+"discovery" {
		this.describe(w, r)
		return
	}
	if strings.HasPrefix(r.URL.Path, webAPI+"oidc/") || strings.HasPrefix(r.URL.Path, webAPI+"saml/") {
		this.serveOidcAPI(w, r)
		return
	}
	if !api && !asset {
		this.describeDocument(w, r)
		return
	}
	if strings.HasPrefix(r.URL.Path, webui.Prefix) || strings.HasPrefix(r.URL.Path, webui.CustomPrefix) {
		this.serveAsset(w, r)
		return
	}
	if r.URL.Path == webAPI+"terminal" {
		this.serveWebSocketTerminal(w, r)
		return
	}
	if r.URL.Path == webAPI+"management/channel" {
		this.serveWebSocketManagement(w, r)
		return
	}
	switch r.URL.Path {
	case webAPI + "login/password", webAPI + "login/interactive", webAPI + "login/oidc", webAPI + "login/saml", webAPI + "login/public-key", webAPI + "login/poll", webAPI + "login/reply", webAPI + "login/cancel", webAPI + "access", webAPI + "logout":
	case webAPI + "remember/enroll", webAPI + "remember/resume", webAPI + "remember/revoke", webAPI + "remember/prove":
	case webAPI + "management/flows/list", webAPI + "management/sessions/list", webAPI + "management/sessions/show":
	case webAPI + "management/auditlogs/list", webAPI + "management/recordings/list":
	case webAPI + "management/audit-events/list", webAPI + "management/recordings/verify":
	case webAPI + "management/version/show":
	case webAPI + "management/sessions/prepare", webAPI + "management/sessions/confirm", webAPI + "management/sessions/cancel":
	case webAPI + "management/artifacts/recording", webAPI + "management/artifacts/audit", webAPI + "management/artifacts/recordings":
	default:
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		webError(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	peer, err := webPeer(r)
	if err != nil {
		webError(w, http.StatusBadRequest, "invalid direct peer")
		return
	}
	isLogin := r.URL.Path == webAPI+"login/password" || r.URL.Path == webAPI+"login/interactive" || r.URL.Path == webAPI+"login/oidc" || r.URL.Path == webAPI+"login/saml" || r.URL.Path == webAPI+"login/public-key"
	isLogin = isLogin || strings.HasPrefix(r.URL.Path, webAPI+"remember/") && r.URL.Path != webAPI+"remember/prove"
	isLogin = isLogin || r.URL.Path == webAPI+"management/sessions/prepare"
	isLogin = isLogin || r.URL.Path == webAPI+"management/artifacts/recording" || r.URL.Path == webAPI+"management/artifacts/audit"
	isLogin = isLogin || r.URL.Path == webAPI+"management/artifacts/recordings"
	// Recording metadata inspection can traverse large signed artifacts. Share
	// the existing bounded heavy-operation admission budget, not only read RPS.
	isLogin = isLogin || r.URL.Path == webAPI+"management/recordings/list" || r.URL.Path == webAPI+"management/recordings/verify" || r.URL.Path == webAPI+"management/audit-events/list"
	release, ok := this.admit(peer, isLogin, r)
	if !ok {
		w.Header().Set("Retry-After", "60")
		webError(w, http.StatusTooManyRequests, "web request limit reached")
		return
	}
	defer release()
	ctx, cancel := context.WithCancel(r.Context())
	if !managementLongRead(r.URL.Path) {
		cancel()
		ctx, cancel = context.WithTimeout(r.Context(), 20*time.Second)
	}
	defer cancel()
	stop := context.AfterFunc(this.ctx, cancel)
	defer stop()
	// Cancellation must also interrupt a slow request body, not only authorizer
	// calls. Real HTTP/1 and HTTP/2 writers support request read deadlines.
	controller := http.NewResponseController(w)
	readBudget := 20 * time.Second
	if conf := this.service.Configuration.Http; conf != nil && conf.ReadHeaderTimeout.Native() > 0 {
		readBudget = min(readBudget, conf.ReadHeaderTimeout.Native())
	}
	_ = controller.SetReadDeadline(time.Now().Add(readBudget))
	_ = controller.SetWriteDeadline(time.Now().Add(20 * time.Second))
	body := r.Body
	readStopped := make(chan struct{})
	stopRead := context.AfterFunc(ctx, func() {
		defer close(readStopped)
		_ = controller.SetReadDeadline(time.Now())
		_ = controller.SetWriteDeadline(time.Now())
		_ = body.Close()
	})
	defer func() {
		if !stopRead() {
			<-readStopped
		}
	}()
	r = r.WithContext(ctx)
	values, err := webJSON(w, r, webRequestFields(r.URL.Path)...)
	if err != nil {
		webError(w, http.StatusBadRequest, "invalid JSON request")
		return
	}
	scope, err := requestWebScope(r, values["slug"])
	if err != nil {
		webError(w, http.StatusBadRequest, "invalid flow slug")
		return
	}
	if r.URL.Path == webAPI+"login/password" {
		this.password(w, r, scope, values)
		return
	}
	if strings.HasPrefix(r.URL.Path, webAPI+"login/") {
		this.handleAttempt(w, r, scope, peer, values)
		return
	}
	if strings.HasPrefix(r.URL.Path, webAPI+"remember/") {
		this.handleRemember(w, r, scope, peer, values)
		return
	}
	if strings.HasPrefix(r.URL.Path, webAPI+"management/") {
		this.handleManagement(w, r, scope, values)
		return
	}
	if len(values) != 1 {
		webError(w, http.StatusBadRequest, "only slug is accepted")
		return
	}
	token := webBearer(r)
	if r.URL.Path == webAPI+"logout" {
		if err := this.logout(scope, token); err != nil {
			if goerrors.Is(err, errWebAccessDenied) {
				webError(w, http.StatusUnauthorized, "web access denied")
			} else {
				webError(w, http.StatusServiceUnavailable, "web logout could not be persisted")
			}
			return
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	access, err := this.lookup(scope, token, false)
	if err != nil {
		webError(w, http.StatusUnauthorized, "web access denied")
		return
	}
	monitoringHTTPFlow(r.Context(), access.auth.Flow())
	conn, err := newWebLoginConnection(ctx, r, scope, access.user)
	if err != nil {
		webError(w, http.StatusBadRequest, "invalid request")
		return
	}
	defer conn.Close()
	base := &environmentContext{service: this.service, connection: conn, authorization: access.auth}
	if err := this.validate(base, access); err != nil {
		webError(w, http.StatusUnauthorized, "web access denied")
		return
	}
	access.mutex.Lock()
	closed := access.closed
	access.mutex.Unlock()
	if closed {
		webError(w, http.StatusUnauthorized, "web access denied")
		return
	}
	webJSONResponse(w, http.StatusOK, this.accessResponse(access, ""))
}

func (this *webService) password(w http.ResponseWriter, r *http.Request, scope webScope, values map[string]string) {
	if len(values) != 3 || !validWebLoginUser(values["user"]) || len(values["password"]) > 4096 {
		webError(w, http.StatusBadRequest, "invalid password request")
		return
	}
	conn, err := newWebLoginConnection(r.Context(), r, scope, values["user"])
	if err != nil {
		webError(w, http.StatusBadRequest, "invalid request")
		return
	}
	defer conn.Close()
	conn.monitoringAttempt = this.service.monitoring.loginAttempt(audit.AuthenticationMethodPassword)
	request := &passwordAuthorizeRequest{authorizeRequest: authorizeRequest{service: this.service, connection: conn}, password: values["password"]}
	auth, err := this.service.authorizer.AuthorizePassword(request)
	if err != nil {
		conn.monitoringAttempt.finish("", monitoringBrowserAuthenticationResult(err))
		webError(w, http.StatusServiceUnavailable, "authentication unavailable")
		return
	}
	this.completeAuthentication(w, r.Context(), conn, auth, audit.AuthenticationMethodPassword)
}

func validWebLoginUser(user string) bool {
	return bconn.ValidHttpLoginUser(user)
}

// Every verified adapter converges here. An attempt token, certificate CA
// signature or a public-key eligibility decision cannot substitute for proof.
func (this *webService) completeAuthentication(w http.ResponseWriter, ctx context.Context, conn *webLoginConnection, auth authorization.Authorization, method audit.AuthenticationMethod, primaryKey ...ssh.PublicKey) {
	result := "error"
	defer func() {
		var flow configuration.FlowName
		if auth != nil {
			flow = auth.Flow()
		}
		conn.monitoringAttempt.finish(flow, result)
	}()
	attempt, _ := conn.Lifetime().Value(oidcAuthenticationKey{}).(*oidcAuthentication)
	defer func() { this.finishOidcAuthentication(attempt, false, "access_denied") }()
	ctx, cancel := this.oidcCompletionContext(ctx, attempt)
	defer cancel()
	if auth == nil || !auth.IsAuthorized() || auth.FindSession() == nil {
		result = "denied"
		webError(w, http.StatusUnauthorized, "authentication denied")
		return
	}
	if auth.Flow() != auth.FindSession().Flow() || ctx.Err() != nil || conn.IsClosed() {
		webError(w, http.StatusServiceUnavailable, "authentication unavailable")
		return
	}
	if !this.flowCurrent(auth.Flow(), this.flowRevision(auth.Flow())) {
		result = "denied"
		webError(w, http.StatusUnauthorized, "configuration changed; authenticate again")
		return
	}
	ctx = context.WithValue(ctx, auditConnectionContextKey{}, conn)
	monitoringHTTPFlow(ctx, auth.Flow())
	base := &environmentContext{service: this.service, connection: conn, authorization: auth, executionContext: ctx}
	if err := this.service.validateTerminalAuthorization(base); err != nil || this.service.sessionConnections.isRevoked(auth.FindSession()) {
		if auditErr := this.service.recordAuthenticationCompletedFor(ctx, conn, auth, method, audit.EventOutcomeDenied, audit.EventReasonSessionIncompatible); auditErr != nil {
			webError(w, http.StatusServiceUnavailable, "authentication unavailable")
			return
		}
		webError(w, http.StatusForbidden, "authentication denied")
		result = "denied"
		return
	}
	// Mint only after the completed-success audit is durable under its policy.
	if err := this.service.recordAuthenticationCompletedFor(ctx, conn, auth, method, audit.EventOutcomeSuccess, ""); err != nil {
		webError(w, http.StatusServiceUnavailable, "authentication unavailable")
		return
	}
	if conn.IsClosed() {
		webError(w, http.StatusServiceUnavailable, "authentication unavailable")
		return
	}
	credential := authentication.SessionCredential{Kind: authorization.KindOf(auth), Method: string(method)}
	if method == audit.AuthenticationMethodPublicKey && len(primaryKey) == 1 && primaryKey[0] != nil {
		credential.PublicKey = base64.StdEncoding.EncodeToString(primaryKey[0].Marshal())
	}
	if credential.Validate() != nil {
		credential = authentication.SessionCredential{}
	} // Unsupported adapters may log in without enabling RememberMe.
	token, access, err := this.issue(conn.scope, base, credential, nil)
	if err != nil {
		webError(w, http.StatusServiceUnavailable, "web access unavailable")
		return
	}
	this.service.oidcRefresh.register(auth.FindSession())
	result = "success"
	webJSONResponse(w, http.StatusOK, this.accessResponse(access, token))
}

func (this *webService) accessResponse(access *webAccess, token string) any {
	name := access.auth.Flow().String()
	title := name
	for _, flow := range this.service.Configuration.Flows {
		if flow.Name == access.auth.Flow() {
			title = flow.GetTitle()
			break
		}
	}
	kind := "terminal"
	if this.service.isManagementFlow(access.auth.Flow()) {
		kind = "management"
	}
	return struct {
		Status            string       `json:"status"`
		AccessToken       string       `json:"accessToken,omitempty"`
		ExpiresAt         time.Time    `json:"expiresAt"`
		Scope             webScope     `json:"scope"`
		Principal         string       `json:"principal"`
		RequestingUser    string       `json:"requestingUser,omitempty"`
		Environment       string       `json:"environment"`
		TerminalAvailable bool         `json:"terminalAvailable"`
		KeepAlive         webKeepAlive `json:"keepAlive"`
		RememberMe        string       `json:"rememberMe"`
		Flow              struct {
			Name  string `json:"name"`
			Title string `json:"title"`
		} `json:"flow"`
	}{"authorized", token, access.expires, access.scope, access.identity.Principal, access.user, kind, kind != "management", access.keepAlive, this.service.rememberMePolicy(access.auth.Flow()).String(), struct {
		Name  string `json:"name"`
		Title string `json:"title"`
	}{name, title}}
}

// Workload links live exclusively in browser fragments. Never serve a slug or
// management target as a document path, nor redirect such paths to a fragment.
func (this *webService) describeDocument(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" || r.URL.RawQuery != "" || r.URL.ForceQuery {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	release, admitted := this.admitAsset(w, r)
	if !admitted {
		return
	}
	defer release()
	if strings.Contains(r.Header.Get("Accept"), "application/json") {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	scope, err := requestWebScope(r, "")
	if err != nil {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	host := scope.selection().Host
	for _, flow := range this.service.Configuration.Flows {
		if flow.Http.IsEnabled() && flow.Requirement.Http.MatchesHost(host) {
			if !this.serveDocument(w, r) {
				webError(w, http.StatusServiceUnavailable, "browser application unavailable")
			}
			return
		}
	}
	w.WriteHeader(http.StatusNotFound)
}

func (this *webService) describe(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		webError(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	peer, err := webPeer(r)
	if err != nil {
		webError(w, http.StatusBadRequest, "invalid direct peer")
		return
	}
	release, admitted := this.admit(peer, false, r)
	if !admitted {
		w.Header().Set("Retry-After", "60")
		webError(w, http.StatusTooManyRequests, "web request limit reached")
		return
	}
	defer release()
	_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(20 * time.Second))
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(20 * time.Second))
	if this.service.authorizerDiscovery == nil {
		webError(w, http.StatusServiceUnavailable, "discovery unavailable")
		return
	}
	fields, err := webJSON(w, r, "slug")
	if err != nil {
		webError(w, http.StatusBadRequest, "invalid discovery request")
		return
	}
	slug := fields["slug"]
	scope, err := requestWebScope(r, slug)
	if err != nil {
		webError(w, http.StatusBadRequest, "invalid discovery request")
		return
	}
	host := scope.selection().Host
	if slug == "" {
		possible := false
		for _, flow := range this.service.Configuration.Flows {
			possible = possible || flow.Http.IsEnabled() && flow.Requirement.Http.MatchesHost(host)
		}
		if !possible {
			http.NotFound(w, r)
			return
		}
	}
	links, err := this.service.Configuration.Flows.HttpDiscovery(host)
	if err != nil {
		webError(w, http.StatusServiceUnavailable, "discovery unavailable")
		return
	}
	if this.service.authorizerDiscovery == nil {
		webError(w, http.StatusServiceUnavailable, "discovery unavailable")
		return
	}
	describe := func(slug string) (authorization.HttpLoginDescription, error) {
		if https.LoopbackHTTP(r) {
			if provider, ok := this.service.authorizerDiscovery.(authorization.HttpOriginLoginDescriber); ok {
				return provider.DescribeHttpLoginOrigin(scope.Origin, slug)
			}
			return authorization.HttpLoginDescription{}, fmt.Errorf("loopback HTTP discovery unavailable")
		}
		return this.service.authorizerDiscovery.DescribeHttpLogin(r.Host, slug)
	}
	description, err := describe(slug)
	if err != nil {
		webError(w, http.StatusServiceUnavailable, "discovery unavailable")
		return
	}
	if !description.Available && slug != "" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	if description.Options == nil {
		description.Options = []authorization.LoginOption{}
	}
	root := description
	if slug != "" {
		root, err = describe("")
		if err != nil {
			webError(w, http.StatusServiceUnavailable, "discovery unavailable")
			return
		}
	}
	webJSONResponse(w, http.StatusOK, struct {
		Scope             webScope                    `json:"scope"`
		PublishedSlugs    []string                    `json:"publishedSlugs,omitempty"`
		LoginOptions      []authorization.LoginOption `json:"loginOptions"`
		RootAvailable     bool                        `json:"rootAvailable"`
		FrontendAvailable bool                        `json:"frontendAvailable"`
	}{scope, links, description.Options, root.Available, this.assets != nil && this.assets.Available()})
}

// The current protocol has a flat string-only payload. Reject duplicate keys,
// nulls, unknown fields, trailing JSON and private-key/password extras explicitly.
func webJSON(w http.ResponseWriter, r *http.Request, fields ...string) (map[string]string, error) {
	return webJSONObject(w, r, true, fields...)
}

func webJSONObject(w http.ResponseWriter, r *http.Request, requireSlug bool, fields ...string) (result map[string]string, rErr error) {
	defer func() {
		var limit *http.MaxBytesError
		if rErr != nil && (goerrors.As(rErr, &limit) || r.ContentLength > webLoginBodyLimit) {
			if observation, _ := r.Context().Value(monitoringRequestKey{}).(*monitoringRequest); observation != nil {
				observation.monitor.httpRejected(r, "body_limit")
			}
		}
	}()
	contentType, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || contentType != "application/json" || len(params) > 1 || params["charset"] != "" && !strings.EqualFold(params["charset"], "utf-8") {
		return nil, fmt.Errorf("JSON required")
	}
	for key := range params {
		if key != "charset" {
			return nil, fmt.Errorf("invalid content type parameter")
		}
	}
	if r.Header.Get("Content-Encoding") != "" {
		return nil, fmt.Errorf("encoded body forbidden")
	}
	body := http.MaxBytesReader(w, r.Body, webLoginBodyLimit)
	defer body.Close()
	decoder := json.NewDecoder(body)
	start, err := decoder.Token()
	if err != nil || start != json.Delim('{') {
		return nil, fmt.Errorf("object required")
	}
	result = make(map[string]string)
	for decoder.More() {
		key, err := decoder.Token()
		if err != nil {
			return nil, err
		}
		name, ok := key.(string)
		if !ok {
			return nil, fmt.Errorf("invalid field")
		}
		if _, exists := result[name]; exists {
			return nil, fmt.Errorf("duplicate field")
		}
		allowed := requireSlug && name == "slug"
		for _, field := range fields {
			allowed = allowed || name == field
		}
		if !allowed {
			return nil, fmt.Errorf("unknown field")
		}
		var raw json.RawMessage
		if err := decoder.Decode(&raw); err != nil {
			return nil, err
		}
		if len(raw) == 0 || raw[0] != '"' || !utf8.Valid(raw) {
			return nil, fmt.Errorf("string required")
		}
		var value string
		if err := json.Unmarshal(raw, &value); err != nil {
			return nil, err
		}
		result[name] = value
	}
	if _, err := decoder.Token(); err != nil {
		return nil, err
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, fmt.Errorf("trailing JSON")
	}
	if _, exists := result["slug"]; requireSlug && !exists {
		return nil, fmt.Errorf("missing slug")
	}
	return result, nil
}

func webRequestFields(path string) []string {
	switch path {
	case webAPI + "login/password":
		return []string{"user", "password"}
	case webAPI + "login/interactive", webAPI + "login/oidc", webAPI + "login/saml":
		return []string{"user"}
	case webAPI + "login/public-key":
		return []string{"user", "publicKey"}
	case webAPI + "login/reply":
		return []string{"sequence", "answer", "signature"}
	case webAPI + "remember/enroll":
		return []string{"publicKey"}
	case webAPI + "remember/resume", webAPI + "remember/revoke":
		return []string{"flow", "sessionId", "bindingId"}
	case webAPI + "remember/prove":
		return []string{"signature"}
	case webAPI + "management/flows/list":
		return []string{"limit", "after", "sort", "query", "filterField", "filterOperator", "filterValue"}
	case webAPI + "management/version/show":
		return []string{"long"}
	case webAPI + "management/auditlogs/list":
		return []string{"limit", "after", "sort", "query", "filterField", "filterOperator", "filterValue"}
	case webAPI + "management/recordings/list":
		return []string{"auditlog", "limit", "after", "flow", "sessionId", "user", "target", "startedFrom", "startedUntil", "status", "sort", "query", "filterField", "filterOperator", "filterValue"}
	case webAPI + "management/recordings/verify":
		return []string{"auditlog"}
	case webAPI + "management/audit-events/list":
		return []string{"auditlog", "limit", "after", "flow", "sessionId", "id", "sensitive", "sort", "query", "filterField", "filterOperator", "filterValue"}
	case webAPI + "management/sessions/list":
		return []string{"limit", "after", "flow", "user", "state", "sort", "query", "filterField", "filterOperator", "filterValue"}
	case webAPI + "management/sessions/show":
		return []string{"flow", "id"}
	case webAPI + "management/artifacts/recording":
		return []string{"auditlog", "id"}
	case webAPI + "management/artifacts/audit", webAPI + "management/artifacts/recordings":
		return []string{"auditlog"}
	case webAPI + "management/sessions/prepare":
		return []string{"flow", "id", "action"}
	case webAPI + "management/sessions/confirm", webAPI + "management/sessions/cancel":
		return []string{"confirmationToken"}
	default:
		return nil
	}
}

func webJSONResponse(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}
func webError(w http.ResponseWriter, status int, message string) {
	webJSONResponse(w, status, struct {
		Error string `json:"error"`
	}{message})
}
