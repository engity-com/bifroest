package service

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"mime"
	"net/http"
	"strings"
	"time"

	"github.com/engity-com/bifroest/pkg/authorization"
	"github.com/engity-com/bifroest/pkg/configuration"
	bconn "github.com/engity-com/bifroest/pkg/connection"
)

func (this *webService) LoginSaml(req authorization.InteractiveRequest, client *authorization.SamlAuthorizer) (*authorization.SamlResult, error) {
	conf := client.Configuration()
	attempt, _ := req.Context().Value(oidcAuthenticationKey{}).(*oidcAuthentication)
	selection, err := bconn.SelectionOf(req)
	if err != nil || attempt == nil {
		return nil, fmt.Errorf("original SAML login attempt unavailable")
	}
	if selection.Transport == bconn.TransportHttp {
		conn, ok := req.Connection().(*webLoginConnection)
		if !ok || attempt.initiator.name == "" || conn.scope.Origin != conf.Origin() || conn.scope.Prefix != conf.EffectivePathPrefix() {
			return nil, fmt.Errorf("SAML login requires its configured public origin and prefix")
		}
	}
	ticket, err := oidcRandom()
	if err != nil {
		return nil, err
	}
	parent := req.Context()
	if lifetime, ok := req.Connection().(bconn.LifetimeAware); ok {
		parent = lifetime.Lifetime()
	}
	deadline := time.Now().Add(conf.LoginTimeout.Native())
	if earlier, ok := req.Context().Deadline(); ok && earlier.Before(deadline) {
		deadline = earlier
	}
	ctx, cancel := context.WithDeadline(parent, deadline)
	remote := req.Connection().Remote()
	tx := &oidcBrowserTransaction{
		ctx: ctx, cancel: cancel, origin: conf.Origin(), prefix: conf.EffectivePathPrefix(),
		peer: remote.Host().String(), user: remote.User(), ssh: selection.Transport == bconn.TransportSsh,
		initiator: attempt.initiator, phase: "created", samlClient: client,
		samlRevision: this.flowRevision(client.Flow()), samlDone: make(chan *authorization.SamlResult, 1),
	}
	this.oidcMutex.Lock()
	this.pruneOidcLocked()
	if this.oidcTickets == nil {
		this.oidcTickets = make(map[[32]byte]*oidcBrowserTransaction)
		this.oidcStates = make(map[[32]byte]*oidcBrowserTransaction)
		this.oidcBrowsers = make(map[[32]byte]*oidcBrowserTransaction)
	}
	active, peers := 0, 0
	used := make(map[string]bool)
	for _, pending := range this.oidcTickets {
		if !oidcTerminal(pending) {
			active++
			used[pending.comparison] = true
			if pending.peer == tx.peer {
				peers++
			}
		}
	}
	for tx.comparison == "" || used[tx.comparison] {
		tx.comparison, err = oidcCode()
		if err != nil {
			break
		}
	}
	key := sha256.Sum256([]byte(ticket))
	if err != nil || attempt.finished || this.ctx.Err() != nil || ctx.Err() != nil ||
		active >= webMaximumAttempts || peers >= webMaximumAttemptsPerPeer ||
		len(this.oidcTickets) >= oidcMaximumRecords || this.oidcTickets[key] != nil {
		this.oidcMutex.Unlock()
		cancel()
		return nil, fmt.Errorf("SAML login capacity unavailable")
	}
	this.oidcTickets[key] = tx
	attempt.transactions = append(attempt.transactions, tx)
	attempt.current = tx
	this.oidcMutex.Unlock()
	stopShutdown := context.AfterFunc(this.ctx, cancel)
	context.AfterFunc(ctx, func() {
		stopShutdown()
		this.oidcMutex.Lock()
		defer this.oidcMutex.Unlock()
		this.expireOidcLocked(tx)
	})
	address := conf.Origin() + conf.EffectivePathPrefix() + configuration.SamlBrowserPrefix + "#start/" + ticket
	message := "Open the following URL in your browser to sign in: " + address
	if tx.ssh {
		message += "\nConfirm the SSH code " + tx.comparison + " in your browser."
	}
	if bounded, ok := req.(interface {
		SendOidcInfo(context.Context, string) error
	}); ok {
		err = bounded.SendOidcInfo(ctx, message)
	} else {
		err = req.SendInfo(message)
	}
	if err != nil {
		cancel()
		return nil, fmt.Errorf("SAML login client disconnected")
	}
	select {
	case result := <-tx.samlDone:
		if result != nil && req.Context().Err() == nil && ctx.Err() == nil {
			return result, nil
		}
	case <-ctx.Done():
	case <-req.Context().Done():
		cancel()
	}
	return nil, fmt.Errorf("SAML browser authentication denied or expired")
}

func (this *webService) configuredSaml(r *http.Request) (*configuration.AuthorizationSaml, configuration.FlowName) {
	scope, err := requestWebScope(r, "")
	if err != nil {
		return nil, ""
	}
	for _, flow := range this.service.Configuration.Flows {
		conf, ok := flow.Authorization.V.(*configuration.AuthorizationSaml)
		if ok && conf.Origin() == scope.Origin && conf.EffectivePathPrefix() == scope.Prefix &&
			(r.URL.Path == conf.ACSPath() || r.URL.Path == conf.MetadataPath()) {
			return conf, flow.Name
		}
	}
	return nil, ""
}

// Called only by the HTTPS boundary, after transport/proxy/path normalization.
// The matcher is configuration-only and never reads metadata or session files.
func (this *service) isSamlACS(r *http.Request) bool {
	owner := this
	if this.resources != nil {
		selection, release, err := this.runtime.selectCurrent()
		if err != nil {
			return false
		}
		defer release()
		owner, err = this.resources.generationService(selection.generation)
		if err != nil {
			return false
		}
	}
	if owner.web == nil || !owner.Configuration.Http.IsEnabled() || !owner.Configuration.Http.LoginFlow.IsEnabled() {
		return false
	}
	conf, _ := owner.web.forService(owner).configuredSaml(r)
	return conf != nil && r.URL.Path == conf.ACSPath()
}

func (this *webService) serveSaml(w http.ResponseWriter, r *http.Request) {
	conf, flow := this.configuredSaml(r)
	if conf == nil {
		http.NotFound(w, r)
		return
	}
	if r.URL.Path == conf.ACSPath() {
		this.samlACS(w, r, conf, flow)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead || r.URL.RawQuery != "" || r.URL.ForceQuery {
		webError(w, 400, "invalid metadata request")
		return
	}
	providers, ok := this.service.authorizer.(interface {
		SamlAuthorizer(configuration.FlowName) *authorization.SamlAuthorizer
	})
	if !ok || providers.SamlAuthorizer(flow) == nil {
		webError(w, 503, "SAML metadata unavailable")
		return
	}
	raw, err := providers.SamlAuthorizer(flow).Metadata()
	if err != nil {
		webError(w, 503, "SAML metadata unavailable")
		return
	}
	w.Header().Set("Content-Type", "application/samlmetadata+xml")
	if r.Method != http.MethodHead {
		_, _ = w.Write(raw)
	}
}

func (this *webService) samlACS(w http.ResponseWriter, r *http.Request, conf *configuration.AuthorizationSaml, flow configuration.FlowName) {
	mediaType, parameters, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if r.Method != http.MethodPost || err != nil || mediaType != "application/x-www-form-urlencoded" ||
		len(parameters) != 0 && (len(parameters) != 1 || !strings.EqualFold(parameters["charset"], "utf-8")) ||
		r.URL.RawQuery != "" || r.URL.ForceQuery || r.Header.Get("Content-Encoding") != "" || r.Header.Get("Upgrade") != "" {
		webError(w, 400, "invalid SAML POST")
		return
	}
	peer, err := webPeer(r)
	if err != nil {
		webError(w, 400, "invalid peer")
		return
	}
	release, admitted := this.admit(peer, false, r)
	if !admitted {
		webError(w, 429, "login capacity unavailable")
		return
	}
	defer release()
	_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(10 * time.Second))
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(20 * time.Second))
	r.Body = http.MaxBytesReader(w, r.Body, 512<<10)
	if r.ParseForm() != nil || len(r.PostForm) != 2 || len(r.PostForm["SAMLResponse"]) != 1 || len(r.PostForm["RelayState"]) != 1 {
		webError(w, 400, "invalid SAML form")
		return
	}
	relay, encoded := r.PostForm.Get("RelayState"), r.PostForm.Get("SAMLResponse")
	if !oidcValidToken(relay) || len(encoded) > base64.StdEncoding.EncodedLen(authorization.SamlXMLLimit) {
		webError(w, 400, "invalid SAML response")
		return
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(encoded)
	if err != nil {
		webError(w, 400, "invalid SAML response")
		return
	}
	this.oidcMutex.Lock()
	this.pruneOidcLocked()
	tx := this.oidcStates[sha256.Sum256([]byte(relay))]
	if tx == nil || tx.samlClient == nil || tx.samlClient.Flow() != flow || tx.phase != "redirected" ||
		tx.origin != conf.Origin() || tx.prefix != conf.EffectivePathPrefix() ||
		tx.samlClient.Configuration().ACSURL() != conf.ACSURL() || !this.flowCurrent(flow, tx.samlRevision) {
		this.oidcMutex.Unlock()
		webError(w, 401, "SAML response denied")
		return
	}
	if this.oidcExchanges >= oidcMaximumExchanges {
		this.oidcMutex.Unlock()
		webError(w, 429, "verification capacity unavailable")
		return
	}
	this.oidcExchanges++
	tx.phase = "exchanging"
	this.oidcMutex.Unlock()
	result, verifyErr := tx.samlClient.VerifyResponse(tx.ctx, raw, tx.samlRequest)
	handle, handleErr := oidcRandom()
	this.oidcMutex.Lock()
	this.oidcExchanges--
	if verifyErr != nil || handleErr != nil || oidcTransactionError(tx) != nil ||
		oidcTerminal(tx) || !this.flowCurrent(flow, tx.samlRevision) {
		this.finishOidcLocked(tx, "denied", "identity_failed")
		this.oidcMutex.Unlock()
		webError(w, 401, "SAML response denied")
		return
	}
	tx.samlResult, tx.samlReturn, tx.phase = result, handle, "returning"
	this.oidcMutex.Unlock()
	// No binding cookie is set here. The cross-site POST has not proved
	// possession of the original browser, even with a valid IdP signature.
	http.Redirect(w, r, conf.Origin()+conf.EffectivePathPrefix()+configuration.SamlBrowserPrefix+"return#finish/"+handle, http.StatusSeeOther)
}

func (this *webService) finalizeSaml(w http.ResponseWriter, r *http.Request, handle string) {
	scope, err := requestWebScope(r, "")
	if err != nil || !oidcValidToken(handle) {
		webError(w, 401, "SAML return denied")
		return
	}
	this.oidcMutex.Lock()
	defer this.oidcMutex.Unlock()
	this.pruneOidcLocked()
	var tx *oidcBrowserTransaction
	for _, candidate := range this.oidcTickets {
		if candidate.samlClient != nil && oidcEqual(candidate.samlReturn, handle) {
			tx = candidate
			break
		}
	}
	// Validate possession BEFORE consuming the handle. A forwarded return URL
	// is neither a login credential nor permission to burn another browser's login.
	if tx == nil || tx.phase != "returning" || tx.samlResult == nil ||
		!oidcBound(r, tx) || !tx.ssh && !tx.initiator.matches(r) ||
		tx.origin != scope.Origin || tx.prefix != scope.Prefix ||
		!this.flowCurrent(tx.samlClient.Flow(), tx.samlRevision) ||
		!time.Now().Before(tx.samlResult.ExpiresAt()) {
		webError(w, 401, "SAML return denied")
		return
	}
	tx.samlReturn = ""
	this.browserCandidateLocked(tx)
	webJSONResponse(w, 200, this.oidcViewLocked(tx))
}
