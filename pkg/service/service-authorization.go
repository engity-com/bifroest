package service

import (
	"context"

	essh "github.com/engity-com/ssh-server-go"
	gossh "golang.org/x/crypto/ssh"

	"github.com/engity-com/bifroest/pkg/audit"
	"github.com/engity-com/bifroest/pkg/authorization"
	"github.com/engity-com/bifroest/pkg/configuration"
	bconn "github.com/engity-com/bifroest/pkg/connection"
	"github.com/engity-com/bifroest/pkg/errors"
	"github.com/engity-com/bifroest/pkg/session"
)

func (this *service) handlePublicKey(ctx essh.Context, _ gossh.ConnMetadata, key essh.PublicKey) (bool, error) {
	if conn := this.connection(ctx); conn != nil {
		conn.authenticationAttempted.Store(true)
	}
	return this.authorizePublicKey(ctx, key, false)
}

func (this *service) authorizePublicKey(ctx essh.Context, key essh.PublicKey, verified bool) (bool, error) {
	conn := this.connection(ctx)
	if conn == nil {
		return false, nil
	}
	l := conn.logger.
		With("key", key.Type()+":"+gossh.FingerprintLegacyMD5(key))

	keyTypeAllowed, err := this.Configuration.Ssh.Keys.KeyAllowed(key)
	if err != nil {
		return false, errors.Newf(errors.System, "cannot check key type: %w", err)
	}
	if !keyTypeAllowed {
		l.Debug("public key type forbidden")
		return false, nil
	}

	if _, isCertificate := key.(*gossh.Certificate); !isCertificate {
		if _, ok := ctx.Value(handshakeKeyCtxKey).(essh.PublicKey); !ok {
			ctx.SetValue(handshakeKeyCtxKey, key)
		}
	}

	authReq := authorizeRequest{
		service:    this,
		connection: conn,
	}

	auth, err := this.authorizer.AuthorizePublicKey(&publicKeyAuthorizeRequest{authReq, key, verified})
	if err != nil {
		if errors.IsType(err, errors.User) {
			l.WithError(err).Debug("public key failed by user")
			return false, nil
		}
		return false, errors.Newf(errors.System, "cannot resolve public key authorization request: %w", err)
	}

	if auth == nil || !auth.IsAuthorized() {
		l.Debug("public key rejected")
		return false, nil
	}
	if !verified {
		// An accepted eligibility probe is not authentication. In particular, do
		// not publish it in the connection context, track the session, schedule
		// OIDC refresh or emit authentication-completed events here.
		l.Debug("public key candidate accepted; awaiting possession proof")
		return true, nil
	}
	if compatible, err := authReq.IsSessionCompatible(auth); err != nil {
		return false, errors.Newf(errors.System, "cannot validate environment session compatibility: %w", err)
	} else if !compatible {
		if err := this.recordAuthenticationCompleted(ctx, auth, audit.AuthenticationMethodPublicKey, audit.EventOutcomeDenied, audit.EventReasonSessionIncompatible); err != nil {
			return false, err
		}
		l.Debug("public key session is incompatible with the current environment")
		return false, nil
	}

	ctx.SetValue(authorizationCtxKey, auth)
	prepareSSHRemember(ctx, auth, "public-key", key)
	if this.sessions != nil {
		if sess := auth.FindSession(); sess != nil {
			this.sessionConnections.track(conn, sess)
			if conn.IsClosed() {
				return false, nil
			}
			this.oidcRefresh.register(sess)
		}
	}
	// We've authorized via the regular public key we do not store them.
	ctx.SetValue(handshakeKeyCtxKey, nil)

	l.Debug("public key accepted")
	return true, nil
}

func (this *service) verifiedPublicKeyAuditCallback(ctx essh.Context) func(gossh.ConnMetadata, gossh.PublicKey, *gossh.Permissions, string) (*gossh.Permissions, error) {
	return func(_ gossh.ConnMetadata, key gossh.PublicKey, permissions *gossh.Permissions, _ string) (*gossh.Permissions, error) {
		// x/crypto may cache the unsigned callback result. Always resolve again
		// after its signature check, for raw keys as well as user certificates.
		accepted, err := this.authorizePublicKey(ctx, key, true)
		if err != nil {
			return nil, err
		}
		if !accepted {
			return nil, errors.User.Newf("public key rejected after possession verification")
		}
		auth, _ := ctx.Value(authorizationCtxKey).(authorization.Authorization)
		if auth == nil {
			return nil, errors.System.Newf("no authorization resolved after public key verification")
		}
		if err := this.recordAuthenticationCompleted(ctx, auth, audit.AuthenticationMethodPublicKey, audit.EventOutcomeSuccess, ""); err != nil {
			return nil, err
		}
		return permissions, nil
	}
}

func (this *service) handlePassword(ctx essh.Context, _ gossh.ConnMetadata, password string) (bool, error) {
	conn := this.connection(ctx)
	if conn == nil {
		return false, nil
	}
	l := conn.logger

	authReq := authorizeRequest{service: this, connection: conn}
	auth, err := this.authorizer.AuthorizePassword(&passwordAuthorizeRequest{
		authorizeRequest: authReq,
		password:         password,
	})
	if err != nil {
		if errors.IsType(err, errors.User) {
			l.WithError(err).Debug("password failed by user")
			return false, nil
		}
		return false, errors.Newf(errors.System, "cannot resolve password authorization request: %w", err)
	}
	if auth == nil || !auth.IsAuthorized() {
		l.Debug("password rejected")
		return false, nil
	}
	if compatible, err := authReq.IsSessionCompatible(auth); err != nil {
		return false, errors.Newf(errors.System, "cannot validate environment session compatibility: %w", err)
	} else if !compatible {
		if err := this.recordAuthenticationCompleted(ctx, auth, audit.AuthenticationMethodPassword, audit.EventOutcomeDenied, audit.EventReasonSessionIncompatible); err != nil {
			return false, err
		}
		l.Debug("password session is incompatible with the current environment")
		return false, nil
	}

	if this.sessions != nil {
		if sess := auth.FindSession(); sess != nil {
			this.sessionConnections.track(conn, sess)
			if conn.IsClosed() {
				return false, nil
			}
		}
	}
	if err := this.recordAuthenticationCompleted(ctx, auth, audit.AuthenticationMethodPassword, audit.EventOutcomeSuccess, ""); err != nil {
		return false, err
	}
	ctx.SetValue(authorizationCtxKey, auth)
	if this.sessions != nil {
		this.oidcRefresh.register(auth.FindSession())
	}

	l.Debug("password accepted")
	prepareSSHRemember(ctx, auth, "password", nil)
	return true, nil
}

func (this *service) handleKeyboardInteractiveChallenge(ctx essh.Context, _ gossh.ConnMetadata, challenger gossh.KeyboardInteractiveChallenge) (accepted bool, rErr error) {
	conn := this.connection(ctx)
	if conn == nil {
		return false, nil
	}
	l := conn.logger

	attempt := &oidcAuthentication{}
	if this.web != nil {
		defer func() { this.web.finishOidcAuthentication(attempt, accepted && rErr == nil, "access_denied") }()
	}
	authReq := authorizeRequest{service: this, connection: conn, requestContext: context.WithValue(ctx, oidcAuthenticationKey{}, attempt)}
	auth, err := this.authorizer.AuthorizeInteractive(&interactiveAuthorizeRequest{
		authorizeRequest: authReq,
		challenger:       challenger,
	})
	if err != nil {
		if errors.IsType(err, errors.User) {
			l.WithError(err).Debug("interactive failed by user")
			return false, nil
		}
		return false, errors.Newf(errors.System, "cannot resolve interactive authorization request: %w", err)
	}
	if auth == nil || !auth.IsAuthorized() {
		l.Debug("interactive rejected")
		return false, nil
	}
	completionCtx := context.Context(ctx)
	if this.web != nil {
		var cancel context.CancelFunc
		completionCtx, cancel = this.web.oidcCompletionContext(completionCtx, attempt)
		defer cancel()
	}
	if completionCtx.Err() != nil {
		return false, nil
	}
	authReq.requestContext = completionCtx
	if compatible, err := authReq.IsSessionCompatible(auth); err != nil {
		return false, errors.Newf(errors.System, "cannot validate environment session compatibility: %w", err)
	} else if !compatible {
		if err := this.recordAuthenticationCompletedFor(completionCtx, conn, auth, audit.AuthenticationMethodKeyboardInteractive, audit.EventOutcomeDenied, audit.EventReasonSessionIncompatible); err != nil {
			return false, err
		}
		l.Debug("interactive session is incompatible with the current environment")
		return false, nil
	}

	if err := this.registerAuthenticationExpiry(auth); err != nil {
		return false, err
	}
	// A browser must not publish success for an expired/revoked session or a
	// changed target merely because the provider identity was valid earlier.
	if this.web != nil {
		this.web.oidcMutex.Lock()
		hasOidc := len(attempt.transactions) != 0
		this.web.oidcMutex.Unlock()
		if hasOidc {
			if auth.FindSession() == nil || auth.FindSession().Flow() != auth.Flow() || conn.IsClosed() || ctx.Err() != nil {
				return false, nil
			}
			base := &environmentContext{service: this, connection: conn, authorization: auth, executionContext: completionCtx}
			if err := this.validateTerminalAuthorization(base); err != nil || this.sessionConnections.isRevoked(auth.FindSession()) {
				return false, nil
			}
		}
	}

	if this.sessions != nil {
		if sess := auth.FindSession(); sess != nil {
			this.sessionConnections.track(conn, sess)
			if conn.IsClosed() {
				return false, nil
			}
		}
	}
	if err := this.recordAuthenticationCompletedFor(completionCtx, conn, auth, audit.AuthenticationMethodKeyboardInteractive, audit.EventOutcomeSuccess, ""); err != nil {
		return false, err
	}
	if completionCtx.Err() != nil || conn.IsClosed() || this.sessionConnections.isRevoked(auth.FindSession()) {
		return false, nil
	}
	if this.web != nil && !this.web.finishOidcAuthentication(attempt, true, "access_denied") {
		return false, nil
	}
	ctx.SetValue(authorizationCtxKey, auth)
	if this.sessions != nil {
		this.oidcRefresh.register(auth.FindSession())
	}

	l.Debug("interactive accepted")
	prepareSSHRemember(ctx, auth, "keyboard-interactive", nil)
	return true, nil
}

func (this *service) observeFlowAuthorization(ctx context.Context, observation authorization.FlowAuthorizationObservation) error {
	this.monitoring.observeFlow(observation)
	outcome := audit.EventOutcomeFailure
	if observation.Outcome == authorization.FlowAuthorizationOutcomeAccepted {
		outcome = audit.EventOutcomeSuccess
	} else if observation.Outcome == authorization.FlowAuthorizationOutcomeDenied || errors.IsType(observation.Err, errors.User) {
		outcome = audit.EventOutcomeDenied
	}
	event := audit.Event{
		Name:                 audit.EventNameAuthenticationFlowEvaluated,
		Domain:               audit.EventDomainAuthentication,
		Outcome:              outcome,
		Flow:                 observation.Flow.String(),
		ConnectionId:         observation.ConnectionId,
		SessionId:            observation.SessionId,
		AuthenticationMethod: audit.AuthenticationMethod(observation.Method),
		AuthenticationPhase:  audit.AuthenticationPhase(observation.Phase),
		AuthorizationKind:    observation.AuthorizationKind,
	}
	if observation.Err != nil {
		event.ErrorCategory = auditErrorCategory(observation.Err)
	}
	if flowAuthorizationObservationIsUnauthenticated(observation) {
		return this.recordUnauthenticatedFlowAudit(ctx, observation.Flow, event)
	}
	return this.recordFlowAudit(ctx, observation.Flow, event)
}

func flowAuthorizationObservationIsUnauthenticated(observation authorization.FlowAuthorizationObservation) bool {
	if observation.Method == authorization.FlowAuthorizationMethodPublicKey {
		return observation.Phase != authorization.FlowAuthorizationPhaseVerified
	}
	return observation.Outcome != authorization.FlowAuthorizationOutcomeAccepted
}

func (this *service) recordAuthenticationCompleted(ctx essh.Context, auth authorization.Authorization, method audit.AuthenticationMethod, outcome audit.EventOutcome, reason audit.EventReason) error {
	return this.recordAuthenticationCompletedFor(ctx, this.connection(ctx), auth, method, outcome, reason)
}

func (this *service) recordAuthenticationCompletedFor(ctx context.Context, conn bconn.Connection, auth authorization.Authorization, method audit.AuthenticationMethod, outcome audit.EventOutcome, reason audit.EventReason) error {
	event := authorizationAuditEventFor(conn, auth, audit.EventNameAuthenticationCompleted, audit.EventDomainAuthentication)
	event.Outcome, event.AuthenticationMethod, event.Reason = outcome, method, reason
	err := this.recordFlowAudit(ctx, auth.Flow(), event)
	transport := bconn.TransportSsh
	if provider, ok := conn.(bconn.SelectionProvider); ok {
		transport = provider.Selection().Transport
	}
	this.monitoring.observeCompletion(auth.Flow(), method, outcome, err, transport)
	return err
}

func (this *service) resolveAuthorizationAndSession(ctx essh.Context) (authorization.Authorization, session.Session, session.State, error) {
	failf := func(t errors.Type, msg string, args ...any) (authorization.Authorization, session.Session, session.State, error) {
		return nil, nil, 0, errors.Newf(t, msg, args...)
	}

	auth, _ := ctx.Value(authorizationCtxKey).(authorization.Authorization)
	if auth == nil {
		return failf(errors.System, "no authorization resolved, but it should")
	}
	sess := auth.FindSession()
	if sess == nil {
		return failf(errors.System, "authorization resolved, but does not have a valid session")
	}

	var err error
	var oldState session.State
	if oldState, err = sess.NotifyLastAccess(ctx, &remote{ctx}, session.StateAuthorized); err != nil {
		return failf(errors.System, "cannot update session sate: %w", err)
	}
	if err := this.rememberSSHClient(ctx, auth, nil); err != nil {
		return failf(errors.System, "cannot update SSH RememberMe: %w", err)
	}

	return auth, sess, oldState, nil
}

func (this *service) onPtyRequest(ctx essh.Context, _ essh.Session, pty essh.Pty) (bool, error) {
	auth, ok := ctx.Value(authorizationCtxKey).(authorization.Authorization)
	if !ok || auth == nil {
		return false, errors.Newf(errors.System, "no authorization resolved for PTY request")
	}
	if policy := authorization.AuthorizedKeyPolicyOf(auth); policy != nil && !policy.PtyAllowed {
		event := this.authorizationAuditEvent(ctx, auth, audit.EventNameSessionPtyDecided, audit.EventDomainSession)
		event.Outcome = audit.EventOutcomeDenied
		event.Reason = audit.EventReasonAuthorizedKeyPolicy
		if err := this.recordFlowAudit(ctx, auth.Flow(), event); err != nil {
			return false, err
		}
		return false, nil
	}

	conn := this.connection(ctx)
	if conn == nil {
		return false, errors.Newf(errors.System, "no connection resolved for PTY request")
	}
	logger := conn.Logger()
	if err := this.validateSessionRecordingPty(auth.Flow(), pty); err != nil {
		event := this.authorizationAuditEvent(ctx, auth, audit.EventNameSessionPtyDecided, audit.EventDomainSession)
		event.Outcome = audit.EventOutcomeDenied
		event.Reason = audit.EventReasonInvalidRequest
		if recordErr := this.recordFlowAudit(ctx, auth.Flow(), event); recordErr != nil {
			return false, recordErr
		}
		logger.Debug("PTY request is not recordable")
		return false, nil
	}

	ok, err := this.environments.DoesSupportPty(&environmentContext{
		service:       this,
		connection:    conn,
		authorization: auth,
	}, pty)
	if err != nil {
		event := this.authorizationAuditEvent(ctx, auth, audit.EventNameSessionPtyDecided, audit.EventDomainSession)
		event.Outcome = audit.EventOutcomeFailure
		event.Reason = audit.EventReasonEnvironmentPolicy
		event.ErrorCategory = auditErrorCategory(err)
		if recordErr := this.recordFlowAudit(ctx, auth.Flow(), event); recordErr != nil {
			return false, recordErr
		}
		return false, errors.Newf(errors.System, "cannot evaluate if PTY is allowed for request: %w", err)
	}

	if !ok {
		event := this.authorizationAuditEvent(ctx, auth, audit.EventNameSessionPtyDecided, audit.EventDomainSession)
		event.Outcome = audit.EventOutcomeDenied
		event.Reason = audit.EventReasonEnvironmentPolicy
		if err := this.recordFlowAudit(ctx, auth.Flow(), event); err != nil {
			return false, err
		}
		logger.Debug("PTY was requested but is forbidden")
		return false, nil
	}

	event := this.authorizationAuditEvent(ctx, auth, audit.EventNameSessionPtyDecided, audit.EventDomainSession)
	event.Outcome = audit.EventOutcomeSuccess
	if err := this.recordFlowAudit(ctx, auth.Flow(), event); err != nil {
		return false, err
	}
	logger.Debug("PTY was requested and was permitted")
	return true, nil
}

func (this *service) validateSessionRecordingPty(flow configuration.FlowName, pty essh.Pty) error {
	auditlog, ok := this.flowAuditlogs[flow]
	if !ok || this.auditlogDisabled(auditlog) || this.recordingRepositories[auditlog] == nil {
		return nil
	}
	_, err := sessionRecordingTerminal(recordedSessionPty{pty: pty, hasPty: true})
	return err
}

func (this *service) onAgentForwardingRequested(ctx essh.Context, sess essh.Session) (bool, error) {
	auth, ok := ctx.Value(authorizationCtxKey).(authorization.Authorization)
	if !ok || auth == nil {
		return false, errors.Newf(errors.System, "no authorization resolved for agent forwarding request")
	}
	late := sess.Subsystem() != ""
	if request, ok := ctx.Value(sshSessionRequestContextKey{}).(*sshSessionRequest); ok && request.kind.Load() != uint32(sshSessionRequestUnknown) {
		late = true
	}
	managementFlow := this.isManagementFlow(auth.Flow())
	allowed := !late && !managementFlow && authorization.IsAgentForwardingAllowed(auth)
	event := this.authorizationAuditEvent(ctx, auth, audit.EventNameSessionAgentForwardingDecided, audit.EventDomainSession)
	if allowed {
		event.Outcome = audit.EventOutcomeSuccess
	} else {
		event.Outcome = audit.EventOutcomeDenied
		if managementFlow {
			event.Reason = audit.EventReasonEnvironmentPolicy
		} else if late {
			event.Reason = audit.EventReasonInvalidRequest
		} else {
			event.Reason = audit.EventReasonAuthorizedKeyPolicy
		}
	}
	if err := this.recordFlowAudit(ctx, auth.Flow(), event); err != nil {
		return false, err
	}
	return allowed, nil
}
