package authorization

import (
	"context"
	"encoding/base64"
	"encoding/json"
	goerrors "errors"
	"fmt"
	"hash/fnv"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	coidc "github.com/coreos/go-oidc/v3/oidc"
	log "github.com/echocat/slf4g"
	"golang.org/x/oauth2"

	"github.com/engity-com/bifroest/pkg/authentication"
	"github.com/engity-com/bifroest/pkg/configuration"
	"github.com/engity-com/bifroest/pkg/errors"
	"github.com/engity-com/bifroest/pkg/session"
)

var (
	_ = RegisterAuthorizer(NewOidcDeviceAuth)
)

type OidcDeviceAuthAuthorizer struct {
	flow    configuration.FlowName
	conf    *configuration.AuthorizationOidcDeviceAuth
	code    *configuration.AuthorizationOidcAuthorizationCode
	browser OidcBrowser

	Logger       log.Logger
	OnVerified   func(session.Session, time.Time)
	OnLostAccess func(session.Session)

	oauth2Config       oauth2.Config
	issuer             string
	provider           *coidc.Provider
	verifier           *coidc.IDTokenVerifier
	httpClient         *http.Client
	refreshLocks       OidcSessionLocks
	sharedRefreshLocks *OidcSessionLocks
}

func NewOidcDeviceAuth(ctx context.Context, flow configuration.FlowName, conf *configuration.AuthorizationOidcDeviceAuth) (*OidcDeviceAuthAuthorizer, error) {
	return newOidcAuthorizer(ctx, flow, conf, nil)
}

// The legacy public type name is retained for source compatibility. Both grant
// factories use this single implementation of token, session and refresh policy.
func newOidcAuthorizer(ctx context.Context, flow configuration.FlowName, conf *configuration.AuthorizationOidcDeviceAuth, code *configuration.AuthorizationOidcAuthorizationCode) (*OidcDeviceAuthAuthorizer, error) {
	fail := func(err error) (*OidcDeviceAuthAuthorizer, error) {
		return nil, err
	}
	failf := func(msg string, args ...any) (*OidcDeviceAuthAuthorizer, error) {
		return fail(errors.Newf(errors.Config, msg, args...))
	}

	if ctx == nil {
		ctx = context.Background()
	}

	if conf == nil {
		return failf("nil configuration")
	}

	rCtx := noopContext{}
	issuer, err := conf.Issuer.Render(rCtx)
	if err != nil {
		return failf("cannot render issuer: %w", err)
	}
	if issuer == nil {
		return failf("issuer is empty")
	}
	if err := requireOidcEndpoint("issuer", issuer.String(), conf.AllowLoopbackHttp); err != nil {
		return fail(err)
	}
	ctx = oidcHTTPContext(ctx, conf.AllowLoopbackHttp)

	provider, err := coidc.NewProvider(ctx, issuer.String())
	if err != nil {
		return failf("cannot evaluate OIDC issuer %q: %w", issuer, err)
	}

	clientId, err := conf.ClientId.Render(rCtx)
	if err != nil {
		return failf("cannot render clientId: %w", err)
	}
	clientSecret, err := conf.ClientSecret.Render(rCtx)
	if err != nil {
		return failf("cannot render clientSecret: %w", err)
	}
	rawScopes, err := conf.Scopes.Render(rCtx)
	if err != nil {
		return failf("cannot render scopes: %w", err)
	}
	var scopes []string
	for _, rawScope := range rawScopes {
		rawScope = strings.TrimSpace(rawScope)
		if rawScope == "" {
			continue
		}
		scopes = append(scopes, rawScope)
	}
	endpoint := provider.Endpoint()
	var metadata struct {
		TokenEndpointAuthMethodsSupported []string `json:"token_endpoint_auth_methods_supported"`
		CodeChallengeMethodsSupported     []string `json:"code_challenge_methods_supported"`
		JwksURL                           string   `json:"jwks_uri"`
		UserInfoURL                       string   `json:"userinfo_endpoint"`
	}
	if err := provider.Claims(&metadata); err != nil {
		return failf("cannot evaluate OIDC provider metadata: %w", err)
	}
	for name, endpoint := range map[string]string{"JWKS endpoint": metadata.JwksURL, "UserInfo endpoint": metadata.UserInfoURL} {
		if endpoint != "" {
			if err := requireOidcEndpoint(name, endpoint, conf.AllowLoopbackHttp); err != nil {
				return fail(err)
			}
		}
	}
	if code != nil {
		openid := false
		for _, scope := range scopes {
			openid = openid || scope == "openid"
		}
		if !openid {
			return failf("OIDC code flow requires the openid scope")
		}
		if len(metadata.CodeChallengeMethodsSupported) > 0 {
			s256 := false
			for _, method := range metadata.CodeChallengeMethodsSupported {
				s256 = s256 || method == "S256"
			}
			if !s256 {
				return failf("OIDC provider does not support PKCE S256")
			}
		}
	}
	endpoint.AuthStyle, err = oidcClientAuthStyle(metadata.TokenEndpointAuthMethodsSupported)
	if err != nil {
		return fail(err)
	}
	if err := requireOidcEndpoint("token endpoint", endpoint.TokenURL, conf.AllowLoopbackHttp); err != nil {
		return fail(err)
	}
	grantEndpoint, grantName := endpoint.DeviceAuthURL, "device authorization endpoint"
	if code != nil {
		grantEndpoint, grantName = endpoint.AuthURL, "authorization endpoint"
	}
	if err := requireOidcEndpoint(grantName, grantEndpoint, conf.AllowLoopbackHttp); err != nil {
		return fail(err)
	}

	result := OidcDeviceAuthAuthorizer{
		flow:   flow,
		conf:   conf,
		code:   code,
		issuer: issuer.String(),

		oauth2Config: oauth2.Config{
			ClientID:     clientId,
			ClientSecret: clientSecret,
			Endpoint:     endpoint,
			Scopes:       scopes,
		},
		provider: provider,
		verifier: provider.Verifier(&coidc.Config{
			ClientID: clientId,
		}),
	}
	result.sharedRefreshLocks, _ = ctx.Value(oidcSessionLocksContextKey{}).(*OidcSessionLocks)
	result.httpClient, _ = ctx.Value(oauth2.HTTPClient).(*http.Client)
	if code != nil {
		result.oauth2Config.RedirectURL = code.RedirectURL()
		if result.oauth2Config.RedirectURL == "" {
			return failf("OIDC code flow requires a resolved HTTP domain")
		}
		result.browser, _ = ctx.Value(oidcBrowserContextKey{}).(OidcBrowser)
		if result.browser == nil {
			return failf("OIDC browser coordinator is unavailable")
		}
	}

	return &result, nil
}

type noopContext struct{}

func oidcClientAuthStyle(supported []string) (oauth2.AuthStyle, error) {
	if len(supported) == 0 {
		return oauth2.AuthStyleInHeader, nil
	}
	postSupported := false
	for _, method := range supported {
		switch method {
		case "client_secret_basic":
			return oauth2.AuthStyleInHeader, nil
		case "client_secret_post":
			postSupported = true
		}
	}
	if postSupported {
		return oauth2.AuthStyleInParams, nil
	}
	return oauth2.AuthStyleAutoDetect, errors.Config.Newf("OIDC provider does not support client_secret authentication")
}

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (this roundTripperFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return this(req)
}

func sameOrigin(left, right *url.URL) bool {
	return strings.EqualFold(left.Scheme, right.Scheme) &&
		strings.EqualFold(left.Hostname(), right.Hostname()) &&
		effectiveOriginPort(left) == effectiveOriginPort(right)
}

func requireOidcHttpsEndpoint(name, raw string) error {
	return requireOidcEndpoint(name, raw, false)
}

func effectiveOriginPort(value *url.URL) string {
	if port := value.Port(); port != "" {
		if numeric, err := strconv.ParseUint(port, 10, 16); err == nil {
			return strconv.FormatUint(numeric, 10)
		}
		return port
	}
	switch strings.ToLower(value.Scheme) {
	case "http":
		return "80"
	case "https":
		return "443"
	default:
		return ""
	}
}

func withBasicClientAuthentication(ctx context.Context, endpoint, clientId, clientSecret string, allowLoopback ...bool) (context.Context, error) {
	if err := requireOidcEndpoint("client authentication endpoint", endpoint, len(allowLoopback) > 0 && allowLoopback[0]); err != nil {
		return nil, err
	}
	target, err := url.Parse(endpoint)
	if err != nil {
		return nil, err
	}
	client, _ := ctx.Value(oauth2.HTTPClient).(*http.Client)
	if client == nil {
		client = http.DefaultClient
	}
	copyOfClient := *client
	transport := copyOfClient.Transport
	if transport == nil {
		transport = http.DefaultTransport
	}
	copyOfClient.Transport = roundTripperFunc(func(req *http.Request) (*http.Response, error) {
		copyOfRequest := req.Clone(req.Context())
		if sameOrigin(req.URL, target) {
			copyOfRequest.SetBasicAuth(url.QueryEscape(clientId), url.QueryEscape(clientSecret))
		}
		return transport.RoundTrip(copyOfRequest)
	})
	return context.WithValue(ctx, oauth2.HTTPClient, &copyOfClient), nil
}

func withSameOriginRedirects(ctx context.Context, endpoint string, allowLoopback ...bool) (context.Context, error) {
	if err := requireOidcEndpoint("OAuth endpoint", endpoint, len(allowLoopback) > 0 && allowLoopback[0]); err != nil {
		return nil, err
	}
	target, err := url.Parse(endpoint)
	if err != nil {
		return nil, err
	}
	client, _ := ctx.Value(oauth2.HTTPClient).(*http.Client)
	if client == nil {
		client = http.DefaultClient
	}
	copyOfClient := *client
	previousCheck := copyOfClient.CheckRedirect
	copyOfClient.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if !sameOrigin(req.URL, target) {
			return http.ErrUseLastResponse
		}
		if previousCheck != nil {
			return previousCheck(req, via)
		}
		if len(via) >= 10 {
			return fmt.Errorf("stopped after 10 redirects")
		}
		return nil
	}
	return context.WithValue(ctx, oauth2.HTTPClient, &copyOfClient), nil
}

func (this *OidcDeviceAuthAuthorizer) lockSession(ctx context.Context, sess session.Session) (func(), error) {
	h := fnv.New32a()
	_, _ = h.Write([]byte(sess.String()))
	locks := &this.refreshLocks
	if this.sharedRefreshLocks != nil {
		locks = this.sharedRefreshLocks
	}
	lock := &locks.shards[h.Sum32()%uint32(len(locks.shards))]
	lock.once.Do(func() {
		lock.ready = make(chan struct{}, 1)
		lock.ready <- struct{}{}
	})
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-lock.ready:
		if err := ctx.Err(); err != nil {
			lock.ready <- struct{}{}
			return nil, err
		}
		return func() { lock.ready <- struct{}{} }, nil
	}
}

func (this *OidcDeviceAuthAuthorizer) refreshDue(t *oidcToken) time.Time {
	if t == nil || t.Token == nil || t.ReceivedAt.IsZero() {
		return time.Now()
	}
	fallback := this.conf.RefreshToken.FallbackEvery.Native()
	if fallback <= 0 {
		fallback = 15 * time.Minute
	}
	if t.Expiry.IsZero() || !t.Expiry.After(t.ReceivedAt) {
		if !t.Expiry.IsZero() && !time.Now().Before(t.Expiry) {
			return time.Now()
		}
		return t.ReceivedAt.Add(fallback)
	}
	percent := this.conf.RefreshToken.AtLifetimePercent
	if percent == 0 {
		percent = 70
	}
	return t.ReceivedAt.Add(time.Duration(int64(t.Expiry.Sub(t.ReceivedAt)) * int64(percent) / 100))
}

func (this *OidcDeviceAuthAuthorizer) verificationDue(t *oidcToken) time.Time {
	max := this.maxUnverifiedFor()
	advance := min(max/10, 5*time.Minute)
	return t.LastVerifiedAt.Add(max - advance)
}

func (this *OidcDeviceAuthAuthorizer) maxUnverifiedFor() time.Duration {
	max := this.conf.RefreshToken.MaxUnverifiedFor.Native()
	if max <= 0 {
		return 30 * time.Minute
	}
	return max
}

func (this *OidcDeviceAuthAuthorizer) NextRefreshAt(ctx context.Context, sess session.Session) (time.Time, error) {
	if this.conf == nil || !this.conf.RefreshEnabled() {
		return time.Time{}, nil
	}
	unlock, err := this.lockSession(ctx, sess)
	if err != nil {
		return time.Time{}, err
	}
	defer unlock()
	t, err := this.readSessionToken(ctx, sess)
	if err != nil {
		if this.conf.ForceDisposeSessionOn != "never" &&
			(goerrors.Is(err, ErrNoSuchAuthorization) || goerrors.Is(err, ErrUnusableAuthorizationToken)) {
			return time.Now(), nil
		}
		return time.Time{}, err
	}
	if t.Pending != nil {
		return this.nextRefreshAt(t), nil
	}
	if this.conf.ForceDisposeSessionOn != "never" && (t.RefreshToken == "" || t.Subject == "" || t.Issuer == "" || t.LastVerifiedAt.IsZero()) {
		return time.Now(), nil
	}
	return this.nextRefreshAt(t), nil
}

func (this *OidcDeviceAuthAuthorizer) nextRefreshAt(t *oidcToken) time.Time {
	if t.Pending != nil {
		next := t.Pending.ReceivedAt.Add(time.Minute)
		if t.Pending.ReceivedAt.IsZero() {
			next = time.Now()
		}
		base := t.LastVerifiedAt
		if base.IsZero() {
			base = t.Pending.ReceivedAt
		}
		maxUnverified := this.maxUnverifiedFor()
		if due := base.Add(maxUnverified - min(maxUnverified/10, 5*time.Minute)); due.Before(next) {
			return due
		}
		return next
	}
	next := this.refreshDue(t)
	if this.conf.RetrieveIdToken && t.IdToken != "" {
		// Unverified JWT expiry is only an earlier scheduling hint, never identity evidence.
		parts := strings.Split(t.IdToken, ".")
		if len(parts) != 3 {
			return time.Now()
		}
		payload, err := base64.RawURLEncoding.DecodeString(parts[1])
		if err != nil {
			return time.Now()
		}
		var claims struct {
			Expiry json.Number `json:"exp"`
		}
		if err := json.Unmarshal(payload, &claims); err != nil {
			return time.Now()
		}
		exp, err := claims.Expiry.Int64()
		if err != nil || exp <= time.Now().Unix() {
			return time.Now()
		}
		if idExpiry := time.Unix(exp, 0); idExpiry.Before(next) {
			next = idExpiry
		}
	}
	if this.conf.ForceDisposeSessionOn != "never" && !t.LastVerifiedAt.IsZero() {
		if due := this.verificationDue(t); due.Before(next) {
			next = due
		}
	}
	return next
}

// VerificationDeadline returns the persisted grant's absolute verification deadline without contacting the provider.
func (this *OidcDeviceAuthAuthorizer) VerificationDeadline(ctx context.Context, sess session.Session) (time.Time, error) {
	unlock, err := this.lockSession(ctx, sess)
	if err != nil {
		return time.Time{}, err
	}
	defer unlock()
	t, err := this.readSessionToken(ctx, sess)
	if err != nil {
		return time.Time{}, err
	}
	if this.conf == nil || this.conf.ForceDisposeSessionOn == "never" {
		return time.Time{}, nil
	}
	if t.LastVerifiedAt.IsZero() || t.Subject == "" || t.Issuer == "" {
		return time.Time{}, fmt.Errorf("%w: OIDC session identity is not verified", ErrUnusableAuthorizationToken)
	}
	return t.LastVerifiedAt.Add(this.maxUnverifiedFor()), nil
}

func (this *OidcDeviceAuthAuthorizer) readSessionToken(ctx context.Context, sess session.Session) (*oidcToken, error) {
	if !sess.Flow().IsEqualTo(this.flow) {
		return nil, ErrNoSuchAuthorization
	}
	raw, err := sess.AuthorizationToken(ctx)
	if err != nil {
		return nil, fmt.Errorf("cannot read OIDC session token: %w", err)
	}
	if len(raw) == 0 {
		return nil, ErrNoSuchAuthorization
	}
	var t oidcToken
	if err := json.Unmarshal(raw, &t); err != nil || t.Token == nil || t.AccessToken == "" {
		return nil, fmt.Errorf("%w: invalid persisted OIDC session token", ErrUnusableAuthorizationToken)
	}
	if !this.matchesTokenGrant(&t) {
		return nil, ErrNoSuchAuthorization
	}
	return &t, nil
}

// RefreshSession serializes token exchange and persistence with reconnects for this authorizer.
func (this *OidcDeviceAuthAuthorizer) RefreshSession(ctx context.Context, sess session.Session) (next time.Time, lost bool, err error) {
	if this.conf == nil || !this.conf.RefreshEnabled() {
		return time.Time{}, false, nil
	}
	unlock, err := this.lockSession(ctx, sess)
	if err != nil {
		return time.Time{}, false, err
	}
	defer unlock()
	t, err := this.readSessionToken(ctx, sess)
	if err != nil {
		if goerrors.Is(err, ErrNoSuchAuthorization) && this.conf.ForceDisposeSessionOn != "never" {
			return time.Time{}, true, fmt.Errorf("OIDC session has no authorization token")
		}
		return time.Now().Add(time.Minute), this.conf.ForceDisposeSessionOn != "never" && goerrors.Is(err, ErrUnusableAuthorizationToken), err
	}
	force := false
	if this.conf.RetrieveIdToken && t.IdToken != "" {
		verifyCtx := ctx
		if this.conf.ForceDisposeSessionOn != "never" && !t.LastVerifiedAt.IsZero() {
			var cancel context.CancelFunc
			verifyCtx, cancel = context.WithDeadline(ctx, t.LastVerifiedAt.Add(this.maxUnverifiedFor()))
			defer cancel()
		}
		_, err := this.verifyToken(verifyCtx, t)
		force = errors.IsType(err, errors.Expired)
	}
	return this.refreshSession(ctx, sess, t, force)
}

// refreshSession requires the session lock. The caller must reload the token under that lock.
func (this *OidcDeviceAuthAuthorizer) refreshSession(ctx context.Context, sess session.Session, t *oidcToken, force bool) (time.Time, bool, error) {
	now := time.Now()
	due := this.refreshDue(t)
	lostAccess := this.conf.ForceDisposeSessionOn != "never"
	deadline := t.LastVerifiedAt.Add(this.maxUnverifiedFor())
	if lostAccess && (t.Subject == "" || t.Issuer == "" || t.LastVerifiedAt.IsZero()) {
		return time.Time{}, true, fmt.Errorf("OIDC session identity is no longer verified")
	}
	if t.Pending != nil {
		base := t.LastVerifiedAt
		if base.IsZero() {
			base = t.Pending.ReceivedAt
		}
		pendingDeadline := base.Add(this.maxUnverifiedFor())
		if base.IsZero() || !now.Before(pendingDeadline) {
			return time.Time{}, lostAccess, fmt.Errorf("OIDC pending verification deadline exceeded")
		}
		if t.Pending.Token == nil || t.Pending.AccessToken == "" || t.Pending.RefreshToken == "" || t.Pending.IdToken == "" {
			return time.Time{}, lostAccess, fmt.Errorf("OIDC pending verification has incomplete credentials")
		}
		verifyCtx, cancel := context.WithDeadline(ctx, pendingDeadline)
		defer cancel()
		fresh := oidcToken{Grant: t.Grant, Token: t.Pending.Token, IdToken: t.Pending.IdToken, ReceivedAt: t.Pending.ReceivedAt}
		verified, verifyErr := this.verifyToken(verifyCtx, &fresh)
		if verifyErr != nil {
			if !time.Now().Before(pendingDeadline) {
				return time.Time{}, lostAccess, fmt.Errorf("OIDC pending verification deadline exceeded")
			}
			return this.nextRefreshAt(t), false, fmt.Errorf("OIDC pending ID token could not be verified")
		}
		if verified.Subject == "" || verified.Issuer == "" || (t.Subject != "" && t.Subject != verified.Subject) || (t.Issuer != "" && t.Issuer != verified.Issuer) {
			return time.Time{}, lostAccess, fmt.Errorf("OIDC refreshed identity differs from session identity")
		}
		if lostAccess && !time.Now().Before(deadline) {
			return time.Time{}, true, fmt.Errorf("OIDC refresh verification deadline exceeded")
		}
		fresh.Subject, fresh.Issuer, fresh.LastVerifiedAt = verified.Subject, verified.Issuer, time.Now()
		if err := this.updateSessionWith(ctx, &fresh, sess); err != nil {
			return time.Time{}, true, fmt.Errorf("cannot persist verified OIDC token: %w", err)
		}
		if lostAccess && this.OnVerified != nil {
			this.OnVerified(sess, fresh.LastVerifiedAt.Add(this.maxUnverifiedFor()))
		}
		return this.nextRefreshAt(&fresh), false, nil
	}
	if lostAccess && t.RefreshToken == "" {
		return time.Time{}, true, fmt.Errorf("OIDC session has no refresh token")
	}
	if lostAccess && !now.Before(deadline) {
		return time.Time{}, true, fmt.Errorf("OIDC refresh verification deadline exceeded")
	}
	if lostAccess && !now.Before(this.verificationDue(t)) {
		force = true
	}
	if !force && !t.ReceivedAt.IsZero() && now.Before(due) && (t.Expiry.IsZero() || now.Before(t.Expiry)) && (!lostAccess || now.Before(deadline)) {
		return this.nextRefreshAt(t), false, nil
	}
	retry := now.Add(time.Minute)
	if lostAccess && deadline.Before(retry) && now.Before(deadline) {
		retry = deadline
	}
	if t.RefreshToken == "" {
		return retry, lostAccess, fmt.Errorf("OIDC session has no refresh token")
	}
	if lostAccess {
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, deadline)
		defer cancel()
	}
	ctx, err := withSameOriginRedirects(this.httpContext(ctx), this.oauth2Config.Endpoint.TokenURL, this.conf != nil && this.conf.AllowLoopbackHttp)
	if err != nil {
		return retry, false, fmt.Errorf("cannot prepare OIDC refresh: %w", err)
	}
	// TokenSource returns its input without an exchange while the access token is valid.
	input := *t.Token
	input.Expiry = now.Add(-time.Second)
	updated, err := this.oauth2Config.TokenSource(ctx, &input).Token()
	if err != nil {
		var retrieveErr *oauth2.RetrieveError
		if goerrors.As(err, &retrieveErr) && retrieveErr.ErrorCode == "invalid_grant" {
			return retry, lostAccess, fmt.Errorf("OIDC refresh token was rejected")
		}
		if lostAccess && !time.Now().Before(deadline) {
			return time.Time{}, true, fmt.Errorf("OIDC refresh could not verify identity before deadline")
		}
		return retry, false, fmt.Errorf("OIDC token refresh failed")
	}
	if lostAccess && !time.Now().Before(deadline) {
		return time.Time{}, true, fmt.Errorf("OIDC refresh verification deadline exceeded")
	}
	fresh := newOidcToken(updated)
	fresh.Grant = t.Grant
	if !fresh.Expiry.IsZero() && !time.Now().Before(fresh.Expiry) {
		return retry, lostAccess && !time.Now().Before(deadline), fmt.Errorf("OIDC refresh returned an expired access token")
	}
	fresh.Subject, fresh.Issuer, fresh.LastVerifiedAt = t.Subject, t.Issuer, t.LastVerifiedAt
	if fresh.IdToken != "" {
		verified, verifyErr := this.verifyToken(ctx, &fresh)
		if verifyErr != nil {
			if lostAccess && !time.Now().Before(deadline) {
				return time.Time{}, true, fmt.Errorf("OIDC refreshed identity could not be verified before deadline")
			}
			t.Pending = &oidcPendingVerification{Token: fresh.Token, IdToken: fresh.IdToken, ReceivedAt: fresh.ReceivedAt}
			if err := this.updateSessionWith(ctx, t, sess); err != nil {
				return time.Time{}, true, fmt.Errorf("cannot persist pending OIDC verification: %w", err)
			}
			return retry, false, fmt.Errorf("OIDC refreshed ID token could not be verified")
		}
		if verified.Subject == "" || verified.Issuer == "" || (t.Subject != "" && t.Subject != verified.Subject) || (t.Issuer != "" && t.Issuer != verified.Issuer) {
			return retry, lostAccess, fmt.Errorf("OIDC refreshed identity differs from session identity")
		}
		fresh.Subject, fresh.Issuer, fresh.LastVerifiedAt = verified.Subject, verified.Issuer, time.Now()
	} else {
		if t.IdToken != "" && t.Subject != "" && t.Issuer != "" {
			if previous, err := this.verifyToken(ctx, t); err == nil && time.Now().Before(previous.Expiry) &&
				previous.Subject == t.Subject && previous.Issuer == t.Issuer {
				fresh.IdToken = t.IdToken
			}
		}
		fresh.LastVerifiedAt = time.Now()
	}
	if lostAccess && !time.Now().Before(deadline) {
		return time.Time{}, true, fmt.Errorf("OIDC refresh verification deadline exceeded")
	}
	if err := this.updateSessionWith(ctx, &fresh, sess); err != nil {
		return retry, lostAccess, fmt.Errorf("cannot persist refreshed OIDC token: %w", err)
	}
	if lostAccess && this.OnVerified != nil {
		this.OnVerified(sess, fresh.LastVerifiedAt.Add(this.maxUnverifiedFor()))
	}
	return this.nextRefreshAt(&fresh), false, nil
}

func (this *OidcDeviceAuthAuthorizer) RestoreFromSession(ctx context.Context, sess session.Session, opts *RestoreOpts) (Authorization, error) {
	fail := func(err error) (Authorization, error) {
		return nil, errors.Newf(errors.System, "cannot restore authorization from session %v: %w", sess, err)
	}
	failf := func(t errors.Type, msg string, args ...any) (Authorization, error) {
		args = append([]any{sess}, args...)
		return nil, errors.Newf(t, "cannot restore authorization from session %v: "+msg, args...)
	}
	if !sess.Flow().IsEqualTo(this.flow) {
		return nil, ErrNoSuchAuthorization
	}
	unlock, err := this.lockSession(ctx, sess)
	if err != nil {
		return nil, err
	}
	defer unlock()

	tb, err := sess.AuthorizationToken(ctx)
	if err != nil {
		return failf(errors.System, "cannot retrieve token: %w", err)
	}

	if len(tb) == 0 {
		return nil, ErrNoSuchAuthorization
	}

	var t oidcToken
	if err := json.Unmarshal(tb, &t); err != nil {
		return nil, unusableAuthorizationToken(ctx, sess, opts, fmt.Errorf("cannot decode OIDC authorization token: %w", err))
	}
	if t.Token == nil || t.AccessToken == "" {
		return nil, unusableAuthorizationToken(ctx, sess, opts, fmt.Errorf("OIDC authorization token has no access token"))
	}
	if !this.matchesTokenGrant(&t) {
		return nil, ErrNoSuchAuthorization
	}
	refreshEnabled := this.conf != nil && this.conf.RefreshEnabled()
	if this.conf != nil && this.conf.RetrieveIdToken && t.IdToken == "" && (!refreshEnabled || t.LastVerifiedAt.IsZero() || t.Subject == "" || t.Issuer == "") {
		return nil, unusableAuthorizationToken(ctx, sess, opts, fmt.Errorf("OIDC authorization token has no required ID token"))
	}
	if t.Pending != nil {
		if _, lost, err := this.refreshSession(ctx, sess, &t, false); lost {
			return nil, unusableAuthorizationToken(ctx, sess, opts, err)
		} else if err != nil {
			return fail(err)
		}
		updated, err := this.readSessionToken(ctx, sess)
		if err != nil {
			return fail(err)
		}
		t = *updated
	}
	if refreshEnabled && this.conf.ForceDisposeSessionOn != "never" && (t.Expiry.IsZero() || time.Now().Before(t.Expiry)) {
		if _, lost, err := this.refreshSession(ctx, sess, &t, false); lost {
			return nil, unusableAuthorizationToken(ctx, sess, opts, err)
		} else if err != nil {
			return fail(err)
		}
		updated, err := this.readSessionToken(ctx, sess)
		if err != nil {
			return fail(err)
		}
		t = *updated
	}
	if !t.Expiry.IsZero() && !time.Now().Before(t.Expiry) {
		if !refreshEnabled {
			return nil, unusableAuthorizationToken(ctx, sess, opts, fmt.Errorf("OIDC authorization token expired at %s", t.Expiry))
		}
		if _, lost, err := this.refreshSession(ctx, sess, &t, true); lost {
			return nil, unusableAuthorizationToken(ctx, sess, opts, err)
		} else if err != nil {
			return fail(err)
		}
		updated, err := this.readSessionToken(ctx, sess)
		if err != nil {
			return fail(err)
		}
		t = *updated
		if !t.Expiry.IsZero() && !time.Now().Before(t.Expiry) {
			return nil, unusableAuthorizationToken(ctx, sess, opts, fmt.Errorf("OIDC access token is expired"))
		}
	}
	if refreshEnabled && this.conf.RetrieveIdToken && t.IdToken != "" {
		if _, err := this.verifyToken(ctx, &t); errors.IsType(err, errors.Expired) {
			if _, lost, err := this.refreshSession(ctx, sess, &t, true); lost {
				return nil, unusableAuthorizationToken(ctx, sess, opts, err)
			} else if err != nil {
				return fail(err)
			}
			updated, err := this.readSessionToken(ctx, sess)
			if err != nil {
				return fail(err)
			}
			t = *updated
		}
	}
	if !t.Expiry.IsZero() && !time.Now().Before(t.Expiry) {
		return fail(fmt.Errorf("OIDC access token is expired"))
	}

	auth, err := this.finalizeAuth(ctx, this.logger(), &t, true)
	if errors.IsType(err, errors.Expired) {
		return nil, unusableAuthorizationToken(ctx, sess, opts, err)
	}
	if err != nil {
		return fail(err)
	}

	if err := this.updateSessionWith(ctx, &t, sess); err != nil {
		return fail(err)
	}
	auth.session = sess

	return auth, nil

}

func (this *OidcDeviceAuthAuthorizer) AuthorizeInteractive(req InteractiveRequest) (Authorization, error) {
	if this.code != nil {
		return this.authorizeCode(req)
	}
	fail := func(err error) (Authorization, error) {
		return nil, fmt.Errorf("cannot authorize via oidc device auth: %w", err)
	}
	failf := func(message string, args ...any) (Authorization, error) {
		return fail(fmt.Errorf(message, args...))
	}

	ctx := req.Context()

	dar, err := this.initiateDeviceAuth(ctx)
	if err != nil {
		return fail(err)
	}

	var infoErr error
	verificationURL := dar.VerificationURIComplete
	if verificationURL == "" {
		verificationURL = dar.VerificationURI
	}
	if browser, ok := req.(interface{ SendOidcDeviceInfo(string, string) error }); ok {
		infoErr = browser.SendOidcDeviceInfo(dar.UserCode, verificationURL)
	} else {
		message, err := RenderOidcSshLoginMessage(req, this.conf.Ssh.LoginMessage, verificationURL, dar.UserCode, dar.VerificationURIComplete == "")
		if err != nil {
			return fail(err)
		}
		infoErr = req.SendInfo(message)
	}
	if infoErr != nil {
		return failf("cannot send device code request to user: %w", infoErr)
	}

	buf, err := this.retrieveDeviceAuthToken(ctx, dar)
	if err != nil {
		return fail(err)
	}
	req.Connection().Logger().Debug("token received")
	return this.finishPrimary(req, buf)
}

func (this *OidcDeviceAuthAuthorizer) finishPrimary(req InteractiveRequest, buf *oauth2.Token) (Authorization, error) {
	ctx := req.Context()
	fail := func(err error) (Authorization, error) { return nil, err }
	failf := func(message string, args ...any) (Authorization, error) { return nil, fmt.Errorf(message, args...) }

	t := newOidcToken(buf)
	if this.code != nil {
		t.Grant = "authorization_code"
		// Bind UserInfo to the verified code identity even when ID-token
		// artifact exposure is disabled. Never infer identity from UserInfo
		// first and then silently replace it with a different ID-token subject.
		verified, err := this.verifyToken(ctx, &t)
		if err != nil {
			return fail(err)
		}
		t.Subject, t.Issuer, t.LastVerifiedAt = verified.Subject, verified.Issuer, time.Now()
	}
	if this.conf.RefreshEnabled() && t.RefreshToken == "" {
		return failf("OIDC provider did not issue a refresh token required for configured refresh")
	}
	auth, err := this.finalizeAuth(ctx, req.Connection().Logger(), &t, true)
	if err != nil {
		return fail(err)
	}
	if this.code != nil || this.conf.ForceDisposeSessionOn != "never" || (this.conf.RefreshEnabled() && t.IdToken != "") {
		verified := auth.idToken.IDToken
		if verified == nil {
			verified, err = this.verifyToken(ctx, &t)
			if err != nil {
				return fail(err)
			}
		}
		t.Subject, t.Issuer, t.LastVerifiedAt = verified.Subject, verified.Issuer, time.Now()
		if t.Subject == "" || t.Issuer == "" {
			return failf("OIDC ID token has no subject or issuer")
		}
		auth.identity = authentication.Identity{Principal: t.Subject, Issuer: t.Issuer, Subject: t.Subject}
	}
	// Retain verified identity even when refresh/disposal is disabled or only
	// verified UserInfo was requested. Never infer it from requesting names/JWTs.
	if auth.identity.IsAuthenticated() {
		t.Subject, t.Issuer, t.LastVerifiedAt = auth.identity.Subject, auth.identity.Issuer, time.Now()
	}
	auth.remote = req.Connection().Remote()

	if ok, err := req.Validate(auth); err != nil {
		return failf("error validating authorization: %w", err)
	} else if !ok {
		return Forbidden(req.Connection().Remote()), nil
	}

	sess, err := this.ensureSessionFor(req, auth, &t)
	if err != nil {
		return fail(err)
	}

	auth.session = sess

	return auth, nil
}

func (this *OidcDeviceAuthAuthorizer) AuthorizePublicKey(req PublicKeyRequest) (Authorization, error) {
	if !isPublicKeyVerified(req) {
		return this.probePublicKey(req)
	}
	fail := func(err error) (Authorization, error) {
		return nil, fmt.Errorf("cannot restore oidc authorization with public key: %w", err)
	}
	failf := func(message string, args ...any) (Authorization, error) {
		return fail(fmt.Errorf(message, args...))
	}

	var selectedAuth *oidc
	var selectedToken *oidcToken
	restoreCandidate := func(ctx context.Context, candidate session.Session) (bool, error) {
		auth, token, err := this.restoreSessionAccess(ctx, req, candidate, req.RemotePublicKey())
		if err != nil || auth == nil {
			return false, err
		}
		selectedAuth, selectedToken = auth, token
		return true, nil
	}
	sess, err := req.Sessions().FindByPublicKey(req.Context(), req.RemotePublicKey(), (&session.FindOpts{}).WithPredicate(
		session.IsFlow(this.flow),
		session.IsStillValid,
		session.IsRemoteName(req.Connection().Remote().User()),
		restoreCandidate,
	))
	if errors.Is(err, session.ErrNoSuchSession) {
		return Forbidden(req.Connection().Remote()), nil
	}
	if err != nil {
		return failf("cannot find session: %w", err)
	}

	req.Connection().Logger().Debug("token restored")
	if selectedAuth == nil || selectedToken == nil || selectedAuth.session != sess {
		return failf("selected session was not restored")
	}
	return selectedAuth, nil
}

func (this *OidcDeviceAuthAuthorizer) finalizeAuth(ctx context.Context, logger log.Logger, t *oidcToken, retrieveArtifactsAllowed bool) (*oidc, error) {
	fail := func(err error) (*oidc, error) {
		return nil, err
	}
	failf := func(message string, args ...any) (*oidc, error) {
		return fail(fmt.Errorf(message, args...))
	}
	if t.Pending != nil {
		return failf("OIDC session has unverified pending credentials")
	}

	auth := oidc{
		flow: this.flow,
		kind: this.authorizationKind(),
	}
	if t.Issuer != "" && t.Subject != "" && !t.LastVerifiedAt.IsZero() {
		auth.identity = oidcIdentity(t.Issuer, t.Subject)
	}

	if err := auth.token.SetRaw(t.Token); err != nil {
		return failf("cannot store token at response: %w", err)
	}

	if err := auth.publishArtifacts(this.conf, retrieveArtifactsAllowed, oidcArtifactSource{
		hasIDToken: t.IdToken != "", expectedIssuer: t.Issuer, expectedSubject: t.Subject, providerIssuer: this.issuer,
		idToken:    func() (*coidc.IDToken, error) { return this.verifyToken(ctx, t) },
		userInfo:   func() (*coidc.UserInfo, error) { return this.getUserInfo(ctx, t) },
		onVerified: func(message string) { logger.Debug(message) },
	}); err != nil {
		return fail(err)
	}

	return &auth, nil
}

func (this *OidcDeviceAuthAuthorizer) updateSessionWith(ctx context.Context, t *oidcToken, sess session.Session) error {
	fail := func(err error) error {
		return err
	}
	failf := func(msg string, args ...any) error {
		return fail(errors.Newf(errors.System, msg, args...))
	}

	tb, err := json.Marshal(t)
	if err != nil {
		return failf("cannot marshal authorization token: %w", err)
	}

	if err = sess.SetAuthorizationToken(ctx, tb); err != nil {
		return fail(err)
	}

	return nil
}

func (this *OidcDeviceAuthAuthorizer) ensureSessionFor(req Request, auth *oidc, t *oidcToken) (session.Session, error) {
	fail := func(err error) (session.Session, error) {
		return nil, err
	}
	failf := func(msg string, args ...any) (session.Session, error) {
		return fail(errors.Newf(errors.System, msg, args...))
	}

	at, err := json.Marshal(t)
	if err != nil {
		return failf("cannot marshal authorization token: %w", err)
	}

	if auth.identity.IsAuthenticated() {
		if sess, handled, err := resolveAuthenticatedSessionWithReuse(req, auth, at, this.primarySessionReuse(auth.identity, t)); handled || err != nil {
			return sess, err
		}
	}
	sess, err := req.Sessions().Create(req.Context(), this.flow, req.Connection().Remote(), at)
	if err != nil {
		return fail(err)
	}

	return sess, nil
}

func (this *OidcDeviceAuthAuthorizer) initiateDeviceAuth(ctx context.Context) (*oauth2.DeviceAuthResponse, error) {
	fail := func(err error) (*oauth2.DeviceAuthResponse, error) {
		return nil, err
	}
	failf := func(msg string, args ...any) (*oauth2.DeviceAuthResponse, error) {
		return fail(errors.Newf(errors.Network, msg, args...))
	}

	if ctx == nil {
		ctx = context.Background()
	}

	var (
		options []oauth2.AuthCodeOption
		err     error
	)
	ctx, err = withSameOriginRedirects(this.httpContext(ctx), this.oauth2Config.Endpoint.DeviceAuthURL, this.allowLoopbackHTTP())
	if err != nil {
		return failf("cannot prepare device authorization redirect policy: %w", err)
	}
	if this.oauth2Config.Endpoint.AuthStyle == oauth2.AuthStyleInParams {
		options = append(options, oauth2.SetAuthURLParam("client_secret", this.oauth2Config.ClientSecret))
	} else {
		ctx, err = withBasicClientAuthentication(ctx, this.oauth2Config.Endpoint.DeviceAuthURL, this.oauth2Config.ClientID, this.oauth2Config.ClientSecret, this.allowLoopbackHTTP())
		if err != nil {
			return failf("cannot prepare device client authentication: %w", err)
		}
	}
	response, err := this.oauth2Config.DeviceAuth(ctx, options...)
	if err != nil {
		return failf("cannot initiate successful device auth: %w", err)
	}
	for _, endpoint := range []string{response.VerificationURI, response.VerificationURIComplete} {
		if endpoint != "" {
			if err := requireOidcEndpoint("device verification URI", endpoint, this.allowLoopbackHTTP()); err != nil {
				return fail(err)
			}
		}
	}

	return response, err
}

func (this *OidcDeviceAuthAuthorizer) retrieveDeviceAuthToken(ctx context.Context, using *oauth2.DeviceAuthResponse) (*oauth2.Token, error) {
	fail := func(err error) (*oauth2.Token, error) {
		return nil, err
	}
	failf := func(pt errors.Type, msg string, args ...any) (*oauth2.Token, error) {
		return fail(errors.Newf(pt, msg, args...))
	}

	if ctx == nil {
		ctx = context.Background()
	}

	if using == nil || using.DeviceCode == "" {
		return failf(errors.System, "no device auth response provided")
	}

	ctx, err := withSameOriginRedirects(this.httpContext(ctx), this.oauth2Config.Endpoint.TokenURL, this.allowLoopbackHTTP())
	if err != nil {
		return failf(errors.Network, "cannot prepare token endpoint redirect policy: %w", err)
	}
	response, err := this.oauth2Config.DeviceAccessToken(ctx, using)
	if errors.Is(err, context.DeadlineExceeded) {
		return failf(errors.User, "authorize of device timed out")
	}
	if errors.Is(err, context.Canceled) {
		return failf(errors.User, "authorize canceled by user")
	}
	var oaErr *oauth2.RetrieveError
	if errors.As(err, &oaErr) && oaErr.ErrorCode == "expired_token" {
		return failf(errors.User, "authorize of device timed out by IdP")
	}
	if err != nil {
		return failf(errors.Network, "cannot authorize device: %w", err)
	}

	return response, err
}

func (this *OidcDeviceAuthAuthorizer) verifyToken(ctx context.Context, token *oidcToken) (*coidc.IDToken, error) {
	fail := func(err error) (*coidc.IDToken, error) {
		return nil, err
	}
	failf := func(pt errors.Type, msg string, args ...any) (*coidc.IDToken, error) {
		return fail(errors.Newf(pt, msg, args...))
	}

	if ctx == nil {
		ctx = context.Background()
	}

	if token.Token == nil || token.Token.AccessToken == "" {
		return failf(errors.System, "no token provided")
	}

	if token.IdToken == "" {
		return failf(errors.Permission, "token does not contain id_token")
	}

	idToken, err := this.verifier.Verify(ctx, token.IdToken)
	var expired *coidc.TokenExpiredError
	if goerrors.As(err, &expired) {
		return failf(errors.Expired, "cannot verify ID token: %w", err)
	}
	if err != nil {
		return failf(errors.Permission, "cannot verify ID token: %w", err)
	}
	if this.code != nil {
		var claims struct {
			AuthorizedParty string `json:"azp"`
		}
		if idToken.Claims(&claims) != nil || (len(idToken.Audience) > 1 || claims.AuthorizedParty != "") && claims.AuthorizedParty != this.oauth2Config.ClientID {
			return failf(errors.Permission, "OIDC code audience verification failed")
		}
	}

	return idToken, nil
}

func (this *OidcDeviceAuthAuthorizer) getUserInfo(ctx context.Context, token *oidcToken) (*coidc.UserInfo, error) {
	fail := func(err error) (*coidc.UserInfo, error) {
		return nil, err
	}
	failf := func(pt errors.Type, msg string, args ...any) (*coidc.UserInfo, error) {
		return fail(errors.Newf(pt, msg, args...))
	}

	if ctx == nil {
		ctx = context.Background()
	}

	result, err := this.provider.UserInfo(this.httpContext(ctx), oauth2.StaticTokenSource(token.Token))
	if err != nil {
		if this.code != nil {
			return failf(errors.Permission, "OIDC UserInfo request failed")
		}
		return failf(errors.Permission, "%w", err)
	}

	return result, nil
}

func (this *OidcDeviceAuthAuthorizer) AuthorizePassword(req PasswordRequest) (Authorization, error) {
	return Forbidden(req.Connection().Remote()), nil
}

func (this *OidcDeviceAuthAuthorizer) Close() error {
	return nil
}

func (this *OidcDeviceAuthAuthorizer) logger() log.Logger {
	if v := this.Logger; v != nil {
		return v
	}
	return log.GetLogger("authorizer")
}
