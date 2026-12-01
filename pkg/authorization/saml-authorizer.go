package authorization

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/crewjam/saml"
	"golang.org/x/crypto/ssh"

	"github.com/engity-com/bifroest/pkg/authentication"
	"github.com/engity-com/bifroest/pkg/configuration"
	"github.com/engity-com/bifroest/pkg/connection"
	bnet "github.com/engity-com/bifroest/pkg/net"
	"github.com/engity-com/bifroest/pkg/session"
	"github.com/engity-com/bifroest/pkg/sys"
)

var _ = RegisterAuthorizer(NewSamlAuthorizer)

// SamlBrowser is a trusted transport capability. The adapter verifies the POST,
// browser binding and (for SSH) explicit code approval before returning a result.
type SamlBrowser interface {
	LoginSaml(InteractiveRequest, *SamlAuthorizer) (*SamlResult, error)
}

type samlBrowserContextKey struct{}
type samlReplaysContextKey struct{}

func WithSamlBrowser(ctx context.Context, browser SamlBrowser, replays *SamlReplayCache) context.Context {
	ctx = context.WithValue(ctx, samlBrowserContextKey{}, browser)
	return context.WithValue(ctx, samlReplaysContextKey{}, replays)
}

type SamlAuthorizer struct {
	conf    *configuration.AuthorizationSaml
	flow    configuration.FlowName
	sp      *saml.ServiceProvider
	browser SamlBrowser
	replays *SamlReplayCache
}

func NewSamlAuthorizer(ctx context.Context, flow configuration.FlowName, conf *configuration.AuthorizationSaml) (*SamlAuthorizer, error) {
	if conf == nil {
		return nil, errors.New("SAML configuration is absent")
	}
	if err := conf.Validate(); err != nil {
		return nil, err
	}
	sp, err := loadSamlProvider(conf)
	if err != nil {
		return nil, err
	}
	browser, _ := ctx.Value(samlBrowserContextKey{}).(SamlBrowser)
	replays, _ := ctx.Value(samlReplaysContextKey{}).(*SamlReplayCache)
	if replays == nil {
		replays = &SamlReplayCache{}
	}
	return &SamlAuthorizer{conf: conf, flow: flow, sp: sp, browser: browser, replays: replays}, nil
}

func (this *SamlAuthorizer) Configuration() *configuration.AuthorizationSaml     { return this.conf }
func (this *SamlAuthorizer) SamlConfiguration() *configuration.AuthorizationSaml { return this.conf }
func (this *SamlAuthorizer) Flow() configuration.FlowName                        { return this.flow }
func (this *AuthorizerFacade) SamlAuthorizer(flow configuration.FlowName) *SamlAuthorizer {
	for _, entry := range this.entries {
		if entry.flow == flow {
			result, _ := entry.CloseableAuthorizer.(*SamlAuthorizer)
			return result
		}
	}
	return nil
}
func (*SamlAuthorizer) Close() error { return nil }
func (this *SamlAuthorizer) AuthenticationCapabilities(input DiscoveryInput) AuthenticationCapabilities {
	return SamlAuthenticationCapabilities(this.conf, input)
}

// Pure discovery: metadata files, signing keys and session stores are not read.
func SamlAuthenticationCapabilities(conf *configuration.AuthorizationSaml, input DiscoveryInput) AuthenticationCapabilities {
	if conf == nil || !input.supported() {
		return AuthenticationCapabilities{}
	}
	return AuthenticationCapabilities{
		KeyboardInteractive: input.Transport == connection.TransportSsh,
		Saml:                true,
	}
}

func (*SamlAuthorizer) AuthorizePublicKey(req PublicKeyRequest) (Authorization, error) {
	return Forbidden(req.Connection().Remote()), nil
}
func (*SamlAuthorizer) AuthorizePassword(req PasswordRequest) (Authorization, error) {
	return Forbidden(req.Connection().Remote()), nil
}
func (*SamlAuthorizer) RestoreFromSession(context.Context, session.Session, *RestoreOpts) (Authorization, error) {
	// Diagnostic restoration is not permission to authenticate. No SAML
	// assertion or local session record can re-establish an IdP login.
	return nil, ErrNoSuchAuthorization
}

func (this *SamlAuthorizer) AuthorizeInteractive(req InteractiveRequest) (Authorization, error) {
	if this.browser == nil {
		return nil, errors.New("SAML browser adapter unavailable")
	}
	selection, err := connection.SelectionOf(req)
	if err != nil {
		return nil, err
	}
	deadline := time.Now().Add(this.conf.LoginTimeout.Native())
	if bounded, ok := req.(interface{ AuthenticationDeadline() time.Time }); ok {
		if earlier := bounded.AuthenticationDeadline(); !earlier.IsZero() && earlier.Before(deadline) {
			deadline = earlier
		}
	}
	ctx, cancel := context.WithDeadline(req.Context(), deadline)
	defer cancel()
	bounded := &oidcCodeRequest{InteractiveRequest: req, ctx: ctx, selection: selection}
	result, err := this.browser.LoginSaml(bounded, this)
	if err != nil || ctx.Err() != nil || result == nil || !time.Now().Before(result.expiresAt) {
		return nil, errors.New("SAML browser authentication failed")
	}
	auth := &samlAuthorization{result: result, flow: this.flow, remote: req.Connection().Remote()}
	if accepted, err := bounded.Validate(auth); err != nil {
		return nil, err
	} else if !accepted {
		return Forbidden(req.Connection().Remote()), nil
	}
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, err
	}
	// Unique local provenance, never an old assertion or a reusable SAML bearer.
	token, err := json.Marshal(struct {
		Kind      string    `json:"kind"`
		Version   int       `json:"version"`
		Grant     string    `json:"grant"`
		ExpiresAt time.Time `json:"expiresAt"`
	}{"saml", 1, base64.RawURLEncoding.EncodeToString(nonce[:]), result.expiresAt})
	if err != nil {
		return nil, err
	}
	// New primary SAML logins never join an existing session, including another
	// protocol's coincidentally equal issuer/subject or a reassigned email.
	auth.session, _, err = resolveAuthenticatedSessionWithReuse(bounded, auth, token,
		func(context.Context, session.Session) (bool, error) { return false, nil })
	if err != nil {
		return nil, err
	}
	if auth.session == nil {
		auth.session, err = req.Sessions().Create(ctx, this.flow, auth.remote, token)
	}
	if err != nil || ctx.Err() != nil {
		return nil, errors.New("cannot establish SAML session")
	}
	return auth, nil
}

// AuthenticationExpiryProvider exposes an absolute bound, never a sliding idle
// timeout. Service adapters must enforce it for open and newly issued access.
type AuthenticationExpiryProvider interface {
	AuthenticationExpiresAt() time.Time
}

type samlAuthorization struct {
	result  *SamlResult
	flow    configuration.FlowName
	remote  bnet.Remote
	session session.Session
}

func (*samlAuthorization) AuthorizationKind() string            { return "saml" }
func (this *samlAuthorization) IsAuthorized() bool              { return time.Now().Before(this.result.expiresAt) }
func (*samlAuthorization) EnvVars() sys.EnvVars                 { return nil }
func (this *samlAuthorization) Flow() configuration.FlowName    { return this.flow }
func (this *samlAuthorization) Remote() bnet.Remote             { return this.remote }
func (this *samlAuthorization) FindSession() session.Session    { return this.session }
func (*samlAuthorization) FindSessionsPublicKey() ssh.PublicKey { return nil }
func (this *samlAuthorization) Authentication() (authentication.Identity, error) {
	return this.result.identity, nil
}
func (this *samlAuthorization) AuthenticationExpiresAt() time.Time { return this.result.expiresAt }
func (this *samlAuthorization) Dispose(ctx context.Context) (bool, error) {
	if this.session == nil {
		return false, nil
	}
	if err := this.session.SetAuthorizationToken(ctx, nil); err != nil {
		return false, err
	}
	return true, nil
}
func (this *samlAuthorization) GetField(name string, ce ContextEnabled) (any, bool, error) {
	return getField(name, ce, this, func() (any, bool, error) {
		if this.result == nil {
			return nil, false, fmt.Errorf("SAML identity is unavailable")
		}
		return this.result.GetField(name)
	})
}
