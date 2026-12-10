//go:build unix

package authorization

import (
	"context"
	"encoding/json"
	"fmt"
	"sync/atomic"
	"time"

	log "github.com/echocat/slf4g"
	"golang.org/x/crypto/ssh"

	"github.com/engity-com/bifroest/pkg/common"
	"github.com/engity-com/bifroest/pkg/configuration"
	"github.com/engity-com/bifroest/pkg/crypto"
	"github.com/engity-com/bifroest/pkg/errors"
	"github.com/engity-com/bifroest/pkg/session"
	"github.com/engity-com/bifroest/pkg/sys"
	"github.com/engity-com/bifroest/pkg/template"
	"github.com/engity-com/bifroest/pkg/user"
)

var (
	_ = RegisterAuthorizer(NewLocal)
)

type LocalAuthorizer struct {
	flow           configuration.FlowName
	conf           *configuration.AuthorizationLocal
	trustedUserCAs []ssh.PublicKey

	Logger log.Logger

	userRepository user.CloseableRepository

	pamProfileCheck     func(string) error
	pamProfileNextCheck atomic.Int64
}

func NewLocal(ctx context.Context, flow configuration.FlowName, conf *configuration.AuthorizationLocal) (*LocalAuthorizer, error) {
	fail := func(err error) (*LocalAuthorizer, error) {
		return nil, err
	}
	failf := func(msg string, args ...any) (*LocalAuthorizer, error) {
		return fail(errors.Newf(errors.Config, msg, args...))
	}

	if conf == nil {
		return failf("nil configuration")
	}

	userRepository, err := user.DefaultRepositoryProvider.Create(ctx)
	if err != nil {
		return nil, err
	}

	result := LocalAuthorizer{
		flow:           flow,
		conf:           conf,
		userRepository: userRepository,
	}
	trustedUserCAs, err := loadTrustedUserCAs(&conf.UserCertificateAuthorityProperties)
	if err != nil {
		_ = userRepository.Close()
		return failf("cannot load trusted user CAs: %w", err)
	}
	result.trustedUserCAs = trustedUserCAs
	result.warnPamProfile()

	return &result, nil
}

func (*LocalAuthorizer) SupportsUserCertificates() {}

func (this *LocalAuthorizer) AuthorizePublicKey(req PublicKeyRequest) (Authorization, error) {
	fail := func(err error) (Authorization, error) {
		return nil, fmt.Errorf("cannot authorize local %q via authorized keys: %w", req.Connection().Remote().User(), err)
	}
	failf := func(message string, args ...any) (Authorization, error) {
		return fail(fmt.Errorf(message, args...))
	}

	if len(this.conf.AuthorizedKeys) == 0 && len(this.trustedUserCAs) == 0 {
		req.Connection().Logger().Debug("authorized keys disabled for local user")
		return Forbidden(req.Connection().Remote()), nil
	}

	remoteName, err := resolveRemoteName(req, this.conf.RemoteName)
	if err != nil {
		return fail(err)
	}
	u, err := this.userRepository.LookupByName(req.Context(), remoteName)
	if errors.Is(err, user.ErrNoSuchUser) {
		req.Connection().Logger().Debug("local user not found")
		return Forbidden(req.Connection().Remote()), nil
	}
	if err != nil {
		return failf("cannot lookup user: %w", err)
	}
	candidate := local{
		u,
		req.Connection().Remote(),
		nil,
		this.flow,
		nil,
		nil,
		nil,
	}

	if ok, err := req.Validate(&candidate); err != nil {
		return failf("cannot validate request: %w", err)
	} else if !ok {
		return Forbidden(req.Connection().Remote()), nil
	}
	policy, accepted, isCertificate, configured, err := this.authorizedKeyPolicy(req, u, remoteName)
	if err != nil {
		return fail(err)
	}
	if !accepted {
		if configured {
			return configuredPublicKeyDenial{Forbidden(req.Connection().Remote())}, nil
		}
		return Forbidden(req.Connection().Remote()), nil
	}
	candidate.authorizedKeyPolicy = policy

	if !isPublicKeyVerified(req) {
		return &candidate, nil
	}
	if isCertificate {
		sess, err := this.ensureSessionFor(req, &candidate)
		if err != nil {
			return fail(err)
		}
		candidate.session = sess
		return &candidate, nil
	}

	sess, err := req.Sessions().FindByPublicKey(req.Context(), req.RemotePublicKey(), (&session.FindOpts{}).WithPredicate(
		session.IsFlow(this.flow),
		session.IsStillValid,
		session.IsRemoteName(req.Connection().Remote().User()),
		func(ctx context.Context, candidate session.Session) (bool, error) {
			raw, err := candidate.AuthorizationToken(ctx)
			if err != nil {
				return false, err
			}
			var token localToken
			return json.Unmarshal(raw, &token) == nil && token.User.Name == u.Name && token.User.Uid != nil && *token.User.Uid == u.Uid, nil
		},
	))
	if errors.Is(err, session.ErrNoSuchSession) {
		sess, err = this.ensureSessionFor(req, &candidate)
		if err != nil {
			return fail(err)
		}

		candidate.session = sess
	} else if err != nil {
		return failf("cannot find session: %w", err)
	} else {
		candidate.session = sess
		candidate.sessionsPublicKey = req.RemotePublicKey()
	}

	return &candidate, nil
}

func (this *LocalAuthorizer) authorizedKeyPolicy(req PublicKeyRequest, u *user.User, remoteName string) (*AuthorizedKeyPolicy, bool, bool, bool, error) {
	fail := func(err error) (*AuthorizedKeyPolicy, bool, bool, bool, error) {
		return nil, false, false, false, err
	}
	failf := func(msg string, args ...any) (*AuthorizedKeyPolicy, bool, bool, bool, error) {
		return fail(errors.Newf(errors.System, msg, args...))
	}

	files, err := this.getAuthorizedKeysFilesOf(req, u)
	if err != nil {
		return failf("cannot get authorized keys files of user: %w", err)
	}
	if len(files) == 0 && len(this.trustedUserCAs) == 0 {
		req.Connection().Logger().Debug("local user does not has any authorized keys file")
		return nil, false, false, false, nil
	}

	configured := false
	policy, accepted, err := evaluatePublicKeyCredential(
		req.RemotePublicKey(), remoteName, req.Connection().Remote().Host(), this.trustedUserCAs,
		func(consumer func(ssh.PublicKey, []crypto.AuthorizedKeyOption) (bool, error)) error {
			_, err := crypto.DoWithEachAuthorizedKeyForUser[bool](uint32(u.Uid), false, func(candidate ssh.PublicKey, options []crypto.AuthorizedKeyOption) (bool, bool, error) {
				if publicKeysEqual(req.RemotePublicKey(), candidate) {
					configured = true
				}
				canContinue, err := consumer(candidate, options)
				return !canContinue, canContinue, err
			}, files...)
			return err
		}, time.Now())
	if err != nil {
		return fail(err)
	}

	if !accepted {
		req.Connection().Logger().Debug("presented public key does not match any authorized keys of local user")
		return nil, false, false, configured, nil
	}
	_, isCertificate := req.RemotePublicKey().(*ssh.Certificate)
	return policy, true, isCertificate, configured, nil
}

type userEnabledRequest struct {
	Request
	user *user.User
}

func (this *userEnabledRequest) TemplateEvaluationParent() any { return this.Request }

func (this *userEnabledRequest) GetField(name string) (any, bool, error) {
	switch name {
	case "user":
		return this.user, true, nil
	default:
		return (remoteNameRequest{this.Request}).GetField(name)
	}
}

func (this *LocalAuthorizer) getAuthorizedKeysFilesOf(req PublicKeyRequest, u *user.User) ([]string, error) {
	ctx := userEnabledRequest{req, u}
	return common.MapSliceErr(this.conf.AuthorizedKeys, func(tmpl template.String) (string, error) {
		return tmpl.Render(&ctx)
	})
}

func (this *LocalAuthorizer) ensureSessionFor(req Request, auth *local) (session.Session, error) {
	fail := func(err error) (session.Session, error) {
		return nil, err
	}
	failf := func(msg string, args ...any) (session.Session, error) {
		return fail(errors.Newf(errors.System, msg, args...))
	}

	buf := localToken{
		User: localTokenUser{
			Name: auth.user.Name,
			Uid:  common.P(auth.user.Uid),
		},
		EnvVars: nil,
	}
	at, err := json.Marshal(buf)
	if err != nil {
		return failf("cannot marshal authorization token: %w", err)
	}
	if sess, handled, err := resolveAuthenticatedSession(req, auth, at); handled || err != nil {
		return sess, err
	}

	sess, err := req.Sessions().FindByAccessToken(req.Context(), at, (&session.FindOpts{}).WithPredicate(
		session.IsFlow(this.flow),
		session.IsStillValid,
		session.IsRemoteName(req.Connection().Remote().User()),
	))
	if errors.Is(err, session.ErrNoSuchSession) {
		sess, err = req.Sessions().Create(req.Context(), this.flow, req.Connection().Remote(), at)
	}
	if err != nil {
		return fail(err)
	}

	return sess, nil
}

func (this *LocalAuthorizer) AuthorizePassword(req PasswordRequest) (Authorization, error) {
	fail := func(err error) (Authorization, error) {
		return nil, fmt.Errorf("cannot authorize local %q via password: %w", req.Connection().Remote().User(), err)
	}
	failf := func(message string, args ...any) (Authorization, error) {
		return fail(fmt.Errorf(message, args...))
	}

	allowed, err := this.conf.Password.Allowed.Render(req)
	if err != nil {
		return failf("cannot evaluate of user is allowed: %w", err)
	}
	if !allowed {
		req.Connection().Logger().Debug("passwords are disabled for local user")
		return Forbidden(req.Connection().Remote()), nil
	}

	remoteName, err := resolveRemoteName(req, this.conf.RemoteName)
	if err != nil {
		return fail(err)
	}
	username, ev, ok, err := this.checkPassword(req, remoteName, this.validatePassword)
	if err != nil {
		return failf("cannot validate password: %w", err)
	}
	if !ok {
		return Forbidden(req.Connection().Remote()), nil
	}

	u, err := this.userRepository.LookupByName(req.Context(), username)
	if errors.Is(err, user.ErrNoSuchUser) {
		req.Connection().Logger().Warn("local user %q not found; but it was just resolve before", username)
		return Forbidden(req.Connection().Remote()), nil
	}
	if err != nil {
		return failf("cannot lookup user %q: %w", username, err)
	}
	candidate := local{
		u,
		req.Connection().Remote(),
		ev,
		this.flow,
		nil,
		nil,
		nil,
	}

	if ok, err := req.Validate(&candidate); err != nil {
		return failf("cannot validate request: %w", err)
	} else if !ok {
		return Forbidden(req.Connection().Remote()), nil
	}

	sess, err := this.ensureSessionFor(req, &candidate)
	if err != nil {
		return failf("cannot create session: %w", err)
	}

	candidate.session = sess

	return &candidate, nil
}

func (this *LocalAuthorizer) AuthorizeInteractive(req InteractiveRequest) (Authorization, error) {
	fail := func(err error) (Authorization, error) {
		return nil, fmt.Errorf("cannot authorize local %q via password: %w", req.Connection().Remote().User(), err)
	}
	failf := func(message string, args ...any) (Authorization, error) {
		return fail(fmt.Errorf(message, args...))
	}

	allowed, err := this.conf.Password.InteractiveAllowed.Render(req)
	if err != nil {
		return failf("cannot evaluate of user is allowed: %w", err)
	}
	if !allowed {
		req.Connection().Logger().Debug("passwords are disabled for local user")
		return Forbidden(req.Connection().Remote()), nil
	}

	remoteName, err := resolveRemoteName(req, this.conf.RemoteName)
	if err != nil {
		return fail(err)
	}
	username, ev, ok, err := this.checkInteractive(req, remoteName, this.validatePassword)
	if err != nil {
		return failf("cannot validate password: %w", err)
	}
	if !ok {
		return Forbidden(req.Connection().Remote()), nil
	}

	u, err := this.userRepository.LookupByName(req.Context(), username)
	if errors.Is(err, user.ErrNoSuchUser) {
		req.Connection().Logger().Warn("local user %q not found; but it was just resolve before", username)
		return Forbidden(req.Connection().Remote()), nil
	}
	if err != nil {
		return failf("cannot lookup user %q: %w", username, err)
	}
	candidate := local{
		u,
		req.Connection().Remote(),
		ev,
		this.flow,
		nil,
		nil,
		nil,
	}

	if ok, err := req.Validate(&candidate); err != nil {
		return failf("cannot validate request: %w", err)
	} else if !ok {
		return Forbidden(req.Connection().Remote()), nil
	}

	sess, err := this.ensureSessionFor(req, &candidate)
	if err != nil {
		return failf("cannot create session: %w", err)
	}

	candidate.session = sess

	return &candidate, nil
}

func (this *LocalAuthorizer) validatePassword(password string, req Request) (bool, error) {
	fail := func(err error) (bool, error) {
		return false, err
	}
	failf := func(message string, args ...any) (bool, error) {
		return fail(fmt.Errorf(message, args...))
	}

	if len(password) == 0 {
		allowed, err := this.conf.Password.EmptyAllowed.Render(req)
		if err != nil {
			return failf("cannot evaluate of user is allowed for empty passwords: %w", err)
		}
		if !allowed {
			req.Connection().Logger().Debug("empty passwords are disabled for local user")
			return false, nil
		}
	}

	return true, nil
}

func (this *LocalAuthorizer) RestoreFromSession(ctx context.Context, sess session.Session, opts *RestoreOpts) (Authorization, error) {
	failf := func(t errors.Type, msg string, args ...any) (Authorization, error) {
		args = append([]any{sess}, args...)
		return nil, errors.Newf(t, "cannot restore authorization from session %v: "+msg, args...)
	}
	if !sess.Flow().IsEqualTo(this.flow) {
		return nil, ErrNoSuchAuthorization
	}

	tb, err := sess.AuthorizationToken(ctx)
	if err != nil {
		return failf(errors.System, "cannot retrieve token: %w", err)
	}

	if len(tb) == 0 {
		return nil, ErrNoSuchAuthorization
	}

	var buf localToken
	if err := json.Unmarshal(tb, &buf); err != nil {
		return nil, unusableAuthorizationToken(ctx, sess, opts, fmt.Errorf("cannot decode local authorization token: %w", err))
	}

	var u *user.User
	if v := buf.User.Name; v != "" {
		if u, err = this.userRepository.LookupByName(ctx, v); errors.Is(err, user.ErrNoSuchUser) {
			return nil, unusableAuthorizationToken(ctx, sess, opts, fmt.Errorf("local user %q no longer exists", v))
		} else if err != nil {
			return failf(errors.System, "cannot lookup user by name %q: %w", v, err)
		}
	} else if v := buf.User.Uid; v != nil {
		if u, err = this.userRepository.LookupById(ctx, *v); errors.Is(err, user.ErrNoSuchUser) {
			return nil, unusableAuthorizationToken(ctx, sess, opts, fmt.Errorf("local user ID %v no longer exists", *v))
		} else if err != nil {
			return failf(errors.System, "cannot lookup user by id %v: %w", *v, err)
		}
	} else {
		return nil, unusableAuthorizationToken(ctx, sess, opts, fmt.Errorf("local authorization token contains no user reference"))
	}
	si, err := sess.Info(ctx)
	if err != nil {
		return failf(errors.System, "cannot retrieve session's info: %w", err)
	}
	sla, err := si.LastAccessed(ctx)
	if err != nil {
		return failf(errors.System, "cannot retrieve session's last accessed: %w", err)
	}
	return &local{
		u,
		sla.Remote(),
		buf.EnvVars.Clone(),
		this.flow.Clone(),
		sess,
		nil,
		nil,
	}, nil
}

func (this *LocalAuthorizer) Close() error {
	return this.userRepository.Close()
}

//nolint:unused // Used on Linux and in non-PAM builds.
func (this *LocalAuthorizer) checkPasswordViaRepository(req PasswordRequest, requestedUsername string, validatePassword func(string, Request) (bool, error)) (username string, env sys.EnvVars, success bool, rErr error) {
	pass := req.RemotePassword()
	return this.checkPasswordValueViaRepository(req, pass, requestedUsername, validatePassword)
}

//nolint:unused // Used on Linux and in non-PAM builds.
func (this *LocalAuthorizer) checkInteractiveViaRepository(req InteractiveRequest, requestedUsername string, validatePassword func(string, Request) (bool, error)) (username string, env sys.EnvVars, success bool, rErr error) {
	pass, err := req.Prompt("Password: ", false)
	if err != nil {
		return "", nil, false, err
	}

	return this.checkPasswordValueViaRepository(req, pass, requestedUsername, validatePassword)
}

//nolint:unused // Used on Linux and in non-PAM builds.
func (this *LocalAuthorizer) checkPasswordValueViaRepository(req Request, requestedPassword, requestedUsername string, validatePassword func(string, Request) (bool, error)) (username string, env sys.EnvVars, success bool, rErr error) {
	ok, err := validatePassword(requestedPassword, req)
	if err != nil || !ok {
		return "", nil, false, err
	}

	if ok, err := this.userRepository.ValidatePasswordByName(req.Context(), requestedUsername, requestedPassword); err != nil || !ok {
		return "", nil, false, err
	}

	return requestedUsername, nil, true, nil
}
