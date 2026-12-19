package service

import (
	"context"
	goerrors "errors"
	"fmt"
	"io"
	"time"

	essh "github.com/engity-com/ssh-server-go"
	gossh "golang.org/x/crypto/ssh"

	"github.com/engity-com/bifroest/pkg/authentication"
	"github.com/engity-com/bifroest/pkg/authorization"
	"github.com/engity-com/bifroest/pkg/configuration"
	bconn "github.com/engity-com/bifroest/pkg/connection"
	"github.com/engity-com/bifroest/pkg/environment"
	"github.com/engity-com/bifroest/pkg/errors"
	"github.com/engity-com/bifroest/pkg/net"
	"github.com/engity-com/bifroest/pkg/session"
	"github.com/engity-com/bifroest/pkg/template"
)

var errInteractiveClientDisconnect = goerrors.New("SSH client disconnected during keyboard-interactive authentication")

type remote struct {
	essh.Context
}

func (this *remote) GetField(name string) (any, bool, error) {
	switch name {
	case "host":
		return this.Host(), true, nil
	case "user":
		return this.User(), true, nil
	default:
		return nil, false, fmt.Errorf("unknown field %q", name)
	}
}

func (this *remote) Host() net.Host {
	var result net.Host
	_ = result.SetNetAddr(this.RemoteAddr())
	return result
}

func (this *remote) String() string {
	return this.User() + "@" + this.Host().String()
}

type authorizeRequest struct {
	service        *service
	connection     bconn.LifetimeAware
	authorization  authorization.Authorization
	requestContext context.Context
}

func (this *authorizeRequest) GetField(name string) (any, bool, error) {
	switch name {
	case "authentication":
		identity, err := (&environmentContext{service: this.service, connection: this.connection, authorization: this.authorization}).Authentication()
		return identity, true, err
	case "connection":
		view, err := bconn.TemplateViewOf(this)
		return view, true, err
	case "remote":
		return this.connection.Remote(), true, nil
	default:
		return nil, false, fmt.Errorf("unknown field %q", name)
	}
}

func (this *authorizeRequest) Context() context.Context {
	if this.requestContext != nil {
		return this.requestContext
	}
	return this.connection.Lifetime()
}

func (this *authorizeRequest) Connection() bconn.Connection {
	return this.connection
}

func (this *authorizeRequest) Selection() bconn.Selection {
	if selected, ok := this.connection.(bconn.SelectionProvider); ok {
		return selected.Selection()
	}
	return bconn.Selection{Transport: bconn.TransportSsh}
}

func (this *authorizeRequest) Sessions() session.Repository {
	return &compatibleSessionRepository{
		Repository:       this.service.sessions,
		environments:     this.service.environments,
		authorizeRequest: this,
	}
}

func (this *authorizeRequest) Validate(auth authorization.Authorization) (bool, error) {
	this.SetAuthorizationContext(auth)
	if this.service.runtime != nil && !this.service.runtime.allowFlow(this.service.generation, auth.Flow()) {
		return false, nil
	}
	ctx := environmentContext{
		service:       this.service,
		connection:    this.connection,
		authorization: auth,
	}
	return this.service.environments.WillBeAccepted(&ctx)
}

func (this *authorizeRequest) SetAuthorizationContext(auth authorization.Authorization) {
	this.authorization = auth
}

func (this *authorizeRequest) IsSessionCompatible(auth authorization.Authorization) (bool, error) {
	sess := auth.FindSession()
	if sess == nil {
		return true, nil
	}
	if this.service.runtime != nil && !this.service.runtime.sessionCompatible(this.service.generation, sess) {
		return false, nil
	}
	info, err := sess.Info(this.Context())
	if err != nil {
		return false, err
	}
	if info != nil && info.State() == session.StateNew {
		return true, nil
	}
	checker, ok := this.service.environments.(environment.ContextualSessionCompatibilityChecker)
	if !ok {
		return true, nil
	}
	ctx := &environmentContext{service: this.service, connection: this.connection, authorization: auth, executionContext: this.Context()}
	return checker.IsSessionCompatibleWith(ctx, sess)
}

type publicKeyAuthorizeRequest struct {
	authorizeRequest
	publicKey gossh.PublicKey
	verified  bool
}

func (this *publicKeyAuthorizeRequest) GetField(name string) (any, bool, error) {
	switch name {
	case "publicKey":
		return this.publicKey, true, nil
	default:
		return this.authorizeRequest.GetField(name)
	}
}

func (this *publicKeyAuthorizeRequest) RemotePublicKey() gossh.PublicKey {
	return this.publicKey
}

func (this *publicKeyAuthorizeRequest) PublicKeyVerified() bool {
	return this.verified
}

type passwordAuthorizeRequest struct {
	authorizeRequest
	password string
}

func (this *passwordAuthorizeRequest) GetField(name string) (any, bool, error) {
	switch name {
	case "password":
		return this.password, true, nil
	default:
		return this.authorizeRequest.GetField(name)
	}
}

func (this *passwordAuthorizeRequest) RemotePassword() string {
	return this.password
}

type interactiveAuthorizeRequest struct {
	authorizeRequest
	challenger gossh.KeyboardInteractiveChallenge
}

func (this *interactiveAuthorizeRequest) GetField(name string) (any, bool, error) {
	return this.authorizeRequest.GetField(name)
}

func (this *interactiveAuthorizeRequest) SendInfo(message string) error {
	_, err := this.challenger("", message, nil, nil)
	return markInteractiveClientDisconnect(err)
}

// A client must not retain a browser-transaction slot by refusing to acknowledge
// the information request. Closing the SSH socket also unblocks its challenger.
func (this *interactiveAuthorizeRequest) SendOidcInfo(ctx context.Context, message string) error {
	stop := context.AfterFunc(ctx, func() {
		if conn, ok := this.connection.(*connection); ok {
			_ = conn.Close()
		}
	})
	defer stop()
	return this.SendInfo(message)
}

func (this *interactiveAuthorizeRequest) AuthenticationDeadline() time.Time {
	if conn, ok := this.connection.(*connection); ok {
		if timeout := this.service.Configuration.Ssh.HandshakeTimeout.Native(); timeout > 0 {
			return conn.createdAt.Add(timeout)
		}
	}
	return time.Time{}
}

func (this *interactiveAuthorizeRequest) SendError(message string) error {
	_, err := this.challenger("", "Error: "+message, nil, nil)
	return markInteractiveClientDisconnect(err)
}

func (this *interactiveAuthorizeRequest) Prompt(message string, echo bool) (string, error) {
	resp, err := this.challenger("", "", []string{message}, []bool{echo})
	if err != nil {
		return "", markInteractiveClientDisconnect(err)
	}
	if len(resp) == 0 {
		return "", fmt.Errorf("keyboard-interactive challenger returned no answer")
	}
	return resp[0], nil
}

func markInteractiveClientDisconnect(err error) error {
	if isSshTransportDisconnect(err) {
		return fmt.Errorf("%w: %w", errInteractiveClientDisconnect, err)
	}
	return err
}

type environmentContext struct {
	service          *service
	connection       bconn.LifetimeAware
	authorization    authorization.Authorization
	executionContext context.Context
}

func (this *environmentContext) GetField(name string) (any, bool, error) {
	switch name {
	case "authentication":
		identity, err := this.Authentication()
		return identity, true, err
	case "context":
		return this.Context(), true, nil
	case "connection":
		view, err := bconn.TemplateViewOf(this)
		return view, true, err
	case "remote":
		return this.connection.Remote(), true, nil
	case "authorization":
		return this.authorization, true, nil
	case "session":
		return this.authorization.FindSession(), true, nil
	default:
		return nil, false, fmt.Errorf("unknown field %q", name)
	}
}

func (this *environmentContext) Context() context.Context {
	if this.executionContext != nil {
		return this.executionContext
	}
	return this.connection.Lifetime()
}

func (this *environmentContext) Connection() bconn.Connection {
	return this.connection
}

func (this *environmentContext) Selection() bconn.Selection {
	if selected, ok := this.connection.(bconn.SelectionProvider); ok {
		return selected.Selection()
	}
	return bconn.Selection{Transport: bconn.TransportSsh}
}

func (this *environmentContext) Authorization() authorization.Authorization {
	return this.authorization
}

type environmentRequest struct {
	environmentContext
	reportWriter io.Writer
}

func (this *environmentRequest) StartPreparation(id, title string, attrs environment.PreparationProgressAttributes) (environment.PreparationProgress, error) {
	flowStr := this.authorization.Flow().String()

	for _, candidate := range this.service.Configuration.Ssh.PreparationMessages {
		if !candidate.Flow.MatchString(flowStr) {
			continue
		}
		if !candidate.Id.MatchString(id) {
			continue
		}
		result := &environmentRequestPreparationProgress{this, id, title, attrs, &candidate}
		if err := result.printStart(); err != nil {
			return nil, err
		}
		return result, nil
	}

	return nil, nil
}

type environmentRequestPreparationProgress struct {
	*environmentRequest
	id    string
	title string
	attrs environment.PreparationProgressAttributes
	pm    *configuration.PreparationMessage
}

func (this *environmentRequestPreparationProgress) GetField(name string) (any, bool, error) {
	switch name {
	case "id":
		return this.id, true, nil
	case "title":
		return this.title, true, nil
	default:
		if this.attrs != nil {
			v, ok := this.attrs[name]
			if ok {
				return v, true, nil
			}
		}
		return this.environmentRequest.GetField(name)
	}
}

func (this *environmentRequestPreparationProgress) print(tmpl *template.String, data any) error {
	w := this.reportWriter
	if w == nil {
		return nil
	}
	v, err := tmpl.Render(data)
	if err != nil {
		return errors.Network.Newf("cannot render preparation progress message for client: %w", err)
	}
	if v == "" {
		return nil
	}
	_, err = w.Write([]byte(v))
	if err != nil {
		return errors.Network.Newf("cannot print preparation progress message to client: %w", err)
	}
	return nil
}

func (this *environmentRequestPreparationProgress) printStart() error {
	return this.print(&this.pm.Start, this)
}

func (this *environmentRequestPreparationProgress) Report(progress float32) error {
	return this.print(&this.pm.Update, environmentRequestPreparationProgressProgress{this, progress})
}

func (this *environmentRequestPreparationProgress) Done() error {
	return this.print(&this.pm.End, this)
}

func (this *environmentRequestPreparationProgress) Error(err error) error {
	return this.print(&this.pm.Error, environmentRequestPreparationProgressError{this, err})
}

type environmentRequestPreparationProgressProgress struct {
	*environmentRequestPreparationProgress
	progress float32
}

func (this environmentRequestPreparationProgressProgress) GetField(name string) (any, bool, error) {
	switch name {
	case "progress":
		return this.progress, true, nil
	case "percentage":
		return this.progress * 100.0, true, nil
	default:
		return this.environmentRequestPreparationProgress.GetField(name)
	}
}

type environmentRequestPreparationProgressError struct {
	*environmentRequestPreparationProgress
	error error
}

func (this environmentRequestPreparationProgressError) GetField(name string) (any, bool, error) {
	switch name {
	case "error":
		return this.error, true, nil
	default:
		return this.environmentRequestPreparationProgress.GetField(name)
	}
}

type environmentTask struct {
	environmentContext
	sshSession essh.Session
	taskType   environment.TaskType
}

func (this *environmentTask) GetField(name string) (any, bool, error) {
	switch name {
	case "taskType":
		return this.taskType, true, nil
	default:
		return this.environmentContext.GetField(name)
	}
}

func (this *environmentTask) SshSession() essh.Session {
	return this.sshSession
}

func (this *environmentTask) TaskType() environment.TaskType {
	return this.taskType
}

func (this *environmentContext) EnvironmentVariables() configuration.EnvironmentVariables {
	if flow := this.configuredFlow(); flow != nil {
		return flow.Environment.Variables
	}
	return nil
}

func (this *environmentContext) ClientVariableAllowed() configuration.ClientVariablePolicy {
	if flow := this.configuredFlow(); flow != nil {
		return flow.Environment.ClientVariableAllowed
	}
	return configuration.ClientVariablePolicy{}
}

func (this *environmentContext) ForcedCommandClientVariableAllowed() configuration.ClientVariablePolicy {
	if flow := this.configuredFlow(); flow != nil {
		if provider, ok := flow.Authorization.V.(interface {
			ForcedCommandClientVariablePolicy() configuration.ClientVariablePolicy
		}); ok {
			return provider.ForcedCommandClientVariablePolicy()
		}
	}
	return configuration.ClientVariablePolicy{}
}

func (this *environmentContext) configuredFlow() *configuration.Flow {
	flowName := this.Authorization().Flow()
	for i := range this.service.Configuration.Flows {
		flow := &this.service.Configuration.Flows[i]
		if flow.Name == flowName {
			return flow
		}
	}
	return nil
}

func newRememberMeNotificationContext(ctx essh.Context, auth authorization.Authorization, newSession bool, pub essh.PublicKey) *rememberMeNotificationContext {
	return &rememberMeNotificationContext{
		context:       ctx,
		newSession:    newSession,
		authorization: auth,
		key:           pub,
	}
}

type contextEnabled interface {
	Context() context.Context
}

type rememberMeNotificationContext struct {
	context        essh.Context
	newSession     bool
	authorization  authorization.Authorization
	key            essh.PublicKey
	authentication func() (authentication.Identity, error)
}

func (this *rememberMeNotificationContext) Context() context.Context {
	return this.context
}

func (this *rememberMeNotificationContext) GetField(name string, ctx contextEnabled) (any, bool, error) {
	switch name {
	case "authentication":
		if this.authentication != nil {
			identity, err := this.authentication()
			return identity, true, err
		}
		identity, err := authorization.AuthenticationOf(this.authorization)
		return identity, true, err
	case "authorization":
		return this.authorization, true, nil
	case "connection":
		conn, _ := this.context.Value(connectionCtxKey).(bconn.Connection)
		view, err := bconn.NewTemplateView(conn, bconn.Selection{Transport: bconn.TransportSsh})
		return view, true, err
	case "key":
		return this.key, true, nil
	case "session":
		sess := this.authorization.FindSession()
		if sess == nil {
			return nil, true, nil
		}
		si, err := sess.Info(ctx.Context())
		if err != nil {
			return nil, false, err
		}
		return &sessionContext{si, this.newSession}, true, nil
	default:
		return nil, false, fmt.Errorf("unknown field %q", name)
	}
}

type sessionContext struct {
	session.Info
	isNew bool
}

func (this *sessionContext) GetField(name string) (any, bool, error) {
	switch name {
	case "new":
		return this.isNew, true, nil
	default:
		return nil, false, nil
	}
}

type connectionContext struct {
	Context    essh.Context
	connection bconn.Connection
}

func (this *connectionContext) GetField(name string) (any, bool, error) {
	switch name {
	case "remote":
		return &remote{this.Context}, true, nil
	case "connection":
		view, err := bconn.NewTemplateView(this.connection, bconn.Selection{Transport: bconn.TransportSsh})
		return view, true, err
	default:
		return nil, false, fmt.Errorf("unknown field %q", name)
	}
}

type noopContext struct {
}
