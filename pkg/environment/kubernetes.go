package environment

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	gonet "net"
	"strconv"
	"sync/atomic"
	"syscall"
	"time"

	log "github.com/echocat/slf4g"
	"github.com/moby/spdystream"
	v1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"

	"github.com/engity-com/bifroest/pkg/common"
	"github.com/engity-com/bifroest/pkg/connection"
	"github.com/engity-com/bifroest/pkg/crypto"
	"github.com/engity-com/bifroest/pkg/errors"
	"github.com/engity-com/bifroest/pkg/imp"
	bkube "github.com/engity-com/bifroest/pkg/kubernetes"
	"github.com/engity-com/bifroest/pkg/net"
	"github.com/engity-com/bifroest/pkg/session"
	"github.com/engity-com/bifroest/pkg/sys"
)

type kubernetes struct {
	repository *KubernetesRepository

	name               string
	namespace          string
	uid                types.UID
	sessionId          session.Id
	cleanupSession     session.Session
	expected           *v1.Pod
	protocolRevision   uint32
	executionLifecycle string

	remoteUser string
	remoteHost net.Host

	shellCommand []string
	execCommand  []string
	sftpCommand  []string
	user         string
	group        string
	directory    string

	portForwardingAllowed bool

	impSession imp.ExecutionSession
	environ    sys.EnvVars

	owners atomic.Int32
}

const kubernetesImpReadinessTimeout = 10 * time.Second

func (this *kubernetes) SessionId() session.Id {
	return this.sessionId
}

func (this *kubernetes) PublicKey() crypto.PublicKey {
	return nil
}

func (this *kubernetes) Dial(ctx context.Context) (gonet.Conn, error) {
	return this.repository.client.DialPod(ctx, this.namespace, this.name, strconv.Itoa(imp.ServicePort))
}

func (this *KubernetesRepository) new(ctx context.Context, pod *v1.Pod, logger log.Logger) (*kubernetes, error) {
	fail := func(err error) (*kubernetes, error) {
		return nil, errors.System.Newf("cannot create environment from pod %v/%v of flow %v: %w", pod.Namespace, pod.Name, this.flow, err)
	}
	failf := func(msg string, args ...any) (*kubernetes, error) {
		return fail(errors.System.Newf(msg, args...))
	}

	result := &kubernetes{
		repository: this,
	}
	if err := result.parsePod(pod); err != nil {
		return failf("cannot parse pod: %w", err)
	}
	var err error
	openedSession, err := this.imp.Open(context.WithoutCancel(ctx), result)
	if err != nil {
		return failf("cannot open IMP session: %w", err)
	}
	var ok bool
	if result.impSession, ok = openedSession.(imp.ExecutionSession); !ok {
		_ = openedSession.Close()
		return failf("IMP session does not support execution lifecycle")
	}
	success := false
	defer func() {
		if !success {
			_ = result.impSession.Close()
		}
	}()

	connId, err := connection.NewId()
	if err != nil {
		return failf("cannot create new connection ID: %w", err)
	}

	result.environ, err = waitForKubernetesImpEnvironment(ctx, logger, kubernetesImpReadinessTimeout, 200, 50*time.Millisecond, func(ctx context.Context) (sys.EnvVars, error) {
		return result.impSession.GetEnvironment(ctx, connId)
	})
	if err != nil {
		return failf("cannot get environment of created pod: %w", err)
	}

	result.owners.Add(1)
	success = true

	return result, nil
}

func waitForKubernetesImpEnvironment(ctx context.Context, logger log.Logger, timeout time.Duration, maxAttempts int, retryDelay time.Duration, getEnvironment func(context.Context) (sys.EnvVars, error)) (sys.EnvVars, error) {
	readinessCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	timeoutError := func(lastErr error) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		return errors.System.Newf("container's imp did not become ready within %s (last error: %v): %w", timeout, lastErr, context.DeadlineExceeded)
	}
	var lastErr error
	for try := 1; try <= maxAttempts; try++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if err := readinessCtx.Err(); err != nil {
			return nil, timeoutError(lastErr)
		}
		environ, err := getEnvironment(readinessCtx)
		if err == nil {
			return environ, nil
		}
		lastErr = err
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if err := readinessCtx.Err(); err != nil {
			return nil, timeoutError(lastErr)
		}
		if !isKubernetesImpNotReadyError(err) {
			return nil, err
		}
		l := logger.With("try", try)
		if try <= 2 {
			l.Debug("waiting for container's imp getting ready...")
		} else if try%30 == 0 {
			l.Info("still waiting for container's imp getting ready...")
		}
		if try < maxAttempts {
			if err := common.Sleep(readinessCtx, retryDelay); err != nil {
				return nil, timeoutError(lastErr)
			}
		}
	}
	return nil, errors.System.Newf("container's imp did not become ready after %d attempts: %w", maxAttempts, lastErr)
}

func isKubernetesImpNotReadyError(err error) bool {
	return sys.IsClosedError(err) ||
		errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, bkube.ErrEndpointNotFound) ||
		errors.Is(err, bkube.ErrEndpointNotReady) ||
		errors.Is(err, spdystream.ErrWriteClosedStream) ||
		errors.Is(err, spdystream.ErrReset) ||
		errors.Is(err, spdystream.ErrTimeout) ||
		errors.Is(err, spdystream.ErrInvalidStreamId)
}

func (this *kubernetes) Dispose(ctx context.Context) (_ bool, rErr error) {
	fail := func(err error) (bool, error) {
		return false, errors.Newf(errors.System, "cannot dispose environment: %w", err)
	}

	defer this.repository.sessionIdMutex.Lock(this.sessionId)()
	defer common.KeepError(&rErr, this.closeGuarded)

	if this.cleanupSession != nil {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, this.repository.conf.RemoveTimeout)
		defer cancel()
	}
	ok, err := this.repository.removePodChecked(ctx, this.namespace, this.name, nil, this.expected, this.uid)
	if err != nil {
		return fail(err)
	}
	if this.cleanupSession != nil {
		this.repository.activeInstances.Delete(this.sessionId)
		return ok, this.cleanupSession.SetEnvironmentToken(ctx, nil)
	}
	this.repository.activeInstances.CompareAndDelete(this.sessionId, this)

	return ok, nil
}

func (this *kubernetes) Close() (rErr error) {
	defer this.repository.sessionIdMutex.Lock(this.sessionId)()

	return this.closeGuarded()
}

func (this *kubernetes) closeGuarded() error {
	if this.owners.Load() <= 0 {
		return nil
	}
	if this.owners.Add(-1) > 0 {
		return nil
	}
	defer this.repository.activeInstances.CompareAndDelete(this.sessionId, this)
	return this.impSession.Close()
}

func (this *kubernetes) isRelevantError(err error) bool {
	return err != nil && !errors.Is(err, syscall.EIO) && !sys.IsClosedError(err)
}

var (
	podContainsProblemsErr = errors.System.Newf("pod contains problems")
)

func (this *kubernetes) parsePod(pod *v1.Pod) (err error) {
	fail := func(err error) error {
		return fmt.Errorf("%w: %v", podContainsProblemsErr, err)
	}
	failf := func(msg string, args ...any) error {
		return fail(errors.System.Newf(msg, args...))
	}
	decodeStrings := func(in string) (result []string, err error) {
		err = json.Unmarshal([]byte(in), &result)
		return result, err
	}

	this.name = pod.Name
	this.namespace = pod.Namespace
	this.uid = pod.UID

	labels := pod.Labels
	if labels == nil {
		pod.Labels = map[string]string{}
	}
	if v := labels[KubernetesLabelFlow]; v == "" {
		return failf("missing label %s", KubernetesLabelFlow)
	} else if v != this.repository.flow.String() {
		return failf("expected flow: %v; bot container had: %v", this.repository.flow, v)
	}
	if v := labels[KubernetesLabelSessionId]; v == "" {
		return failf("missing label %s", KubernetesLabelSessionId)
	} else if err = this.sessionId.UnmarshalText([]byte(v)); err != nil {
		return failf("cannot decode label %s: %w", KubernetesLabelSessionId, err)
	}

	annotations := pod.Annotations
	if annotations == nil {
		pod.Annotations = map[string]string{}
	}
	if this.protocolRevision, err = parseImpProtocolRevision(annotations, KubernetesAnnotationImpProtocolRevision); err != nil {
		return fail(err)
	}
	this.executionLifecycle = annotations[KubernetesAnnotationExecutionLifecycle]
	if !impProtocolCompatible(this.protocolRevision, this.executionLifecycle) {
		return fail(incompatibleImpResource(pod.Namespace+"/"+pod.Name, this.protocolRevision, this.executionLifecycle))
	}
	this.remoteUser = annotations[KubernetesAnnotationCreatedRemoteUser]
	if v := annotations[KubernetesAnnotationCreatedRemoteHost]; v == "" {
		return failf("missing annotation %s", KubernetesAnnotationCreatedRemoteHost)
	} else if err = this.remoteHost.Set(v); err != nil {
		return failf("cannot decode annotation %s: %w", KubernetesAnnotationCreatedRemoteHost, err)
	}
	if v := annotations[KubernetesAnnotationShellCommand]; v == "" {
		return failf("missing annotation %s", KubernetesAnnotationShellCommand)
	} else if this.shellCommand, err = decodeStrings(v); err != nil {
		return failf("cannot decode annotation %s: %w", KubernetesAnnotationShellCommand, err)
	} else if len(this.shellCommand) == 0 || len(this.shellCommand[0]) == 0 {
		return failf("illegal annotation value for %s", KubernetesAnnotationShellCommand)
	}
	if v := annotations[KubernetesAnnotationExecCommand]; v == "" {
		return failf("missing annotation %s", KubernetesAnnotationExecCommand)
	} else if this.execCommand, err = decodeStrings(v); err != nil {
		return failf("cannot decode annotation %s: %w", KubernetesAnnotationExecCommand, err)
	} else if len(this.execCommand) == 0 || len(this.execCommand[0]) == 0 {
		return failf("illegal annotation value for %s", KubernetesAnnotationExecCommand)
	}
	if v := annotations[KubernetesAnnotationSftpCommand]; v == "" {
		this.sftpCommand = nil
	} else if this.sftpCommand, err = decodeStrings(v); err != nil {
		return failf("cannot decode annotation %s: %w", KubernetesAnnotationSftpCommand, err)
	} else if len(this.sftpCommand) == 0 || len(this.sftpCommand[0]) == 0 {
		return failf("illegal annotation value for %s", KubernetesAnnotationSftpCommand)
	}

	this.user = annotations[KubernetesAnnotationUser]
	this.group = annotations[KubernetesAnnotationGroup]
	this.directory = annotations[KubernetesAnnotationDirectory]
	this.portForwardingAllowed = annotations[KubernetesAnnotationPortForwardingAllowed] == "true"
	for _, container := range pod.Spec.Containers {
		if container.Name != "bifroest" {
			continue
		}
		expectedUser := this.user
		if expectedUser == "" && container.SecurityContext != nil && container.SecurityContext.RunAsUser != nil && *container.SecurityContext.RunAsUser == 0 && pod.Spec.OS != nil && pod.Spec.OS.Name == v1.Linux {
			expectedUser = "0"
		}
		found := false
		for _, env := range container.Env {
			if env.Name != imp.EnvVarReverseTCPUser {
				continue
			}
			if found || env.ValueFrom != nil || env.Value != expectedUser {
				return failf("target user annotation does not match pinned IMP user")
			}
			found = true
		}
	}

	return nil
}
