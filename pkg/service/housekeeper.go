package service

import (
	"context"
	goerrors "errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	log "github.com/echocat/slf4g"
	"github.com/engity-com/bifroest/pkg/uuidtext"
	"github.com/google/uuid"

	"github.com/engity-com/bifroest/pkg/audit"
	"github.com/engity-com/bifroest/pkg/authorization"
	"github.com/engity-com/bifroest/pkg/common"
	"github.com/engity-com/bifroest/pkg/configuration"
	"github.com/engity-com/bifroest/pkg/environment"
	"github.com/engity-com/bifroest/pkg/errors"
	"github.com/engity-com/bifroest/pkg/imp"
	"github.com/engity-com/bifroest/pkg/session"
)

type houseKeeper struct {
	service            *service
	closed             atomic.Bool
	contextCancel      context.CancelFunc
	done               chan struct{}
	wake               chan struct{}
	runMutex           sync.Mutex
	orphanedFlows      map[configuration.FlowName]struct{}
	monitoringProblems map[configuration.FlowName]int
	tlsRuntime         atomic.Pointer[housekeepingTLSRuntime]
}

func (this *houseKeeper) init(service *service) error {
	success := false
	if this.service == nil {
		this.prepare(service)
	}
	var ctx context.Context
	ctx, this.contextCancel = context.WithCancel(context.Background())
	defer common.DoIfFalse(&success, this.contextCancel)

	var nextRunIn time.Duration
	if initialDelay := this.service.Configuration.HouseKeeping.InitialDelay; initialDelay.IsZero() {
		var err error
		if nextRunIn, err = this.checkedRun(ctx); err != nil {
			return errors.Newf(errors.System, "initial house keeping run failed: %w", err)
		}
	} else {
		nextRunIn = initialDelay.Native()
	}

	this.done = make(chan struct{})
	go func() {
		defer close(this.done)
		this.loop(ctx, nextRunIn)
	}()

	success = true

	return nil
}

func (this *houseKeeper) prepare(svc *service) {
	this.service = svc
	this.wake = make(chan struct{}, 1)
}

func (this *houseKeeper) loop(ctx context.Context, firstIn time.Duration) {
	t := time.NewTimer(firstIn)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			n, _ := this.checkedRun(ctx)
			t.Reset(n)
		case <-this.wake:
			t.Stop()
			n, _ := this.checkedRun(ctx)
			t.Reset(n)
		}
	}
}

func (this *houseKeeper) requestRun() {
	select {
	case this.wake <- struct{}{}:
	default:
	}
}

func (this *houseKeeper) knownFlow(flow configuration.FlowName) bool {
	if this.service.resources != nil {
		return this.service.runtime.knownFlow(flow)
	}
	_, known := this.service.knownFlows[flow]
	return known
}

func (this *houseKeeper) checkedRun(ctx context.Context) (nextRunIn time.Duration, rErr error) {
	this.runMutex.Lock()
	defer this.runMutex.Unlock()
	l := this.logger()
	started := time.Now()
	if this.service.monitoring != nil {
		this.monitoringProblems = make(map[configuration.FlowName]int)
	}
	defer func() {
		nextRunIn = this.service.Configuration.HouseKeeping.Every.Native()
		this.service.monitoring.cleanup("", "housekeeping", rErr)
		this.service.monitoring.cleanupSnapshot(this.monitoringProblems)
		this.monitoringProblems = nil
		ld := l.
			With("duration", time.Since(started).Truncate(time.Microsecond)).
			With("nextRunIn", nextRunIn)
		if rErr != nil {
			ld.WithError(rErr).Error("housekeeping run failed")
		} else {
			ld.Info("housekeeping run done")
		}
	}()

	defer func() {
		if v := recover(); v != nil {
			if err, ok := v.(error); ok {
				rErr = err
			} else {
				rErr = fmt.Errorf("panic while housekeeping occurred: %v", v)
			}
		}
	}()

	l.Debug("housekeeping run started")

	return 0, this.runUnlocked(l, ctx)
}

func (this *houseKeeper) run(logger log.Logger, ctx context.Context) error {
	this.runMutex.Lock()
	defer this.runMutex.Unlock()
	return this.runUnlocked(logger, ctx)
}

func (this *houseKeeper) runUnlocked(logger log.Logger, ctx context.Context) error {
	this.orphanedFlows = make(map[configuration.FlowName]struct{})
	defer func() { this.orphanedFlows = nil }()
	inspectionErr := this.inspectSessions(logger, ctx)
	if err := ctx.Err(); err != nil {
		return goerrors.Join(inspectionErr, err)
	}
	result := inspectionErr
	if inspectionErr == nil {
		result = goerrors.Join(result, this.cleanup(logger, ctx))
		if err := ctx.Err(); err != nil {
			return goerrors.Join(result, err)
		}
	}
	recordingErr := this.cleanupRecordings(logger, ctx, time.Now().UTC())
	return goerrors.Join(result, recordingErr, this.renewTLS(ctx))
}

func (this *houseKeeper) cleanupRecordings(logger log.Logger, ctx context.Context, now time.Time) error {
	var result error
	for index := range this.service.Configuration.Auditlogs {
		if err := ctx.Err(); err != nil {
			return goerrors.Join(result, err)
		}
		auditlog := &this.service.Configuration.Auditlogs[index]
		if !auditlog.Recording.Enabled || this.service.auditlogDisabled(auditlog.Name) {
			continue
		}
		repository := this.service.recordingRepositories[auditlog.Name]
		if repository == nil {
			failure := errors.System.Newf("no Recording repository configured for auditlog %q", auditlog.Name)
			result = goerrors.Join(result, this.service.handleRecordingFailure(auditlog.Name, "Recording retention", failure))
			continue
		}
		var cutoff time.Time
		if !auditlog.Recording.RetainFor.IsZero() {
			cutoff = now.Add(-auditlog.Recording.RetainFor.Native())
		}
		candidates, err := repository.retentionCandidates(ctx, cutoff)
		if err != nil {
			if ctx.Err() != nil {
				return goerrors.Join(result, ctx.Err())
			}
			failure := errors.System.Newf("cannot inspect Recording retention of auditlog %q: %w", auditlog.Name, err)
			result = goerrors.Join(result, this.service.handleRecordingFailure(auditlog.Name, "Recording retention", failure))
			continue
		}
		for _, candidate := range candidates {
			if err := ctx.Err(); err != nil {
				return goerrors.Join(result, err)
			}
			var actionErr, auditErr error
			_, actionErr, auditErr = this.auditRecordingDeletion(ctx, auditlog.Name, candidate, func() (bool, sessionRecordingRetentionCandidate, error) {
				return repository.deleteRetentionCandidate(ctx, candidate, cutoff)
			}, func(completed sessionRecordingRetentionCandidate) error {
				return repository.completeRetentionCandidate(ctx, completed, cutoff)
			})
			if err := goerrors.Join(actionErr, auditErr); err != nil {
				if ctx.Err() != nil {
					return goerrors.Join(result, err, ctx.Err())
				}
				if policyErr := this.service.handleRecordingFailure(auditlog.Name, "Recording retention", err); policyErr != nil {
					logger.WithError(policyErr).With("auditlog", auditlog.Name).With("recordingId", candidate.recordingId).Warn("cannot delete retained session Recording; preserving remaining local state")
				}
				if this.service.auditlogDisabled(auditlog.Name) {
					break
				}
			}
		}
	}
	return result
}

func (this *houseKeeper) auditRecordingDeletion(ctx context.Context, auditlog configuration.AuditlogName, candidate sessionRecordingRetentionCandidate, perform func() (bool, sessionRecordingRetentionCandidate, error), complete func(sessionRecordingRetentionCandidate) error) (changed bool, actionErr, auditErr error) {
	defer func() {
		if this.service.monitoring != nil {
			this.service.monitoring.cleanupLabels([]string{"", "", auditlog.String(), ""}, "recording_retention", goerrors.Join(actionErr, auditErr))
		}
	}()
	recorder := this.service.auditRecorders[auditlog]
	if recorder == nil {
		return false, nil, errors.System.Newf("no audit recorder configured for auditlog %q", auditlog)
	}
	if candidate.receipt.CompletionPending {
		event := recordingRetentionCompletionEvent(candidate)
		if auditErr = recorder.Record(ctx, event); auditErr == nil {
			if !this.service.auditlogDisabled(auditlog) {
				actionErr = complete(candidate)
			}
		}
		return
	}
	startedAt := time.Now()
	event := audit.Event{
		Name:        audit.EventNameHousekeepingRecordingDeleteStarted,
		Domain:      audit.EventDomainHousekeeping,
		OperationId: candidate.receipt.AuditOperationId,
		RecordingId: candidate.recordingId.String(),
		Reason:      audit.EventReasonRetentionElapsed,
	}
	if err := recorder.Record(ctx, event); err != nil {
		return false, nil, err
	}
	if this.service.auditlogDisabled(auditlog) {
		return false, nil, nil
	}
	var completed sessionRecordingRetentionCandidate
	changed, completed, actionErr = perform()
	event.Name = audit.EventNameHousekeepingRecordingDeleteCompleted
	completionPending := completed.receipt.CompletionPending && completed.receipt.AuditOperationId == candidate.receipt.AuditOperationId
	if completionPending && actionErr != nil {
		// The completion rename is visible but was not durably synced. A later
		// scan resolves whether the old or new marker survived before auditing.
		return
	}
	if completionPending {
		event = recordingRetentionCompletionEvent(completed)
	} else if actionErr != nil {
		event.DurationMillis = common.P(time.Since(startedAt).Milliseconds())
		event.Outcome = audit.EventOutcomeFailure
		event.ErrorCategory = auditErrorCategory(actionErr)
	} else {
		actionErr = errors.System.Newf("Recording retention completion was not persisted")
		event.DurationMillis = common.P(time.Since(startedAt).Milliseconds())
		event.Outcome = audit.EventOutcomeFailure
		event.ErrorCategory = auditErrorCategory(actionErr)
	}
	auditErr = recorder.Record(ctx, event)
	if completionPending && auditErr == nil && !this.service.auditlogDisabled(auditlog) {
		actionErr = goerrors.Join(actionErr, complete(completed))
	}
	return
}

func recordingRetentionCompletionEvent(candidate sessionRecordingRetentionCandidate) audit.Event {
	// The durable completion marker contains no mutable metadata, so retries emit
	// an equivalent event without consuming additional spool quota.
	return audit.Event{
		Name:           audit.EventNameHousekeepingRecordingDeleteCompleted,
		Domain:         audit.EventDomainHousekeeping,
		OperationId:    candidate.receipt.AuditOperationId,
		RecordingId:    candidate.recordingId.String(),
		Reason:         audit.EventReasonRetentionElapsed,
		Outcome:        audit.EventOutcomeSuccess,
		DurationMillis: common.P(int64(0)),
	}
}

func (this *houseKeeper) inspectSessions(logger log.Logger, ctx context.Context) error {
	return this.service.sessions.FindAll(ctx, this.inspectSession, &session.FindOpts{
		AutoCleanUpAllowed: common.P(this.service.Configuration.HouseKeeping.AutoRepair && this.sessionAutoRepairAllowed()),
		AutoCleanUpAllowedFor: func(_ context.Context, flow configuration.FlowName, _ session.Id) bool {
			return this.knownFlow(flow)
		},
		Logger: logger,
		DiagnosticConsumer: func(_ context.Context, diagnostic session.FindDiagnostic) error {
			this.monitoringProblem(diagnostic.Flow)
			if !this.knownFlow(diagnostic.Flow) {
				this.rememberOrphanedFlow(diagnostic.Flow)
			}
			logger.
				With("flow", diagnostic.Flow).
				With("sessionId", diagnostic.Id).
				With("path", diagnostic.Path).
				WithError(diagnostic.Err).
				Warn("cannot inspect corrupt session entry; preserving it and continuing")
			return nil
		},
	})
}

func (this *houseKeeper) inspectSession(ctx context.Context, sess session.Session) (bool, error) {
	if this.service.resources == nil {
		return this.inspectOwnedSession(ctx, sess)
	}
	owner, current, release, err := this.service.retainSessionAction(ctx, sess)
	if err != nil {
		if ctx.Err() != nil {
			return false, ctx.Err()
		}
		if !this.knownFlow(sess.Flow()) {
			this.monitoringProblem(sess.Flow())
			return this.inspectOrphanedSession(ctx, sess)
		}
		if goerrors.Is(err, session.ErrNoSuchSession) && this.service.runtime.persistence != nil {
			if err = this.disposeDetachedEnvironment(ctx, sess); err == nil {
				return true, nil
			}
		}
		this.monitoringProblem(sess.Flow())
		this.logger().With("session", sess).WithError(err).Warn("cannot resolve session runtime owner; preserving session")
		return true, nil
	}
	defer release()
	inspector := &houseKeeper{service: owner, orphanedFlows: this.orphanedFlows, monitoringProblems: this.monitoringProblems}
	return inspector.inspectOwnedSession(ctx, current)
}

// After restart a provider may prove ownership of one resource without
// acquiring the session, its credentials or any right to resume access.
func (this *houseKeeper) disposeDetachedEnvironment(ctx context.Context, sess session.Session) error {
	provider, ok := sess.(session.RuntimeOwnershipSession)
	if !ok {
		return session.ErrRuntimeOwnershipUnavailable
	}
	owner, err := provider.RuntimeOwnership(ctx)
	if err != nil {
		return err
	}
	selection, release, err := this.service.runtime.selectCurrent()
	if err != nil {
		return err
	}
	defer release()
	flow := selection.generation.ownership.Flows[sess.Flow()]
	if owner == nil || owner.Incarnation != flow.Incarnation || owner.Owner == flow.Owner || this.service.runtime.sessionOwner(sess) != nil {
		return session.ErrRuntimeOwnershipUnavailable
	}
	view, err := this.service.resources.generationService(selection.generation)
	if err != nil {
		return err
	}
	resolver, ok := view.environments.(interface {
		SupportsDetachedCleanup(configuration.FlowName) bool
	})
	if !ok || !resolver.SupportsDetachedCleanup(sess.Flow()) {
		return session.ErrRuntimeOwnershipUnavailable
	}
	if expired, err := session.IsExpired(ctx, sess); err != nil || !expired {
		return err
	}
	if raw, err := sess.EnvironmentToken(ctx); err != nil || len(raw) == 0 {
		return err
	}
	_, actionErr, auditErr := view.houseKeeper.auditSessionAction(ctx, sess, audit.EventNameHousekeepingSessionDisposeStarted, audit.EventNameHousekeepingSessionDisposeCompleted, audit.EventReasonExpired, func() (bool, error) {
		return view.houseKeeper.disposeEnvironment(ctx, this.logger(), sess, nil)
	})
	return goerrors.Join(actionErr, auditErr)
}

func (this *houseKeeper) inspectOrphanedSession(ctx context.Context, sess session.Session) (bool, error) {
	this.monitoringProblem(sess.Flow())
	this.rememberOrphanedFlow(sess.Flow())
	this.logger().With("session", sess).Warn("session belongs to a missing flow; preserving it for operator recovery")
	if this.hasEnabledAuditlog() {
		err := this.recordOrphanedSessionAudit(ctx, audit.Event{
			Name:   audit.EventNameHousekeepingOrphanedSessionCleanupSkipped,
			Domain: audit.EventDomainHousekeeping, Outcome: audit.EventOutcomeDenied,
			Flow: sess.Flow().String(), SessionId: sess.Id().String(), Reason: audit.EventReasonMissingFlow,
		})
		if err != nil {
			this.service.monitoring.cleanup(sess.Flow(), "session_inspection", err)
			this.logger().With("session", sess).WithError(err).Warn("cannot audit preserved orphaned session")
		}
	}
	return true, nil
}

func (this *houseKeeper) inspectOwnedSession(ctx context.Context, sess session.Session) (bool, error) {
	logger := this.logger().With("session", sess)
	started := time.Now()

	reportAndContinue := func(err error) (bool, error) {
		this.monitoringProblem(sess.Flow())
		this.service.monitoring.cleanup(sess.Flow(), "session_inspection", err)
		logger.WithError(err).
			With("duration", time.Since(started).Truncate(time.Microsecond)).
			Warn("cannot inspect session; skipping...")
		return true, nil
	}

	logger.Debug("inspecting session...")
	if _, flowExists := this.service.knownFlows[sess.Flow()]; !flowExists {
		return this.inspectOrphanedSession(ctx, sess)
	}
	revoked := this.service.runtime != nil && this.service.runtime.sessionRevoked(sess)
	if revoked {
		this.service.oidcRefresh.stop(sess)
		_ = this.service.sessionConnections.revoke(sess.Flow(), sess.Id())
	}
	if verifier, ok := this.service.environments.(interface {
		SessionEnvironmentMatches(context.Context, session.Session) (bool, error)
	}); ok {
		matches, err := verifier.SessionEnvironmentMatches(ctx, sess)
		if err != nil {
			return reportAndContinue(err)
		}
		if !matches {
			this.monitoringProblem(sess.Flow())
			logger.Warn("session environment token does not match the configured environment; preserving session for operator inspection")
			return true, nil
		}
	}

	if shouldBeDeleted, err := session.IsExpiredWithThreshold(this.service.Configuration.HouseKeeping.KeepExpiredFor.Native())(ctx, sess); err != nil {
		return reportAndContinue(err)
	} else if shouldBeDeleted {
		_, disposeErr, disposeAuditErr := this.auditSessionAction(ctx, sess, audit.EventNameHousekeepingSessionDisposeStarted, audit.EventNameHousekeepingSessionDisposeCompleted, audit.EventReasonRetentionElapsed, func() (bool, error) {
			return this.dispose(ctx, logger, sess, true, nil)
		})
		if err := goerrors.Join(disposeErr, disposeAuditErr); err != nil {
			return reportAndContinue(err)
		}
		this.service.oidcRefresh.stop(sess)
		pending, err := sess.EnvironmentToken(ctx)
		if err != nil {
			return reportAndContinue(err)
		}
		if len(pending) != 0 {
			this.monitoringProblem(sess.Flow())
			logger.Debug("preserving session with pending environment cleanup")
			return true, nil
		}
		_, deleteErr, deleteAuditErr := this.auditSessionAction(ctx, sess, audit.EventNameHousekeepingSessionDeleteStarted, audit.EventNameHousekeepingSessionDeleteCompleted, audit.EventReasonRetentionElapsed, func() (bool, error) {
			if err := this.service.sessions.Delete(ctx, sess); err != nil {
				return false, err
			}
			// The session has been removed durably, even if recording the audit
			// completion below fails. Its in-memory revocation state can go too.
			this.service.oidcRefresh.stop(sess)
			this.service.sessionConnections.finalSessionDeleted(sess.Flow(), sess.Id())
			this.service.oidcRefresh.finalSessionDeleted(sess.Flow(), sess.Id())
			if this.service.web != nil {
				this.service.web.removeAuthenticationExpiry(sessionConnectionKey{flow: sess.Flow(), id: sess.Id()})
			}
			return true, nil
		})
		if err := goerrors.Join(deleteErr, deleteAuditErr); err != nil {
			return reportAndContinue(err)
		}
		logger.Info("session reached maximum age to be kept after being expired and was therefore deleted")

	} else if revoked {
		reason := audit.EventReasonSessionRevoked
		if this.service.runtime.sessionFlowRemoved(sessionConnectionKey{flow: sess.Flow(), id: sess.Id()}) {
			reason = audit.EventReasonMissingFlow
		}
		_, actionErr, auditErr := this.auditSessionAction(ctx, sess, audit.EventNameHousekeepingSessionDisposeStarted, audit.EventNameHousekeepingSessionDisposeCompleted, reason, func() (bool, error) {
			return this.dispose(ctx, logger, sess, false, nil)
		})
		if err := goerrors.Join(actionErr, auditErr); err != nil {
			return reportAndContinue(err)
		}
	} else if expired, err := session.IsExpired(ctx, sess); err != nil {
		return reportAndContinue(err)
	} else if expired {
		disposed, actionErr, auditErr := this.auditSessionAction(ctx, sess, audit.EventNameHousekeepingSessionDisposeStarted, audit.EventNameHousekeepingSessionDisposeCompleted, audit.EventReasonExpired, func() (bool, error) {
			return this.dispose(ctx, logger, sess, false, nil)
		})
		if err := goerrors.Join(actionErr, auditErr); err != nil {
			return reportAndContinue(err)
		}
		this.service.oidcRefresh.stop(sess)
		if disposed {
			logger.Info("session is expired and was therefore disposed")
		} else {
			logger.Trace("session is expired and was therefore disposed; but nothing relevant happen while disposing all components")
		}
	} else if checker, ok := this.service.environments.(environment.ImpProtocolCompatibilityChecker); ok {
		compatible, found, revision, identity, err := checker.ImpProtocolCompatibility(ctx, sess)
		if err != nil {
			return reportAndContinue(err)
		}
		if found && !compatible {
			_, actionErr, auditErr := this.auditSessionAction(ctx, sess, audit.EventNameHousekeepingSessionDisposeStarted, audit.EventNameHousekeepingSessionDisposeCompleted, audit.EventReasonSessionIncompatible, func() (bool, error) {
				return this.dispose(ctx, logger, sess, false, &identity)
			})
			if err := goerrors.Join(actionErr, auditErr); err != nil {
				return reportAndContinue(err)
			}
			this.service.oidcRefresh.stop(sess)
			logger.With("impProtocolRevision", revision).
				With("expectedImpProtocolRevision", imp.ProtocolRevision).
				Warn("Session was disposed due to incompatible IMP protocol metadata")
		}
	}

	if logger.IsDebugEnabled() {
		logger.
			With("duration", time.Since(started).Truncate(time.Microsecond)).
			Debug("inspecting session... DONE!")
	}

	return true, nil
}

func (this *houseKeeper) auditSessionAction(ctx context.Context, sess session.Session, startedEventName, completedEventName audit.EventName, reason audit.EventReason, perform func() (bool, error)) (changed bool, actionErr, auditErr error) {
	defer func() {
		if completedEventName == audit.EventNameHousekeepingSessionDeleteCompleted {
			this.service.monitoring.cleanup(sess.Flow(), "session_delete", goerrors.Join(actionErr, auditErr))
		}
	}()
	record := func(event audit.Event) error {
		return this.service.recordFlowAudit(ctx, sess.Flow(), event)
	}
	operationId, err := uuid.NewRandom()
	if err != nil {
		return false, nil, errors.Newf(errors.System, "cannot generate housekeeping audit operation ID: %w", err)
	}
	startedAt := time.Now()
	event := audit.Event{
		Name:        startedEventName,
		Domain:      audit.EventDomainHousekeeping,
		Flow:        sess.Flow().String(),
		SessionId:   sess.Id().String(),
		OperationId: uuidtext.Format(operationId),
		Reason:      reason,
	}
	if err := record(event); err != nil {
		return false, nil, err
	}

	changed, actionErr = perform()
	event.Name = completedEventName
	event.DurationMillis = common.P(time.Since(startedAt).Milliseconds())
	if actionErr != nil {
		event.Outcome = audit.EventOutcomeFailure
		event.ErrorCategory = auditErrorCategory(actionErr)
	} else {
		event.Outcome = audit.EventOutcomeSuccess
	}
	auditErr = record(event)
	return
}

func (this *houseKeeper) hasEnabledAuditlog() bool {
	for _, auditlog := range this.service.Configuration.Auditlogs {
		if !this.service.auditlogDisabled(auditlog.Name) {
			return true
		}
	}
	return false
}

func (this *houseKeeper) recordOrphanedSessionAudit(ctx context.Context, event audit.Event) error {
	var result error
	for _, auditlog := range this.service.Configuration.Auditlogs {
		if this.service.auditlogDisabled(auditlog.Name) {
			continue
		}
		recorder := this.service.auditRecorders[auditlog.Name]
		if recorder == nil {
			result = goerrors.Join(result, errors.System.Newf("no audit recorder configured for enabled auditlog %q", auditlog.Name))
			continue
		}
		if err := recorder.Record(ctx, event); err != nil {
			result = goerrors.Join(result, errors.System.Newf("cannot record orphaned-session audit event %q to auditlog %q: %w", event.Name, auditlog.Name, err))
		}
	}
	return result
}

func (this *houseKeeper) sessionAutoRepairAllowed() bool {
	if this.service.runtime != nil && this.service.runtime.persistence != nil {
		return false // Unknown ownership is evidence, never permission to erase.
	}
	// After a reload, a corrupt/missing entry cannot safely be assigned to the
	// newest provider or removed behind the ownership registry's back.
	if this.service.resources != nil && this.service.runtime.reloaded() {
		return false
	}
	for _, auditlog := range this.service.Configuration.Auditlogs {
		if !this.service.auditlogDisabled(auditlog.Name) {
			return false
		}
	}
	return true
}

// dispose will dispose a given session.Session but NOT delete it.
func (this *houseKeeper) dispose(ctx context.Context, logger log.Logger, sess session.Session, retentionElapsed bool, expected *environment.ResourceIdentity) (bool, error) {
	return this.disposeWith(ctx, logger, sess, retentionElapsed, expected, nil)
}

func (this *houseKeeper) disposeWith(ctx context.Context, logger log.Logger, sess session.Session, _ bool, expected *environment.ResourceIdentity, onSessionDisposed func()) (_ bool, rErr error) {
	defer func() { this.service.monitoring.cleanup(sess.Flow(), "session_dispose", rErr) }()
	fail := func(err error) (bool, error) {
		return false, errors.Newf(errors.System, "cannot dispose session %v: %w", sess, err)
	}

	var sessionDisposed bool
	var err error
	if coordinator, ok := this.service.environments.(interface {
		DisposeSession(context.Context, session.Session) (bool, error)
	}); ok {
		sessionDisposed, err = coordinator.DisposeSession(ctx, sess)
	} else {
		sessionDisposed, err = sess.Dispose(ctx)
	}
	if err != nil {
		return fail(err)
	}
	if onSessionDisposed != nil {
		onSessionDisposed()
	}
	environmentDisposed, err := this.disposeEnvironment(ctx, logger, sess, expected)
	if err != nil {
		return fail(err)
	}
	authorizationDisposed, err := this.disposeAuthorization(ctx, logger, sess)
	if err != nil {
		return fail(err)
	}

	return environmentDisposed || authorizationDisposed || sessionDisposed, nil
}

func (this *houseKeeper) disposeEnvironment(ctx context.Context, logger log.Logger, sess session.Session, expected *environment.ResourceIdentity) (_ bool, rErr error) {
	fail := func(err error) (bool, error) {
		return false, errors.Newf(errors.System, "cannot dispose environment: %w", err)
	}

	env, err := this.service.environments.FindBySession(ctx, sess, &environment.FindOpts{
		ForDisposal:        true,
		AutoCleanUpAllowed: common.P(true),
		ExpectedResource:   expected,
		Logger:             logger,
	})
	if errors.Is(err, environment.ErrNoSuchEnvironment) {
		// Ok, treat it as already disposed.
		return false, nil
	}
	if err != nil {
		return fail(err)
	}
	defer common.KeepCloseError(&rErr, env)

	disposed, err := env.Dispose(ctx)
	if err != nil {
		return fail(err)
	}

	return disposed, nil
}
func (this *houseKeeper) disposeAuthorization(ctx context.Context, logger log.Logger, sess session.Session) (bool, error) {
	fail := func(err error) (bool, error) {
		logger.WithError(err).Warn("cannot dispose authorization of session")
		return false, errors.Newf(errors.System, "cannot dispose authorization of session: %w", err)
	}
	for _, flow := range this.service.Configuration.Flows {
		if flow.Name == sess.Flow() {
			if configuration.OidcSettings(flow.Authorization.V) != nil {
				token, err := sess.AuthorizationToken(ctx)
				if err != nil {
					return fail(err)
				}
				if len(token) == 0 {
					return false, nil
				}
				if err := sess.SetAuthorizationToken(ctx, nil); err != nil {
					return fail(err)
				}
				logger.Info("removed local OIDC authorization token from disposed session")
				return true, nil
			}
			break
		}
	}
	auth, err := this.service.authorizer.RestoreFromSession(ctx, sess, &authorization.RestoreOpts{
		AutoCleanUpAllowed: common.P(false),
		Logger:             logger,
	})
	if errors.Is(err, authorization.ErrNoSuchAuthorization) {
		// Ok, treat it as already disposed.
		return false, nil
	}
	if errors.Is(err, authorization.ErrUnusableAuthorizationToken) {
		if err := sess.SetAuthorizationToken(ctx, nil); err != nil {
			return fail(err)
		}
		logger.WithError(err).Info("removed permanently unusable authorization token from session")
		return true, nil
	}
	if err != nil {
		return fail(err)
	}

	disposed, err := auth.Dispose(ctx)
	if err != nil {
		return fail(err)
	}

	return disposed, nil
}

func (this *houseKeeper) cleanup(logger log.Logger, ctx context.Context) error {
	if this.service.runtime != nil && this.service.runtime.persistence != nil {
		// Global provider scans can delete resources solely by flow labels,
		// missing session IDs or terminal pod state. Those are not ownership
		// proofs, even when a new definition points at the same backend.
		// Destruction remains in inspectOwnedSession with its retained owner.
		logger.Debug("skipping unscoped orphan cleanup without runtime ownership proof")
		return nil
	}
	if this.service.resources != nil {
		views, release := this.service.resources.retainedViews()
		defer release()
		var result error
		for _, svc := range views {
			err := svc.environments.Cleanup(ctx, &environment.CleanupOpts{
				FlowOfNamePredicate: this.doesFlowExists, SessionExists: this.doesSessionExist(logger), Logger: logger,
			})
			result = goerrors.Join(result, err)
			if ctx.Err() != nil {
				break
			}
		}
		this.service.monitoring.cleanup("", "orphan_cleanup", result)
		return result
	}
	err := this.service.environments.Cleanup(ctx, &environment.CleanupOpts{
		FlowOfNamePredicate: this.doesFlowExists,
		SessionExists:       this.doesSessionExist(logger),
		Logger:              logger,
	})
	this.service.monitoring.cleanup("", "orphan_cleanup", err)
	return err
}

func (this *houseKeeper) monitoringProblem(flow configuration.FlowName) {
	if this.monitoringProblems == nil {
		return
	}
	if !this.knownFlow(flow) {
		flow = ""
	}
	this.monitoringProblems[flow]++
}

func (this *houseKeeper) doesFlowExists(name configuration.FlowName) (bool, error) {
	ok := this.knownFlow(name)
	if !ok {
		_, ok = this.orphanedFlows[name]
	}
	return ok, nil
}

func (this *houseKeeper) rememberOrphanedFlow(flow configuration.FlowName) {
	if this.orphanedFlows == nil {
		this.orphanedFlows = make(map[configuration.FlowName]struct{})
	}
	this.orphanedFlows[flow] = struct{}{}
}

func (this *houseKeeper) doesSessionExist(logger log.Logger) func(ctx context.Context, flow configuration.FlowName, sessionId session.Id) (bool, error) {
	return func(ctx context.Context, flow configuration.FlowName, sessionId session.Id) (bool, error) {
		_, err := this.service.sessions.FindBy(ctx, flow, sessionId, &session.FindOpts{
			AutoCleanUpAllowed: common.P(this.service.Configuration.HouseKeeping.AutoRepair && this.sessionAutoRepairAllowed()),
			Logger:             logger,
		})
		if errors.Is(err, session.ErrNoSuchSession) {
			return false, nil
		} else if err != nil {
			return false, err
		}
		return true, nil
	}
}

func (this *houseKeeper) Close() error {
	if !this.closed.CompareAndSwap(false, true) {
		return nil
	}
	if this.contextCancel != nil {
		this.contextCancel()
	}
	if this.done != nil {
		<-this.done
	}
	return nil
}

func (this *houseKeeper) logger() log.Logger {
	if v := this.service.Logger; v != nil {
		return v
	}
	return log.GetLogger("housekeeping")
}
