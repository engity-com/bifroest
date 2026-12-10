//go:build unix

package authorization

import (
	"time"

	log "github.com/echocat/slf4g"

	"github.com/engity-com/bifroest/internal/pamprofile"
)

func (this *LocalAuthorizer) inspectPamProfile() error {
	if this.pamProfileCheck != nil {
		return this.pamProfileCheck(this.conf.PamService)
	}
	return pamprofile.Check(this.conf.PamService)
}

func (this *LocalAuthorizer) pamLogger(req Request) log.Logger {
	if this.Logger != nil {
		return this.Logger
	}
	if req != nil {
		return req.Connection().Logger()
	}
	return log.GetLogger("authorization.local")
}

func (this *LocalAuthorizer) warnPamProfile() {
	if !localPamAuthenticationAvailable || this.conf.PamService == "" {
		return
	}
	if err := this.inspectPamProfile(); err != nil {
		this.pamLogger(nil).With("flow", this.flow).With("pamService", this.conf.PamService).
			WithError(err).Warn("configured PAM profile is not available in standard locations; system PAM policy determines login behavior")
	}
}

// Diagnose native PAM failures only, without changing PAM's result. The atomic
// gate bounds both filesystem work and logging, even for concurrent denials.
// Successful transactions never inspect the profile or touch this gate.
func (this *LocalAuthorizer) diagnosePamFailure(req Request, phase string, code int, pamErr error) {
	now := time.Now().UnixNano()
	next := this.pamProfileNextCheck.Load()
	if now < next || !this.pamProfileNextCheck.CompareAndSwap(next, now+int64(time.Minute)) {
		return
	}
	if err := this.inspectPamProfile(); err != nil {
		logger := this.pamLogger(req).With("flow", this.flow).With("pamService", this.conf.PamService).
			With("pamPhase", phase).With("pamError", pamErr).WithError(err)
		if code >= 0 {
			logger = logger.With("pamCode", code)
		}
		logger.Error("PAM transaction failed; configured profile is not available in standard locations")
	}
}
