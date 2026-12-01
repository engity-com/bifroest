package service

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/engity-com/bifroest/pkg/authorization"
)

type authenticationExpiries struct {
	mutex   sync.Mutex
	entries map[sessionConnectionKey]*authenticationExpiry
}

type authenticationExpiry struct {
	timer        *time.Timer
	stopShutdown func() bool
}

func (this *webService) removeAuthenticationExpiry(key sessionConnectionKey) {
	state := &this.authenticationExpiries
	state.mutex.Lock()
	defer state.mutex.Unlock()
	if entry := state.entries[key]; entry != nil {
		entry.timer.Stop()
		entry.stopShutdown()
		delete(state.entries, key)
	}
}

// SAML has an absolute authentication bound, not an OAuth refresh worker.
// The process owns the bounded timers, including across configuration reloads.
func (this *service) registerAuthenticationExpiry(auth authorization.Authorization) error {
	provider, bounded := auth.(authorization.AuthenticationExpiryProvider)
	if !bounded {
		return nil
	}
	if this.web == nil || auth.FindSession() == nil || !time.Now().Before(provider.AuthenticationExpiresAt()) {
		return fmt.Errorf("authentication expired")
	}
	state := &this.web.authenticationExpiries
	key := sessionConnectionKey{flow: auth.Flow(), id: auth.FindSession().Id()}
	state.mutex.Lock()
	defer state.mutex.Unlock()
	if state.entries == nil {
		state.entries = make(map[sessionConnectionKey]*authenticationExpiry)
	}
	if state.entries[key] != nil {
		return nil // Never move an existing authentication deadline forward.
	}
	if len(state.entries) >= 4096 || this.web.ctx.Err() != nil {
		return fmt.Errorf("authentication lifetime capacity unavailable")
	}
	owner := this
	stopShutdown := func() bool { return false }
	entry := &authenticationExpiry{}
	entry.timer = time.AfterFunc(time.Until(provider.AuthenticationExpiresAt()), func() {
		state.mutex.Lock()
		if state.entries[key] != entry {
			state.mutex.Unlock()
			return
		}
		delete(state.entries, key)
		stopShutdown()
		state.mutex.Unlock()
		if owner.web.ctx.Err() == nil {
			if err := owner.sessionConnections.revoke(key.flow, key.id); err != nil {
				owner.logger().WithError(err).Error("cannot revoke expired authentication")
			}
			owner.houseKeeper.requestRun()
		}
	})
	state.entries[key] = entry
	stopShutdown = context.AfterFunc(this.web.ctx, func() {
		state.mutex.Lock()
		delete(state.entries, key)
		entry.timer.Stop()
		state.mutex.Unlock()
	})
	entry.stopShutdown = stopShutdown
	return nil
}
