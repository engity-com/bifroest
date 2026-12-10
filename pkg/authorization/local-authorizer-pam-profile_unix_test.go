//go:build unix

package authorization

import (
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/echocat/slf4g/sdk/testlog"
	"github.com/stretchr/testify/require"

	"github.com/engity-com/bifroest/internal/pamprofile"
	"github.com/engity-com/bifroest/pkg/configuration"
)

type pamProfileTestLog struct {
	testing.TB
	messages []string
}

func (this *pamProfileTestLog) Log(args ...any) {
	this.messages = append(this.messages, fmt.Sprint(args...))
}

func (this *pamProfileTestLog) Logf(format string, args ...any) {
	this.messages = append(this.messages, fmt.Sprintf(format, args...))
}

func TestPamProfileWarningAndRuntimeErrorAreVisibleAndRateLimited(t *testing.T) {
	output := &pamProfileTestLog{TB: t}
	authorizer := &LocalAuthorizer{
		flow: "local", conf: &configuration.AuthorizationLocal{PamService: "missing-profile"},
		Logger: testlog.NewLogger(output, testlog.FailAtLevel(testlog.NeverFailLevel)),
	}
	missing := true
	checks := 0
	authorizer.pamProfileCheck = func(service string) error {
		checks++
		require.Equal(t, "missing-profile", service)
		if missing {
			return pamprofile.ErrUnavailable
		}
		return nil
	}
	authorizer.warnPamProfile()
	if localPamAuthenticationAvailable {
		require.Len(t, output.messages, 1)
		require.Contains(t, strings.ToUpper(output.messages[0]), "WARN")
		require.Contains(t, output.messages[0], "missing-profile")
	} else {
		require.Empty(t, output.messages)
	}
	output.messages = nil
	checks = 0
	authorizer.diagnosePamFailure(nil, "pam_authenticate", 7, fmt.Errorf("native denial"))
	require.Equal(t, 1, checks)
	require.Len(t, output.messages, 1)
	require.Contains(t, strings.ToUpper(output.messages[0]), "ERROR")
	require.Contains(t, output.messages[0], "missing-profile")
	require.Contains(t, output.messages[0], "pam_authenticate")
	require.Contains(t, output.messages[0], "pamCode=7")
	require.Contains(t, output.messages[0], "native denial")
	authorizer.diagnosePamFailure(nil, "pam_acct_mgmt", 7, fmt.Errorf("native denial"))
	require.Equal(t, 1, checks, "throttling must happen before filesystem discovery")
	require.Len(t, output.messages, 1)
	authorizer.pamProfileNextCheck.Store(time.Now().Add(-time.Minute).UnixNano())
	authorizer.diagnosePamFailure(nil, "pam_acct_mgmt", 7, fmt.Errorf("native denial"))
	require.Equal(t, 2, checks)
	require.Len(t, output.messages, 2, "diagnostics resume after the interval")
	missing = false
	authorizer.pamProfileNextCheck.Store(0)
	authorizer.diagnosePamFailure(nil, "pam_authenticate", 7, fmt.Errorf("native denial"))
	require.Equal(t, 3, checks)
	require.Len(t, output.messages, 2, "a discoverable profile is not a configuration error")
	missing = true
	authorizer.diagnosePamFailure(nil, "pam_authenticate", 7, fmt.Errorf("native denial"))
	require.Equal(t, 3, checks, "a successful diagnostic also consumes the interval")
}

func TestPamProfileStartupCheckDoesNotWarnForPresentOrDisabledPam(t *testing.T) {
	for _, service := range []string{"", "bifroest"} {
		output := &pamProfileTestLog{TB: t}
		authorizer := &LocalAuthorizer{
			conf:   &configuration.AuthorizationLocal{PamService: service},
			Logger: testlog.NewLogger(output),
			pamProfileCheck: func(string) error {
				if service == "" {
					t.Fatal("explicit non-PAM configuration must not inspect the host")
				}
				return nil
			},
		}
		authorizer.warnPamProfile()
		require.Empty(t, output.messages)
	}
}

func TestPamProfileDiagnosticsAreBoundedForConcurrentFailures(t *testing.T) {
	output := &pamProfileTestLog{TB: t}
	var checks atomic.Int64
	entered, release := make(chan struct{}), make(chan struct{})
	releaseCheck := sync.OnceFunc(func() { close(release) })
	t.Cleanup(releaseCheck)
	authorizer := &LocalAuthorizer{
		conf: &configuration.AuthorizationLocal{PamService: "bifroest"},
		pamProfileCheck: func(string) error {
			checks.Add(1)
			close(entered)
			<-release
			return pamprofile.ErrUnavailable
		},
		Logger: testlog.NewLogger(output, testlog.FailAtLevel(testlog.NeverFailLevel)),
	}
	var first sync.WaitGroup
	first.Go(func() { authorizer.diagnosePamFailure(nil, "pam_authenticate", 7, fmt.Errorf("native denial")) })
	<-entered
	var others sync.WaitGroup
	for range 32 {
		others.Go(func() { authorizer.diagnosePamFailure(nil, "pam_authenticate", 7, fmt.Errorf("native denial")) })
	}
	done := make(chan struct{})
	go func() { others.Wait(); close(done) }()
	select {
	case <-done: // Other attempts must not wait for the in-flight filesystem check.
	case <-time.After(time.Second):
		t.Fatal("concurrent PAM failures waited for profile discovery")
	}
	releaseCheck()
	first.Wait()
	require.EqualValues(t, 1, checks.Load())
	require.Len(t, output.messages, 1)
}
