//go:build linux

package protocol

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	log "github.com/echocat/slf4g"
	"github.com/shirou/gopsutil/v4/process"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"github.com/engity-com/bifroest/pkg/connection"
	"github.com/engity-com/bifroest/pkg/execution"
	"github.com/engity-com/bifroest/pkg/sys"
)

const boundedPidfdsHelper = "BIFROEST_BOUNDED_PIDFDS_HELPER"

func TestMain(m *testing.M) {
	// Keep the legacy fixture's reference epoch deterministic even when the
	// dependency reconstructs container boot time from wall clock and uptime.
	// Warm it before worker goroutines; do not alter production identity guards.
	process.EnableBootTimeCache(true)
	candidate, err := process.NewProcess(int32(os.Getpid()))
	if err == nil {
		_, err = candidate.CreateTime()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "cannot initialize legacy process test clock")
		os.Exit(1)
	}
	os.Exit(m.Run())
}

func mustGetProcessGroup(t *testing.T, pid int) int {
	t.Helper()
	pgid, err := syscall.Getpgid(pid)
	require.NoError(t, err)
	return pgid
}

func processIsGoneOrZombie(pid int) bool {
	err := syscall.Kill(pid, 0)
	if errors.Is(err, syscall.ESRCH) {
		return true
	}
	status, readErr := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	return readErr == nil && len(strings.Fields(string(status))) >= 3 && strings.Fields(string(status))[2] == "Z"
}

func TestKillProcessGroupUsingNonLeaderReachesSiblings(t *testing.T) {
	expectedEnv := "BIFROEST_TEST_EXECUTION=owned-" + strconv.Itoa(os.Getpid()) + "-" + strconv.FormatInt(time.Now().UnixNano(), 10)
	start := func(pgid int) *exec.Cmd {
		cmd := exec.Command("sleep", "30")
		cmd.Env = append(os.Environ(), expectedEnv)
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pgid: pgid}
		require.NoError(t, cmd.Start())
		t.Cleanup(func() {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		})
		return cmd
	}

	leader := start(0)
	target := start(leader.Process.Pid)
	sibling := start(leader.Process.Pid)
	require.Equal(t, leader.Process.Pid, mustGetProcessGroup(t, leader.Process.Pid))
	require.Equal(t, leader.Process.Pid, mustGetProcessGroup(t, target.Process.Pid))
	require.Equal(t, leader.Process.Pid, mustGetProcessGroup(t, sibling.Process.Pid))
	// Start establishes the process/group, not successful observation of its
	// environment through the process library. Require ownership readiness for
	// every fixture member before exercising kill; never relax the real guard.
	require.Eventually(t, func() bool {
		return processHasEnvironment(leader.Process.Pid, expectedEnv) &&
			processHasEnvironment(target.Process.Pid, expectedEnv) &&
			processHasEnvironment(sibling.Process.Pid, expectedEnv)
	}, 2*time.Second, 10*time.Millisecond)

	require.NoError(t, (&imp{}).kill(context.Background(), processTarget{
		pid:              target.Process.Pid,
		processGroup:     true,
		expectedEnv:      expectedEnv,
		groupExpectedEnv: expectedEnv,
	}, sys.SIGKILL, make(signaledProcessGroups)))
	require.Eventually(t, func() bool {
		return processIsGoneOrZombie(leader.Process.Pid) &&
			processIsGoneOrZombie(target.Process.Pid) &&
			processIsGoneOrZombie(sibling.Process.Pid)
	}, 2*time.Second, 10*time.Millisecond)
}

func TestLegacyProcessIdentityRequiresEnvironment(t *testing.T) {
	candidate, err := process.NewProcess(int32(os.Getpid()))
	require.NoError(t, err)
	createdAt, err := candidate.CreateTime()
	require.NoError(t, err)
	identity := strconv.FormatInt(createdAt, 10)

	require.False(t, (processTarget{pid: os.Getpid(), expectedIdentity: &identity}).matchesIdentity())
	require.True(t, (processTarget{
		pid:              os.Getpid(),
		expectedIdentity: &identity,
		expectedEnv:      os.Environ()[0],
	}).matchesIdentity())
	require.False(t, (processTarget{pid: os.Getpid(), expectedIdentity: &identity, expectedEnv: "BIFROEST_TEST_LEGACY_IDENTITY=not-owned"}).matchesIdentity())
	for _, difference := range []int64{-1000, -1, 1, 1000} {
		wrong := strconv.FormatInt(createdAt+difference, 10)
		require.False(t, (processTarget{pid: os.Getpid(), expectedIdentity: &wrong, expectedEnv: os.Environ()[0]}).matchesIdentity())
	}
}

func TestLegacyStartingProcessMatchesIdentity(t *testing.T) {
	candidate, err := process.NewProcess(int32(os.Getpid()))
	require.NoError(t, err)
	createdAt, err := candidate.CreateTime()
	require.NoError(t, err)
	raw := []byte(execution.StateStartingMarker + " " + strconv.Itoa(os.Getpid()) + " " + strconv.FormatInt(createdAt, 10))

	require.True(t, registeredStartingProcessMatches(raw))
}

func TestKillProcessesSignalsProcessGroupOnce(t *testing.T) {
	directory := t.TempDir()
	expectedEnv := "BIFROEST_TEST_EXECUTION=signal-once"
	childPidFile := filepath.Join(directory, "child.pid")
	cmd := exec.Command("/bin/sh", "-c", "sleep 30 & echo $! > \"$1\"; wait", "sh", childPidFile)
	cmd.Env = append(os.Environ(), expectedEnv)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	require.NoError(t, cmd.Start())
	t.Cleanup(func() {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		_ = cmd.Wait()
	})
	require.Eventually(t, func() bool {
		_, err := os.Stat(childPidFile)
		return err == nil
	}, 2*time.Second, 10*time.Millisecond)

	originalSendPidfdSignal := sendPidfdSignal
	t.Cleanup(func() { sendPidfdSignal = originalSendPidfdSignal })
	groupSignals := 0
	sendPidfdSignal = func(pidfd int, signal sys.Signal, flags int) error {
		if signal == sys.SIGUSR1 && flags == pidfdSignalProcessGroup {
			groupSignals++
			return nil
		}
		return originalSendPidfdSignal(pidfd, signal, flags)
	}

	response := (&imp{}).killProcesses(
		context.Background(),
		&Header{ConnectionId: connection.MustNewId()},
		log.GetLogger("test"),
		directory,
		connection.MustNewId(),
		expectedEnv,
		0,
		sys.SIGUSR1,
		true,
		true,
	)
	require.NoError(t, response.error)
	require.Equal(t, 1, groupSignals)
}

func TestSignalPinnedProcessGroupReachesChild(t *testing.T) {
	childPidFile := filepath.Join(t.TempDir(), "child.pid")
	cmd := exec.Command("/bin/sh", "-c", "sleep 30 & echo $! > \"$1\"; wait", "sh", childPidFile)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	require.NoError(t, cmd.Start())
	t.Cleanup(func() {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		_ = cmd.Wait()
	})

	var childPid int
	require.Eventually(t, func() bool {
		content, err := os.ReadFile(childPidFile)
		if err != nil {
			return false
		}
		childPid, err = strconv.Atoi(strings.TrimSpace(string(content)))
		return err == nil
	}, 2*time.Second, 10*time.Millisecond)
	pidfd, err := unix.PidfdOpen(cmd.Process.Pid, 0)
	require.NoError(t, err)
	defer unix.Close(pidfd)

	require.NoError(t, signalPinnedProcessGroup(
		context.Background(),
		cmd.Process.Pid,
		pidfd,
		cmd.Process.Pid,
		sys.SIGKILL,
	))
	_ = cmd.Wait()
	require.Eventually(t, func() bool {
		return processIsGoneOrZombie(childPid)
	}, 2*time.Second, 10*time.Millisecond)
}

func TestSignalPinnedProcessGroupUsesBoundedPidfds(t *testing.T) {
	if os.Getenv(boundedPidfdsHelper) != "" {
		cmd := exec.Command("/bin/sh", "-c", "i=0; while [ $i -lt 24 ]; do sleep 30 & i=$((i + 1)); done; wait")
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		require.NoError(t, cmd.Start())
		t.Cleanup(func() {
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
			_ = cmd.Wait()
		})
		require.Eventually(t, func() bool {
			members := 0
			candidates, err := process.Processes()
			if err != nil {
				return false
			}
			for _, candidate := range candidates {
				if pgid, err := syscall.Getpgid(int(candidate.Pid)); err == nil && pgid == cmd.Process.Pid {
					members++
				}
			}
			return members >= 20
		}, 2*time.Second, 10*time.Millisecond)

		anchorPidfd, err := unix.PidfdOpen(cmd.Process.Pid, 0)
		require.NoError(t, err)
		defer unix.Close(anchorPidfd)
		openFiles, err := os.ReadDir("/proc/self/fd")
		require.NoError(t, err)
		var limit unix.Rlimit
		require.NoError(t, unix.Getrlimit(unix.RLIMIT_NOFILE, &limit))
		originalLimit := limit
		defer func() { require.NoError(t, unix.Setrlimit(unix.RLIMIT_NOFILE, &originalLimit)) }()
		limit.Cur = uint64(len(openFiles) + 8)
		require.NoError(t, unix.Setrlimit(unix.RLIMIT_NOFILE, &limit))

		require.NoError(t, signalPinnedProcessGroup(context.Background(), cmd.Process.Pid, anchorPidfd, cmd.Process.Pid, sys.SIGKILL))
		return
	}

	executable, err := os.Executable()
	require.NoError(t, err)
	cmd := exec.Command(executable, "-test.run=^TestSignalPinnedProcessGroupUsesBoundedPidfds$")
	cmd.Env = append(os.Environ(), boundedPidfdsHelper+"=1")
	require.NoError(t, cmd.Run())
}

func TestKillProcessGroupWithoutLeader(t *testing.T) {
	expectedEnv := "BIFROEST_TEST_EXECUTION=orphaned-group"
	childPidFile := filepath.Join(t.TempDir(), "child.pid")
	cmd := exec.Command("/bin/sh", "-c", "sleep 30 & echo $! > \"$1\"; wait", "sh", childPidFile)
	cmd.Env = append(os.Environ(), expectedEnv)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	require.NoError(t, cmd.Start())
	leaderPid := cmd.Process.Pid

	var childPid int
	require.Eventually(t, func() bool {
		content, err := os.ReadFile(childPidFile)
		if err != nil {
			return false
		}
		childPid, err = strconv.Atoi(strings.TrimSpace(string(content)))
		return err == nil
	}, 2*time.Second, 10*time.Millisecond)
	t.Cleanup(func() { _ = syscall.Kill(childPid, syscall.SIGKILL) })

	// The shell publishes the PID after fork, before the child necessarily
	// finishes exec. Observe the ownership marker before removing its leader.
	require.Eventually(t, func() bool {
		return processHasEnvironment(childPid, expectedEnv)
	}, 2*time.Second, 10*time.Millisecond)
	require.NoError(t, syscall.Kill(leaderPid, syscall.SIGKILL))
	require.Error(t, cmd.Wait())
	require.Equal(t, leaderPid, mustGetProcessGroup(t, childPid))

	require.NoError(t, (&imp{}).kill(context.Background(), processTarget{
		pid:              childPid,
		processGroup:     true,
		expectedEnv:      expectedEnv,
		groupExpectedEnv: expectedEnv,
	}, sys.SIGKILL, make(signaledProcessGroups)))
	require.Eventually(t, func() bool {
		return processIsGoneOrZombie(childPid)
	}, 2*time.Second, 10*time.Millisecond)
}

func TestKillProcessGroupWithZombieLeader(t *testing.T) {
	expectedEnv := "BIFROEST_TEST_EXECUTION=zombie-leader"
	childPidFile := filepath.Join(t.TempDir(), "child.pid")
	cmd := exec.Command("/bin/sh", "-c", "sleep 30 & echo $! > \"$1\"; wait", "sh", childPidFile)
	cmd.Env = append(os.Environ(), expectedEnv)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	require.NoError(t, cmd.Start())
	leaderPid := cmd.Process.Pid
	leaderPidfd, err := unix.PidfdOpen(leaderPid, 0)
	require.NoError(t, err)
	defer unix.Close(leaderPidfd)

	var childPid int
	require.Eventually(t, func() bool {
		content, err := os.ReadFile(childPidFile)
		if err != nil {
			return false
		}
		childPid, err = strconv.Atoi(strings.TrimSpace(string(content)))
		return err == nil
	}, 2*time.Second, 10*time.Millisecond)
	t.Cleanup(func() {
		_ = syscall.Kill(childPid, syscall.SIGKILL)
		_ = cmd.Wait()
	})

	require.Eventually(t, func() bool {
		return processHasEnvironment(childPid, expectedEnv)
	}, 2*time.Second, 10*time.Millisecond)
	require.NoError(t, syscall.Kill(leaderPid, syscall.SIGKILL))
	require.Eventually(t, func() bool {
		exited, err := pidfdExited(leaderPidfd)
		return err == nil && exited
	}, 2*time.Second, 10*time.Millisecond)
	require.Equal(t, leaderPid, mustGetProcessGroup(t, childPid))

	require.NoError(t, (&imp{}).kill(context.Background(), processTarget{
		pid:              childPid,
		processGroup:     true,
		expectedEnv:      expectedEnv,
		groupExpectedEnv: expectedEnv,
	}, sys.SIGKILL, make(signaledProcessGroups)))
	require.Eventually(t, func() bool {
		return processIsGoneOrZombie(childPid)
	}, 2*time.Second, 10*time.Millisecond)
}
