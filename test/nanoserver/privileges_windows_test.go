//go:build windows && nanoserver_integration

package nanoserver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pkg/sftp"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
	"golang.org/x/sys/windows"

	"github.com/engity-com/bifroest/test/nanoserver/browserfixture"
)

func exerciseServerCorePrivileges(t *testing.T, parent context.Context, root, image, isolation, keyFile string) {
	t.Helper()
	for _, level := range []string{"default", "standard", "full", "template-standard", "template-full", "template-invalid"} {
		t.Run(level, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(parent, 90*time.Second)
			defer cancel()
			name := fmt.Sprintf("bifroest-servercore-privileges-%d", time.Now().UnixNano())
			h := windowsBrowserHarness{t: t, ctx: ctx, root: root, container: name}
			diagnosed := false
			diagnose := func(cleanup context.Context) {
				if diagnosed || !t.Failed() {
					return
				}
				diagnosed = true
				logs, _ := exec.CommandContext(cleanup, "docker", "logs", name).CombinedOutput()
				t.Logf("owned privilege container: %s", logs)
				events, _ := exec.CommandContext(cleanup, "docker", "exec", name, `C:\smoke\s4u-probe.exe`, "browser-events").CombinedOutput()
				t.Logf("owned privilege service: %s", events)
			}
			t.Cleanup(func() {
				cleanup, stop := context.WithTimeout(context.Background(), 20*time.Second)
				defer stop()
				diagnose(cleanup)
				raw, err := exec.CommandContext(cleanup, "docker", "container", "rm", "--force", name).CombinedOutput()
				require.NoError(t, err, "remove only the owned privilege container: %s", raw)
			})
			// No host mounts or published ports. Bootstrap additionally requires
			// ContainerAdministrator's SID and the image's fixed container marker.
			h.mustDocker("run", "--detach", "--name", name, "--isolation="+isolation,
				"--user", "ContainerAdministrator",
				"--env", "BIFROEST_TEST_LOCAL_SAM_IN_CONTAINER=1",
				"--env", "BIFROEST_TEST_SERVERCORE_BROWSER=1",
				"--env", "BIFROEST_TEST_SERVERCORE_PRIVILEGES="+level,
				image, `C:\smoke\s4u-probe.exe`, "browser-serve", `C:\smoke\bifroest.exe`)

			fixtureFile := filepath.Join(t.TempDir(), "fixture.json")
			var fixture browserfixture.Fixture
			h.ready(func() error {
				if _, err := h.docker("cp", name+`:C:\smoke\browser-fixture.json`, fixtureFile); err != nil {
					return err
				}
				raw, err := os.ReadFile(fixtureFile)
				if err != nil {
					return err
				}
				return json.Unmarshal(raw, &fixture)
			})
			require.Equal(t, level, fixture.PrivilegeLevel)
			require.NotContains(t, []string{"S-1-5-18", "S-1-5-93-2-1", "S-1-5-93-2-2"}, fixture.SID)
			var networks map[string]struct{ IPAddress string }
			require.NoError(t, json.Unmarshal([]byte(h.mustDocker("inspect", "--format", "{{json .NetworkSettings.Networks}}", name)), &networks))
			var addresses []string
			for _, network := range networks {
				address, err := netip.ParseAddr(network.IPAddress)
				if err == nil && address.Is4() && address.IsPrivate() {
					addresses = append(addresses, address.String())
				}
			}
			require.Len(t, addresses, 1)
			address := addresses[0]
			h.ready(func() error {
				output, err := h.docker("exec", name, `C:\Windows\System32\cmd.exe`, "/D", "/Q", "/C",
					"netstat -an | findstr LISTENING | findstr :2222")
				if err != nil || !strings.Contains(output, ":2222") {
					return fmt.Errorf("owned SSH listener not ready: %v", err)
				}
				return nil
			})
			protected := filepath.Join(fixture.Root, "privilege-control.txt")
			command := "browser-privileges"
			if level == "template-invalid" {
				exerciseRejectedPrivilegeTemplate(t, ctx, address, fixture, keyFile, command)
				// Detailed configuration errors stay in the service log, not
				// on the SSH/SFTP wire. Pin all three failures to this policy.
				events := h.mustDocker("exec", name, fixture.Probe, "browser-events")
				require.GreaterOrEqual(t, strings.Count(events, "privilegeLevel"), 3, "missing native policy rejections: %s", events)
				h.mustDocker("exec", name, `C:\smoke\s4u-probe.exe`, "browser-stop")
				require.Equal(t, "0", strings.TrimSpace(h.mustDocker("wait", name)))
				return
			}
			full := level == "full" || level == "template-full"
			for _, pty := range []bool{false, true} {
				t.Run(fmt.Sprintf("pty=%t", pty), func(t *testing.T) {
					probe := startNativeSSH(t, ctx, address, fixture, keyFile, command, pty)
					observed := probe.observe(t, "privileges")
					requireNativeIdentity(t, fixture, observed, pty)
					require.Equal(t, "privilege-profile-control", observed.Content, "profile must remain writable as the selected user")
					require.NoError(t, probe.connection.SetDeadline(time.Now().Add(15*time.Second)))
					require.NoError(t, probe.session.Wait())
					require.NotNil(t, observed.Privileges)
					state := observed.Privileges
					t.Logf("native token: level=%s integrity=%#x elevation-metadata=%t privilege-count=%d", level, state.Integrity, state.ElevatedMetadata, state.PrivilegeCount)
					t.Logf("native ownership: token-default=%s fresh-file=%s processes=%+v", state.TokenOwnerSID, state.FileOwnerSID, state.ProcessOwners)
					require.NoError(t, state.ValidateOwners(fixture.SID, observed.PID, pty, full))
					for _, sid := range []string{"S-1-5-32-544", "S-1-5-32-547", "S-1-5-114"} {
						attributes, present := state.Groups[sid]
						require.True(t, present, "privileged control membership %s is missing", sid)
						if full {
							require.NotZero(t, attributes&windows.SE_GROUP_ENABLED)
							require.Zero(t, attributes&windows.SE_GROUP_USE_FOR_DENY_ONLY)
						} else {
							require.Zero(t, attributes&(windows.SE_GROUP_ENABLED|windows.SE_GROUP_ENABLED_BY_DEFAULT))
							require.NotZero(t, attributes&windows.SE_GROUP_USE_FOR_DENY_ONLY)
						}
					}
					if full {
						require.GreaterOrEqual(t, state.Integrity, uint32(0x3000))
						require.False(t, state.OnlyTraversePrivilege)
						require.True(t, state.ProtectedReadable)
						require.False(t, state.ProtectedDenied)
					} else {
						require.Equal(t, uint32(0x2000), state.Integrity)
						require.True(t, state.OnlyTraversePrivilege)
						require.LessOrEqual(t, state.PrivilegeCount, uint32(1))
						require.False(t, state.ProtectedReadable)
						require.True(t, state.ProtectedDenied)
					}
					if !pty {
						exercisePrivilegeSFTP(t, probe, observed.Profile, protected, full, func(path string) {
							controller := h
							controller.t = t
							owner := strings.TrimSpace(controller.mustDocker("exec", name, fixture.Probe, "browser-sftp-file-owner", path))
							t.Logf("native SFTP file owner: %s", owner)
							require.NoError(t, browserfixture.ValidateOwner(owner, fixture.SID, full))
						})
					}
				})
			}
			// Capture service errors while the container is still running.
			diagnose(ctx)
			h.mustDocker("exec", name, `C:\smoke\s4u-probe.exe`, "browser-stop")
			require.Equal(t, "0", strings.TrimSpace(h.mustDocker("wait", name)))
		})
	}
}

func exerciseRejectedPrivilegeTemplate(t *testing.T, ctx context.Context, address string, fixture browserfixture.Fixture, keyFile, command string) {
	t.Helper()
	for _, pty := range []bool{false, true} {
		t.Run(fmt.Sprintf("rejected-pty=%t", pty), func(t *testing.T) {
			connection, client := connectNativeSSH(t, ctx, address, fixture, keyFile)
			require.NoError(t, connection.SetDeadline(time.Now().Add(15*time.Second)))
			current, err := client.NewSession()
			require.NoError(t, err)
			defer current.Close()
			if pty {
				require.NoError(t, current.RequestPty("xterm", 25, 4096, ssh.TerminalModes{}))
			}
			output, err := current.CombinedOutput(fixture.Probe + " " + command)
			require.Error(t, err, "an invalid template must reject execution after successful authentication")
			var exit *ssh.ExitError
			require.ErrorAs(t, err, &exit, "must fail as a server execution, not a transport timeout")
			require.Equal(t, 63, exit.ExitStatus())
			require.NotContains(t, string(output), browserfixture.Prefix, "the native probe must never start")
		})
	}
	t.Run("rejected-sftp", func(t *testing.T) {
		connection, client := connectNativeSSH(t, ctx, address, fixture, keyFile)
		require.NoError(t, connection.SetDeadline(time.Now().Add(15*time.Second)))
		subsystem, err := sftp.NewClient(client)
		if subsystem != nil {
			defer subsystem.Close()
		}
		require.Error(t, err, "SFTP must not bypass an invalid privilege policy")
		require.Nil(t, subsystem)
	})
}

func exercisePrivilegeSFTP(t *testing.T, probe *nativeSSHProbe, profile, protected string, full bool, checkOwner func(string)) {
	t.Helper()
	require.NoError(t, probe.connection.SetDeadline(time.Now().Add(15*time.Second)))
	defer func() { _ = probe.connection.SetDeadline(time.Time{}) }()
	client, err := sftp.NewClient(probe.client)
	require.NoError(t, err)
	defer client.Close()
	sftpPath := func(path string) string { return strings.ReplaceAll(path, `\`, "/") }
	own := sftpPath(filepath.Join(profile, "privilege-sftp-control.txt"))
	file, err := client.OpenFile(own, os.O_CREATE|os.O_EXCL|os.O_WRONLY)
	require.NoError(t, err)
	_, err = io.WriteString(file, "profile-sftp-control")
	require.NoError(t, err)
	require.NoError(t, file.Close())
	checkOwner(own)
	file, err = client.Open(own)
	require.NoError(t, err)
	content, err := io.ReadAll(file)
	require.NoError(t, err)
	require.Equal(t, "profile-sftp-control", string(content))
	require.NoError(t, file.Close())
	require.NoError(t, client.Remove(own))

	file, err = client.Open(sftpPath(protected))
	if full {
		require.NoError(t, err)
		content, err = io.ReadAll(file)
		require.NoError(t, err)
		require.Equal(t, "admin-only-control", string(content))
		require.NoError(t, file.Close())
	} else {
		require.Error(t, err, "SFTP must not escape the restricted process policy")
		require.Nil(t, file)
		if !errors.Is(err, os.ErrPermission) {
			var status *sftp.StatusError
			require.ErrorAs(t, err, &status)
			require.Equal(t, uint32(3), status.Code, "must fail with permission denied, not a missing file or broken fixture")
		}
	}
}
