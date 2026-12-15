package service

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	gossh "golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/engity-com/bifroest/pkg/configuration"
	"github.com/engity-com/bifroest/pkg/crypto"
	"github.com/engity-com/bifroest/pkg/template"
)

func TestSshHybridKeys(t *testing.T) {
	hostPath := filepath.Join(t.TempDir(), "hybrid-host")
	host := newHybridSshTestKey(t)
	user := newHybridSshTestKey(t)
	unregistered := newHybridSshTestKey(t)
	var encoded bytes.Buffer
	require.NoError(t, crypto.WriteSshPrivateKey(host, &encoded))
	require.NoError(t, os.WriteFile(hostPath, encoded.Bytes(), 0o600))

	for _, name := range []string{"default", "none"} {
		t.Run(name, func(t *testing.T) {
			allowHybrid := name == "default"
			server := newHybridSshTestServer(t, hostPath, gossh.MarshalAuthorizedKey(user.PublicKey().ToSsh()), allowHybrid)
			signers := server.service.server.HostSigners
			if allowHybrid {
				require.Len(t, signers, 2)
				require.Equal(t, host.PublicKey().Marshal(), signers[1].PublicKey().Marshal())
			} else {
				require.Len(t, signers, 1)
			}
			classic := signers[0].PublicKey()
			require.Equal(t, gossh.KeyAlgoED25519, classic.Type())
			master, err := server.service.imp.GetMasterPublicKey()
			require.NoError(t, err)
			require.Equal(t, classic.Marshal(), master.Marshal())
			dial := func(identity gossh.Signer, hostKey gossh.PublicKey) (*gossh.Client, error) {
				return gossh.Dial("tcp", server.address, &gossh.ClientConfig{
					User: server.username, Auth: []gossh.AuthMethod{gossh.PublicKeys(identity)},
					HostKeyCallback: gossh.FixedHostKey(hostKey), HostKeyAlgorithms: []string{hostKey.Type()},
					Timeout: 5 * time.Second,
				})
			}
			old, err := dial(server.signer, classic)
			require.NoError(t, err)
			t.Cleanup(func() { _ = old.Close() })
			require.Equal(t, gossh.KeyExchangeMLKEM768X25519, old.Conn.(gossh.AlgorithmsConnMetadata).Algorithms().KeyExchange)
			runtimeSshRun(t, old, 0)

			hostKey := signers[len(signers)-1].PublicKey()
			hybrid, err := dial(user.ToSsh(), hostKey)
			if hybrid != nil {
				t.Cleanup(func() { _ = hybrid.Close() })
			}
			if allowHybrid {
				require.NoError(t, err)
				runtimeSshRun(t, hybrid, 0)
			} else {
				require.ErrorContains(t, err, "unable to authenticate")
			}

			unknown, err := dial(unregistered.ToSsh(), hostKey)
			if unknown != nil {
				_ = unknown.Close()
			}
			require.ErrorContains(t, err, "unable to authenticate", "the default must not bypass authorizedKeys")
		})
	}
}

func TestSshHybridKeysOpenSSH(t *testing.T) {
	_ = newHybridSshTestKey(t) // Skip on builds without hybrid signature support.
	client, err := exec.LookPath("ssh")
	if err != nil {
		t.Skip("OpenSSH is not installed")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	listed, err := exec.CommandContext(ctx, client, "-Q", "key").Output()
	if err != nil || !slices.Contains(strings.Fields(string(listed)), gossh.KeyAlgoMLDSA44Ed25519) {
		t.Skip("OpenSSH client does not support hybrid SSH keys")
	}
	keygen, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Skip("OpenSSH ssh-keygen is not installed")
	}
	dir := t.TempDir()
	hostPath, userPath := filepath.Join(dir, "host"), filepath.Join(dir, "user")
	for _, path := range []string{hostPath, userPath} {
		out, err := exec.CommandContext(ctx, keygen, "-q", "-t", "mldsa44-ed25519", "-N", "", "-f", path).CombinedOutput()
		require.NoError(t, err, "%s", out)
	}
	userPublic, err := os.ReadFile(userPath + ".pub")
	require.NoError(t, err)
	for _, name := range []string{"default", "none"} {
		t.Run(name, func(t *testing.T) {
			server := newHybridSshTestServer(t, hostPath, userPublic, name == "default")
			portHost, port, err := net.SplitHostPort(server.address)
			require.NoError(t, err)
			knownHosts := filepath.Join(t.TempDir(), "known_hosts")
			signers := server.service.server.HostSigners
			hostKey := signers[len(signers)-1].PublicKey()
			line := knownhosts.Line([]string{knownhosts.Normalize(server.address)}, hostKey) + "\n"
			require.NoError(t, os.WriteFile(knownHosts, []byte(line), 0o600))
			out, err := exec.CommandContext(ctx, client,
				"-F", "none", "-T", "-p", port, "-i", userPath,
				"-o", "UserKnownHostsFile=\""+filepath.ToSlash(knownHosts)+"\"", "-o", "GlobalKnownHostsFile=none",
				"-o", "StrictHostKeyChecking=yes", "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none",
				"-o", "HostKeyAlgorithms="+hostKey.Type(), "-o", "PubkeyAcceptedAlgorithms="+gossh.KeyAlgoMLDSA44Ed25519,
				"-o", "KexAlgorithms="+gossh.KeyExchangeMLKEM768X25519, "-o", "PreferredAuthentications=publickey",
				"-l", server.username, portHost, "test",
			).CombinedOutput()
			if name == "default" {
				require.NoError(t, err, "%s", out)
			} else {
				require.Error(t, err)
				require.Contains(t, string(out), "Permission denied")
			}
		})
	}
}

func newHybridSshTestKey(t *testing.T) crypto.PrivateKey {
	t.Helper()
	key, err := gossh.GenerateCompositeKey(gossh.KeyAlgoMLDSA44Ed25519)
	if errors.Is(err, errors.ErrUnsupported) {
		t.Skip("hybrid SSH keys are unavailable in this build")
	}
	require.NoError(t, err)
	wrapped, err := crypto.PrivateKeyFromSdk(key)
	require.NoError(t, err)
	return wrapped
}

func newHybridSshTestServer(t *testing.T, hostPath string, userPublic []byte, allowHybrid bool) *authorizedKeysTestServer {
	t.Helper()
	return newAuthorizedKeysTestServerWithConfiguration(t, "", nil, func(conf *configuration.Configuration) {
		if allowHybrid {
			conf.Ssh.Keys.HostKeys = append(conf.Ssh.Keys.HostKeys, template.MustNewString(hostPath))
		} else {
			conf.Ssh.Keys.Mldsa44Ed25519Restriction = crypto.Mldsa44Ed25519RestrictionNone
		}
		entry := &conf.Flows[0].Authorization.V.(*configuration.AuthorizationSimple).Entries[0]
		entry.AuthorizedKeys += "\n" + crypto.AuthorizedKeys(userPublic)
	})
}
