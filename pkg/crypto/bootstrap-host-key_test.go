package crypto

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

func TestFetchKnownHostKeyStopsBeforeAuthentication(t *testing.T) {
	for _, kind := range []string{ssh.KeyAlgoED25519, ssh.KeyAlgoMLDSA44Ed25519} {
		t.Run(kind, func(t *testing.T) {
			var private any
			switch kind {
			case ssh.KeyAlgoED25519:
				_, key, err := ed25519.GenerateKey(rand.Reader)
				require.NoError(t, err)
				private = key
			case ssh.KeyAlgoMLDSA44Ed25519:
				key, err := ssh.GenerateCompositeKey(kind)
				if errors.Is(err, errors.ErrUnsupported) {
					t.Skip("hybrid SSH keys are unavailable in this build")
				}
				require.NoError(t, err)
				private = key
			}
			signer, err := ssh.NewSignerFromKey(private)
			require.NoError(t, err)
			checkHostKeyScanStopsBeforeAuthentication(t, signer)
		})
	}
}

func checkHostKeyScanStopsBeforeAuthentication(t *testing.T, signer ssh.Signer) {
	t.Helper()
	address, authenticationCalls, serverDone := startHostKeyScanTestServer(t, signer)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	raw, err := FetchKnownHostKey(ctx, address)
	require.NoError(t, err)

	marker, hosts, actual, _, rest, err := ssh.ParseKnownHosts(raw)
	require.NoError(t, err)
	require.Empty(t, marker)
	require.Equal(t, []string{knownhosts.Normalize(address)}, hosts)
	require.Equal(t, signer.PublicKey().Marshal(), actual.Marshal())
	require.Empty(t, rest)
	require.Zero(t, authenticationCalls.Load())
	require.Error(t, <-serverDone)
}

func TestFetchKnownHostKeyHonorsContextDeadline(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer listener.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		connection, acceptErr := listener.Accept()
		if acceptErr == nil {
			accepted <- connection
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	_, err = FetchKnownHostKey(ctx, listener.Addr().String())
	require.ErrorIs(t, err, context.DeadlineExceeded)
	connection := <-accepted
	require.NoError(t, connection.Close())
}

func TestFetchKnownHostKeyRejectsNonSshPeer(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer listener.Close()
	go func() {
		connection, acceptErr := listener.Accept()
		if acceptErr == nil {
			_ = connection.Close()
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	_, err = FetchKnownHostKey(ctx, listener.Addr().String())
	require.Error(t, err)
	require.False(t, errors.Is(err, errHostKeyCaptured))
}

func startHostKeyScanTestServer(t *testing.T, signer ssh.Signer) (string, *atomic.Int32, <-chan error) {
	t.Helper()
	var authenticationCalls atomic.Int32
	config := &ssh.ServerConfig{
		NoClientAuth: true,
		NoClientAuthCallback: func(ssh.ConnMetadata) (*ssh.Permissions, error) {
			authenticationCalls.Add(1)
			return nil, nil
		},
	}
	config.AddHostKey(signer)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })
	serverDone := make(chan error, 1)
	go func() {
		connection, acceptErr := listener.Accept()
		if acceptErr != nil {
			serverDone <- acceptErr
			return
		}
		defer connection.Close()
		server, _, _, serverErr := ssh.NewServerConn(connection, config)
		if server != nil {
			_ = server.Close()
		}
		serverDone <- serverErr
	}()
	return listener.Addr().String(), &authenticationCalls, serverDone
}
