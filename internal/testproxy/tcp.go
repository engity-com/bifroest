// Package testproxy provides a local TCP forwarder for listener integration tests.
package testproxy

import (
	"context"
	"io"
	"net"
	"sync"
	"testing"

	"github.com/pires/go-proxyproto"
	"github.com/stretchr/testify/require"
)

func Header(t testing.TB, version byte, source, destination string) []byte {
	t.Helper()
	src, err := net.ResolveTCPAddr("tcp", source)
	require.NoError(t, err)
	dst, err := net.ResolveTCPAddr("tcp", destination)
	require.NoError(t, err)
	wire, err := proxyproto.HeaderProxyFromAddrs(version, src, dst).Format()
	require.NoError(t, err)
	return wire
}

// Start forwards TCP to backend and sends prefix once before forwarding bytes.
func Start(t testing.TB, backend string, prefix []byte) string {
	t.Helper()
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		var active sync.WaitGroup
		defer active.Wait()
		for {
			client, err := listener.AcceptTCP()
			if err != nil {
				return
			}
			active.Go(func() {
				defer client.Close()
				target, err := (&net.Dialer{}).DialContext(ctx, "tcp4", backend)
				if err != nil {
					return
				}
				server := target.(*net.TCPConn)
				defer server.Close()
				stop := context.AfterFunc(ctx, func() { _ = client.Close(); _ = server.Close() })
				defer stop()
				if _, err := server.Write(prefix); err != nil {
					return
				}
				finished := make(chan struct{})
				go func() {
					defer close(finished)
					_, _ = io.Copy(server, client)
					_ = server.CloseWrite()
				}()
				_, _ = io.Copy(client, server)
				_ = client.CloseWrite()
				<-finished
			})
		}
	}()
	t.Cleanup(func() {
		cancel()
		_ = listener.Close()
		<-done
	})
	return listener.Addr().String()
}
