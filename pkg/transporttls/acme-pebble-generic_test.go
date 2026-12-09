//go:build !skip_generic_tests

package transporttls

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestACMEWithEmbeddedPebbleIssuesRenewsAndRestartsOffline(t *testing.T) {
	domains := []string{"first.example.org", "second.example.org"}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })
	ca := newPebbleTestCA(t, listener.Addr().String(), domains, 15, false)
	conf := newTlsTestConfiguration(t, domains...)
	conf.Tls.Acme.DirectoryUrl = ca.directory()
	conf.Tls.Acme.Storage = filepath.Join(t.TempDir(), "acme")
	source, err := newACME(conf, ca.client, time.Now)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, source.Close()) })
	var active atomic.Pointer[TLS]
	config := &tls.Config{MinVersion: tls.VersionTLS12, GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		if manager := active.Load(); manager != nil {
			return manager.configForClient(hello)
		}
		return nil, ErrNotReady
	}}
	ctx, cancel := context.WithCancel(t.Context())
	served := make(chan error, 1)
	go func() { served <- serveACMETestTLS(ctx, listener, config, newACMETestTrace()) }()
	t.Cleanup(func() {
		cancel()
		_ = listener.Close()
		require.NoError(t, <-served)
	})
	prepare := func(certificateSource CertificateSource) *TLS {
		t.Helper()
		manager, err := newTLS(conf, certificateSource, time.Now)
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, manager.Close()) })
		active.Store(manager)
		require.NoError(t, manager.Prepare(t.Context()))
		require.True(t, manager.Ready())
		return manager
	}
	first := prepare(source)
	initialCounts := ca.counts()
	require.EqualValues(t, len(domains), initialCounts.Challenges, "every new identifier must complete TLS-ALPN-01 validation")
	account, err := source.store.read("account.pem")
	require.NoError(t, err)
	before := make(map[string]string)
	var renewAt time.Time
	for _, domain := range domains {
		selected, err := first.Config().GetConfigForClient(testClientHello(domain, "h2"))
		require.NoError(t, err)
		before[domain] = selected.Certificates[0].Leaf.SerialNumber.String()
		due := certificateRenewalAt(first.certificates[domain])
		if due.After(renewAt) {
			renewAt = due
		}
	}
	// Short-lived real certificates exercise the core's due-date calculation.
	timer := time.NewTimer(time.Until(renewAt) + 50*time.Millisecond)
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-t.Context().Done():
		t.Fatal(t.Context().Err())
	}
	require.NoError(t, first.RenewDue(t.Context()))
	for _, domain := range domains {
		after, err := first.Config().GetConfigForClient(testClientHello(domain, "h2"))
		require.NoError(t, err)
		require.NotEqual(t, before[domain], after.Certificates[0].Leaf.SerialNumber.String())
		roots := x509.NewCertPool()
		roots.AddCert(ca.root)
		connection, err := (&tls.Dialer{Config: &tls.Config{
			MinVersion: tls.VersionTLS12, RootCAs: roots, ServerName: domain,
		}}).DialContext(t.Context(), "tcp", listener.Addr().String())
		require.NoError(t, err)
		require.NoError(t, connection.Close())
	}
	stored, err := source.store.read("account.pem")
	require.NoError(t, err)
	require.Equal(t, account, stored)
	counts := ca.counts()
	require.EqualValues(t, 1, counts.Registrations)
	require.EqualValues(t, 4, counts.Finalizations)
	// Pebble's inclusive random comparison can reuse a valid authorization
	// even with PEBBLE_AUTHZREUSE=0. Renewal may legitimately need no new proof.
	require.GreaterOrEqual(t, counts.Challenges, initialCounts.Challenges)
	require.LessOrEqual(t, counts.Challenges, counts.Finalizations)
	require.NoError(t, source.Close())
	ca.Close()
	restarted, err := newACME(conf, ca.client, time.Now)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, restarted.Close()) })
	prepare(restarted)
}
