//go:build darwin

package service

import (
	"net"
	"testing"

	cli "github.com/echocat/cli4g"
	"github.com/engity-com/bifroest/pkg/configuration"
	bnet "github.com/engity-com/bifroest/pkg/net"
	"github.com/stretchr/testify/require"

	"github.com/engity-com/bifroest/pkg/cli/common"
)

func TestPackageOperationsRefuseAnExecutableOutsideTheInstalledLocation(t *testing.T) {
	// The test executable lives in a temporary build directory. Every command
	// must reject it before any directory, link, receipt or service is changed.
	_, _, err := darwinInstalledPackageDirectory()
	require.ErrorContains(t, err, "package operations must run from")
	require.ErrorContains(t, validateDarwinPackageServiceSource(), "package operations must run from")
	require.Error(t, finishDarwinPackage())
	require.Error(t, installPreparedDarwinPackageService(true))
	require.Error(t, installPreparedDarwinPackageService(false))
	require.Error(t, uninstallDarwinPackage())
}

func TestServiceInstallParsesInstallerPreparationWithoutExecutingIt(t *testing.T) {
	app := cli.NewApplication[cli.NoOptions]("test").
		WithFallbackToStdio(false).
		WithErrorHandlerEnabled(false).
		WithCommand(CreateCommands(nil)...).MustCreate()
	t.Cleanup(func() { require.NoError(t, app.Close()) })
	for _, test := range []struct {
		flags          []string
		prepare, start bool
	}{
		{nil, false, true},
		{[]string{"--prepare-environment"}, true, true},
		{[]string{"--prepare-environment", "--start=false"}, true, false},
		{[]string{"--prepare-environment=false"}, false, true},
	} {
		invocation, err := app.Parse(t.Context(), &cli.ParseOpts{Profiles: []string{common.ProfileExecutable}},
			append([]string{"service", "install"}, test.flags...)...)
		require.NoError(t, err)
		_, prepare := invocation.Flag("prepare-environment")
		_, start := invocation.Flag("start")
		require.Equal(t, test.prepare, prepare)
		require.Equal(t, test.start, start)
		require.NoError(t, invocation.Close())
	}
	for _, start := range []string{"true", "false"} {
		// The installed-location check must reject the test executable before
		// touching system files, receipts or launchd, including via the real CLI.
		err := app.ParseAndExecute(t.Context(), &cli.ParseOpts{Profiles: []string{common.ProfileExecutable}},
			"service", "install", "--prepare-environment", "--start="+start)
		require.ErrorContains(t, err, "package operations must run from")
	}
}

func TestPackageListenerPreflightDetectsOccupiedConfiguredAddress(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = listener.Close() }()
	ssh := configuration.Ssh{Addresses: bnet.NetAddresses{bnet.MustNewAddress(listener.Addr().String())}}
	require.ErrorContains(t, checkDarwinPackageListeners(ssh), "unavailable")
	disabled := false
	ssh.Enabled = &disabled
	require.NoError(t, checkDarwinPackageListeners(ssh))
}
