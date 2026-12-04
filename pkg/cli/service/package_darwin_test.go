//go:build darwin

package service

import (
	"net"
	"testing"

	"github.com/engity-com/bifroest/pkg/configuration"
	bnet "github.com/engity-com/bifroest/pkg/net"
	"github.com/stretchr/testify/require"
)

func TestPackageOperationsRefuseAnExecutableOutsideTheInstalledLocation(t *testing.T) {
	// The test executable lives in a temporary build directory. Every command
	// must reject it before any directory, link, receipt or service is changed.
	_, _, err := darwinInstalledPackageDirectory()
	require.ErrorContains(t, err, "package operations must run from")
	require.Error(t, finishDarwinPackage())
	require.Error(t, configureDarwinPackage(darwinPackageOptions{Service: true, Start: true}))
	require.Error(t, uninstallDarwinPackage())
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
