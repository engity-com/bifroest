//go:build linux

package service

import (
	"bytes"
	"testing"

	cli "github.com/echocat/cli4g"
	"github.com/engity-com/bifroest/pkg/cli/common"
	"github.com/stretchr/testify/require"
)

func TestLinuxServiceInstallFlagsParseIndependentlyWithoutExecuting(t *testing.T) {
	app := cli.NewApplication[cli.NoOptions]("test").
		WithFallbackToStdio(false).WithErrorHandlerEnabled(false).
		WithCommand(CreateCommands(nil)...).MustCreate()
	t.Cleanup(func() { require.NoError(t, app.Close()) })
	service, found := app.CommandOfProfile("service", common.ProfileExecutable)
	require.True(t, found)
	install, found := service.CommandOfProfile("install", common.ProfileExecutable)
	require.True(t, found)
	_, found = install.Flag("prepare-environment")
	require.False(t, found, "the installer-only preparation flag remains macOS-only")
	var help bytes.Buffer
	ctx := cli.ContextWithStdio(t.Context(), nil, &help, &help)
	require.NoError(t, app.ParseAndExecute(ctx, &cli.ParseOpts{Profiles: []string{common.ProfileExecutable}},
		"service", "install", "--help"))
	require.Contains(t, help.String(), "--configuration")
	require.Contains(t, help.String(), "--start")
	require.NotContains(t, help.String(), "prepare-environment")
	for _, flags := range [][]string{nil, {"--enabled=false"}, {"--start=false"}, {"--enabled=false", "--start=false"}} {
		args := append([]string{"service", "install"}, flags...)
		invocation, err := app.Parse(t.Context(), &cli.ParseOpts{Profiles: []string{common.ProfileExecutable}}, args...)
		require.NoError(t, err)
		_, enabled := invocation.Flag("enabled")
		_, start := invocation.Flag("start")
		expectedEnabled, expectedStart := true, true
		for _, flag := range flags {
			if flag == "--enabled=false" {
				expectedEnabled = false
			}
			if flag == "--start=false" {
				expectedStart = false
			}
		}
		require.Equal(t, expectedEnabled, enabled)
		require.Equal(t, expectedStart, start)
		require.NoError(t, invocation.Close())
	}
	for _, action := range []string{"start", "stop", "enable", "disable", "remove"} {
		invocation, err := app.Parse(t.Context(), &cli.ParseOpts{Profiles: []string{common.ProfileExecutable}},
			"service", action, "--serviceName=owned-test", "--serviceManager=openrc", "--serviceScope=user")
		require.NoError(t, err)
		require.NoError(t, invocation.Close())
	}
}
