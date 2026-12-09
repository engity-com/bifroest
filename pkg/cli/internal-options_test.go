package cli

import (
	"bytes"
	"runtime"
	"testing"

	clibase "github.com/echocat/cli4g"
	"github.com/stretchr/testify/require"

	"github.com/engity-com/bifroest/pkg/cli/common"
)

func TestInternalWindowsServiceFlagIsPlatformBoundAndAbsentFromHelp(t *testing.T) {
	app := NewApplication[clibase.NoOptions](nil, "", nil).MustCreate()
	t.Cleanup(func() { require.NoError(t, app.Close()) })
	for _, name := range []string{"serve", "run"} {
		command, found := app.CommandOfProfile(name, common.ProfileExecutable)
		require.True(t, found)
		flag, found := command.Flag("internal.windowsService")
		require.Equal(t, runtime.GOOS == "windows", found)
		if found {
			require.Equal(t, "internal.windowsService", flag.Name())
			require.False(t, flag.IsVisible())
		}
		_, found = command.Flag("windowsService")
		require.False(t, found)
		var output bytes.Buffer
		ctx := clibase.ContextWithStdio(t.Context(), nil, &output, &output)
		require.NoError(t, app.ParseAndExecute(ctx, &clibase.ParseOpts{Profiles: []string{common.ProfileExecutable}}, name, "--help"))
		require.Contains(t, output.String(), "--configuration")
		require.NotContains(t, output.String(), "windowsService")
	}
}

func TestInstallerCommandsAreHiddenLocalAndAbsentFromOtherPlatforms(t *testing.T) {
	app := NewApplication[clibase.NoOptions](nil, "", nil).MustCreate()
	t.Cleanup(func() { require.NoError(t, app.Close()) })
	_, found := app.CommandOfProfile("package", common.ProfileExecutable)
	require.False(t, found, "the former public package command must not remain as an alias")
	internal, found := app.CommandOfProfile(".internal", common.ProfileExecutable)
	require.Equal(t, runtime.GOOS == "darwin", found)
	if found {
		var checkHidden func(clibase.CommandLike)
		checkHidden = func(command clibase.CommandLike) {
			require.False(t, command.IsVisible(), command.Name())
			require.Equal(t, []string{common.ProfileExecutable}, command.Profiles())
			for child := range command.Commands() {
				checkHidden(child)
			}
		}
		checkHidden(internal)
		setup, found := internal.CommandOfProfile("setup", common.ProfileExecutable)
		require.True(t, found)
		for _, name := range []string{"postinstall", "uninstall"} {
			_, found := setup.CommandOfProfile(name, common.ProfileExecutable)
			require.True(t, found)
		}
	}
	local := &clibase.ParseOpts{Profiles: []string{common.ProfileExecutable}}
	var output bytes.Buffer
	ctx := clibase.ContextWithStdio(t.Context(), nil, &output, &output)
	require.NoError(t, app.ParseAndExecute(ctx, local, "--help"))
	require.NotContains(t, output.String(), ".internal")
	require.NotContains(t, output.String(), "postinstall")
	require.NotContains(t, output.String(), "uninstall")
	for _, operation := range []string{"postinstall", "uninstall"} {
		args := []string{".internal", "setup", operation}
		invocation, err := app.Parse(t.Context(), local, args...)
		if runtime.GOOS == "darwin" {
			require.NoError(t, err, "parse only; never execute installer operations")
			require.NoError(t, invocation.Close())
		} else {
			require.Error(t, err)
		}
		for _, profile := range []string{common.ProfileRemote, common.ProfileManagement} {
			_, err := app.Parse(t.Context(), &clibase.ParseOpts{Profiles: []string{profile}}, args...)
			require.Error(t, err)
		}
	}
}

func TestInstallerPreparationFlagIsDarwinOnlyAndAbsentFromServiceHelp(t *testing.T) {
	app := NewApplication[clibase.NoOptions](nil, "", nil).MustCreate()
	t.Cleanup(func() { require.NoError(t, app.Close()) })
	service, found := app.CommandOfProfile("service", common.ProfileExecutable)
	if runtime.GOOS != "darwin" && runtime.GOOS != "windows" && runtime.GOOS != "linux" {
		require.False(t, found)
		return
	}
	require.True(t, found)
	install, found := service.CommandOfProfile("install", common.ProfileExecutable)
	require.True(t, found)
	flag, found := install.Flag("prepare-environment")
	require.Equal(t, runtime.GOOS == "darwin", found)
	if found {
		require.False(t, flag.IsVisible())
	}
	var output bytes.Buffer
	ctx := clibase.ContextWithStdio(t.Context(), nil, &output, &output)
	require.NoError(t, app.ParseAndExecute(ctx, &clibase.ParseOpts{Profiles: []string{common.ProfileExecutable}}, "service", "install", "--help"))
	require.Contains(t, output.String(), "--configuration")
	require.Contains(t, output.String(), "--start")
	require.NotContains(t, output.String(), "prepare-environment")
}
