package service

import (
	"runtime"
	"testing"

	cli "github.com/echocat/cli4g"
	"github.com/engity-com/bifroest/pkg/cli/common"
	"github.com/engity-com/bifroest/pkg/configuration"
	"github.com/stretchr/testify/require"
)

func TestAllPlatformServiceControlsParseWithoutExecuting(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" && runtime.GOOS != "windows" {
		t.Skip("no native service backend")
	}
	app := cli.NewApplication[cli.NoOptions]("test").
		WithFallbackToStdio(false).WithErrorHandlerEnabled(false).
		WithCodec(configuration.NewCliCodec(common.ProfileExecutable)).
		WithCommand(CreateCommands(nil)...).MustCreate()
	t.Cleanup(func() { require.NoError(t, app.Close()) })
	for _, action := range []string{"start", "stop", "enable", "disable", "remove"} {
		invocation, err := app.Parse(t.Context(), &cli.ParseOpts{Profiles: []string{common.ProfileExecutable}}, "service", action)
		require.NoError(t, err, action)
		require.NoError(t, invocation.Close())
	}
}
