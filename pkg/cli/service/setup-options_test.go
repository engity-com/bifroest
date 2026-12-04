package service

import (
	"bytes"
	"context"
	"testing"

	cli "github.com/echocat/cli4g"
	"github.com/stretchr/testify/require"

	"github.com/engity-com/bifroest/pkg/cli/common"
)

func TestInstallerPreparationFlagIsHiddenOptInAndDoesNotChangeStartDefault(t *testing.T) {
	type options struct {
		setupOptions
		Start bool `flag:"start" default:"true"`
	}
	var received []options
	app := cli.NewApplication[cli.NoOptions]("test").
		WithFallbackToStdio(false).
		WithErrorHandlerEnabled(false).
		WithCommand(cli.NewCommand[options]("install").
			WithProfiles(common.ProfileExecutable).
			WithHandler(func(_ context.Context, o options) error {
				received = append(received, o)
				return nil
			}),
		).MustCreate()
	t.Cleanup(func() { require.NoError(t, app.Close()) })
	local := &cli.ParseOpts{Profiles: []string{common.ProfileExecutable}}
	for _, test := range []struct {
		flags          []string
		prepare, start bool
	}{
		{nil, false, true},
		{[]string{"--prepare-environment"}, true, true},
		{[]string{"--prepare-environment", "--start=false"}, true, false},
		{[]string{"--prepare-environment=false", "--start=false"}, false, false},
	} {
		require.NoError(t, app.ParseAndExecute(t.Context(), local, append([]string{"install"}, test.flags...)...))
		require.Equal(t, test.prepare, received[len(received)-1].PrepareEnvironment)
		require.Equal(t, test.start, received[len(received)-1].Start)
	}
	var output bytes.Buffer
	ctx := cli.ContextWithStdio(t.Context(), nil, &output, &output)
	require.NoError(t, app.ParseAndExecute(ctx, local, "install", "--help"))
	require.Contains(t, output.String(), "--start")
	require.NotContains(t, output.String(), "prepare-environment")
	require.Len(t, received, 4)
	require.Error(t, app.ParseAndExecute(t.Context(), local, "install", "--prepare-environment=invalid"))
	require.Len(t, received, 4)
}
