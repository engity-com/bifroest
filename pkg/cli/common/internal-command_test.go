package common

import (
	"bytes"
	"context"
	"testing"

	cli "github.com/echocat/cli4g"
	"github.com/stretchr/testify/require"
)

func TestInternalCommandFactoryHidesEveryNodeIncludingNestedTypedCommands(t *testing.T) {
	type options struct {
		Value string `flag:"value"`
	}
	var received []string
	tree := NewInternalCommandGroup(".internal",
		NewInternalCommandGroup("setup",
			NewInternalCommand("postinstall", func(context.Context, cli.NoOptions) error { return nil }),
			NewInternalCommandGroup("nested",
				NewInternalCommand("operation", func(_ context.Context, o options) error {
					received = append(received, o.Value)
					return nil
				}),
			),
		),
	)
	app := cli.NewApplication[cli.NoOptions]("test").
		WithFallbackToStdio(false).
		WithErrorHandlerEnabled(false).
		WithCommand(tree.Requirement()).MustCreate()
	t.Cleanup(func() { require.NoError(t, app.Close()) })

	var checkHidden func(cli.Container)
	checkHidden = func(container cli.Container) {
		for command := range container.Commands() {
			require.False(t, command.IsVisible(), command.Name())
			require.Equal(t, []string{ProfileExecutable}, command.Profiles())
			checkHidden(command)
		}
	}
	checkHidden(app)
	internal, found := app.CommandOfProfile(".internal", ProfileExecutable)
	require.True(t, found)
	setup, found := internal.CommandOfProfile("setup", ProfileExecutable)
	require.True(t, found)
	nested, found := setup.CommandOfProfile("nested", ProfileExecutable)
	require.True(t, found)
	_, found = nested.CommandOfProfile("operation", ProfileExecutable)
	require.True(t, found, "profile-specific children need profile-specific lookup on every platform")

	local := &cli.ParseOpts{Profiles: []string{ProfileExecutable}}
	for _, scope := range [][]string{nil, {".internal"}, {".internal", "setup"}} {
		var output bytes.Buffer
		ctx := cli.ContextWithStdio(t.Context(), nil, &output, &output)
		require.NoError(t, app.ParseAndExecute(ctx, local, append(scope, "--help")...))
		for _, name := range []string{"postinstall", "nested", "operation"} {
			require.NotContains(t, output.String(), name)
		}
	}
	require.NoError(t, app.ParseAndExecute(t.Context(), local, ".internal", "setup", "nested", "operation", "--value=fixture"))
	require.Equal(t, []string{"fixture"}, received, "hidden operations remain callable by local scripts")
	for _, profile := range []string{ProfileRemote, ProfileManagement} {
		require.Error(t, app.ParseAndExecute(t.Context(), &cli.ParseOpts{Profiles: []string{profile}},
			".internal", "setup", "nested", "operation", "--value=forbidden"))
	}
	require.Equal(t, []string{"fixture"}, received)
}
