package main

import (
	"context"
	"errors"
	"testing"

	cli "github.com/echocat/cli4g"
	"github.com/stretchr/testify/require"
)

func TestBuildCLIHelpIsAvailableWithoutCredentials(t *testing.T) {
	t.Setenv("GITHUB_TOKEN", "")
	t.Setenv("GH_TOKEN", "")
	for _, args := range [][]string{
		{"--help"}, {"build", "--help"}, {"build-binary", "--help"},
		{"release-description", "preview", "--help"}, {"build-binary-single", "--help"},
		{"copr", "submit", "--help"}, {"winget", "prepare", "--help"}, {"winget", "submit", "--help"},
	} {
		t.Run(args[0], func(t *testing.T) {
			require.NoError(t, runBuildCLI(t.Context(), newBase(), args))
		})
	}
}

func TestBuildCLIScopesCannotEnableAnotherOperation(t *testing.T) {
	t.Setenv("GITHUB_TOKEN", "offline-test-not-a-credential")
	for _, args := range [][]string{
		{"build-binary", "--stages=publish"},
		{"build", "--stages=publish"},
		{"package", "--stages=binary"},
		{"release-description", "update", "v1.2.3", "--snapshot=must-not-be-read"},
		{"build-binary-single", "--sign"},
		{"build-binary-single", "--githubToken=must-not-be-used"},
	} {
		t.Run(args[0], func(t *testing.T) {
			require.Error(t, runBuildCLI(t.Context(), newBase(), args))
		})
	}
}

func TestCoprCommandRequiresIdentityAndHasNoSecretFlag(t *testing.T) {
	t.Setenv("GITHUB_TOKEN", "")
	t.Setenv("GH_TOKEN", "")
	t.Setenv("COPR_WEBHOOK_URL", "")
	for _, args := range [][]string{
		{"copr", "submit"},
		{"copr", "submit", "--tag=v1.2.3"},
		{"copr", "submit", "--webhook-url=not-a-command-line-secret"},
	} {
		require.Error(t, runBuildCLI(t.Context(), newBase(), args))
	}
}

func TestWinGetSubmitRequiresItsOwnToken(t *testing.T) {
	t.Setenv("WINGET_PAT", "")
	t.Setenv("GITHUB_TOKEN", "ordinary-workflow-token")
	t.Setenv("GH_TOKEN", "personal-token")
	err := runBuildCLI(t.Context(), newBase(), []string{
		"winget", "submit", "--tag", "v1.2.3", "--manifests", t.TempDir(),
	})
	require.ErrorContains(t, err, "set WINGET_PAT")
}

func TestHistoricSingleBuildKeepsLoggingFlagsWithoutReleaseOptions(t *testing.T) {
	err := runBuildCLI(t.Context(), newBase(), []string{
		"build-binary-single", "--log.level=info", "--log.colorMode=never", "--revision=invalid",
	})
	require.ErrorContains(t, err, "invalid source revision")
}

func TestBuildCLIEnvironmentFallbackAndFlagPrecedence(t *testing.T) {
	for _, test := range []struct {
		name, github, gh, want string
		flags                  []string
	}{
		{name: "GitHub token", github: "primary", gh: "fallback", want: "primary"},
		{name: "GH fallback", gh: "fallback", want: "fallback"},
		{name: "explicit flag", github: "primary", gh: "fallback", flags: []string{"--githubToken=explicit"}, want: "explicit"},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Setenv("GITHUB_TOKEN", test.github)
			t.Setenv("GH_TOKEN", test.gh)
			app := cli.NewApplication[rootCLIOptions]("check").WithErrorHandlerEnabled(false).
				WithHandler(func(_ context.Context, o rootCLIOptions) error {
					require.Equal(t, test.want, o.githubToken())
					return nil
				})
			require.NoError(t, app.CreateParseAndExecute(t.Context(), nil, test.flags...))
		})
	}
}

func TestBuildCLISelectionDefaultsAndRepeatedResources(t *testing.T) {
	b := newBase().build
	done := errors.New("parsed without building")
	app := cli.NewSimpleApplication("check").WithErrorHandlerEnabled(false).
		WithCommand(buildCommand("check", "Parse only", b, func(context.Context) error { return done }))
	require.ErrorIs(t, app.CreateParseAndExecute(t.Context(), nil, "check",
		"--os=linux,windows", "--arch=amd64,arm64", "--edition=generic,extended",
		"--includedResource=LICENSE", "--includedResource=NOTICE"), done)
	require.Equal(t, []string{"linux", "windows"}, b.oses.Strings())
	require.Equal(t, []string{"amd64", "arm64"}, b.archs.Strings())
	require.Equal(t, []string{"generic", "extended"}, b.editions.Strings())
	require.Equal(t, []string{"LICENSE", "NOTICE"}, b.archive.includedResources)
	require.Equal(t, "var/dist", b.dest)
	require.Equal(t, "bifroest", b.prefix)
}
