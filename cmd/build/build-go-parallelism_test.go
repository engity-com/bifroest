package main

import (
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestGoTestTasksBoundPackageParallelismWithoutReducingChecks(t *testing.T) {
	raw, err := os.ReadFile("../../mise.toml")
	require.NoError(t, err)
	for _, tt := range []struct {
		name     string
		commands []string
	}{
		{
			name: "test:go",
			commands: []string{
				`'gotestsum --format standard-verbose --jsonfile var/test-report/core.jsonl --junitfile var/test-report/core.xml -- -p={{env.GO_TEST_PARALLELISM | default(value="2")}} -tags={{env.GO_TEST_TAGS | default(value="")}} ./...'`,
				`'gotestsum --format standard-verbose --jsonfile var/test-report/alternatives.jsonl --junitfile var/test-report/alternatives.xml -- -p={{env.GO_TEST_PARALLELISM | default(value="2")}} -tags=local_build,local_kind,{{env.GO_TEST_TAGS | default(value="")}} ./pkg/alternatives'`,
			},
		},
		{
			name: "test:go:coverage",
			commands: []string{
				`'gotestsum --format standard-verbose --jsonfile var/test-report/core.jsonl --junitfile var/test-report/core.xml -- -p={{env.GO_TEST_PARALLELISM | default(value="2")}} -tags={{env.GO_TEST_TAGS | default(value="")}} -covermode atomic -coverprofile=var/profile.cov ./...'`,
				`'gotestsum --format standard-verbose --jsonfile var/test-report/alternatives.jsonl --junitfile var/test-report/alternatives.xml -- -p={{env.GO_TEST_PARALLELISM | default(value="2")}} -tags=local_build,local_kind,{{env.GO_TEST_TAGS | default(value="")}} ./pkg/alternatives'`,
			},
		},
		{
			name: "test:go:race",
			commands: []string{
				`'gotestsum --format standard-verbose --jsonfile var/test-report/race.jsonl --junitfile var/test-report/race.xml -- -p={{env.GO_TEST_PARALLELISM | default(value="2")}} -tags={{env.GO_TEST_TAGS | default(value="")}} -race ./...'`,
			},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, rest, found := strings.Cut(string(raw), `[tasks."`+tt.name+`"]`)
			require.True(t, found, "required MISE task %s", tt.name)
			body, _, _ := strings.Cut(rest, "\n[tasks.")
			require.Contains(t, body, `depends = ["build:var"]`)
			require.Equal(t, len(tt.commands), strings.Count(body, "'gotestsum "), "guard every Go test invocation, including the local_build/local_kind variant")
			require.NotContains(t, body, "--rerun-fails", "test failures must not be retried")
			for _, command := range tt.commands {
				require.Contains(t, body, command, "keep the bounded, overridable default and existing test scope/options")
			}
		})
	}
}

func TestGoTestReporterIsPinnedThroughMise(t *testing.T) {
	versions, err := os.ReadFile("../../mise.tools.yaml")
	require.NoError(t, err)
	catalog, err := parseDependencyToolCatalog(versions)
	require.NoError(t, err)
	require.Equal(t, "1.13.0", catalog.versions["gotestsum"].Value)
	configuration, err := os.ReadFile("../../mise.toml")
	require.NoError(t, err)
	require.Contains(t, string(configuration), `gotestsum = "aqua:gotestyourself/gotestsum"`)
}

func TestGoWorkflowBoundsWindowsParallelismAndSelectsPortableTestsExplicitly(t *testing.T) {
	jobs := readGoJobsWorkflow(t)
	require.Equal(t, "2", jobs["test-host"].Env["GO_TEST_PARALLELISM"])
	require.Equal(t, "${{ matrix.os != 'linux' && 'skip_generic_tests' || '' }}", jobs["test-host"].Env["GO_TEST_TAGS"])
	for _, job := range []string{"test-container", "test-race", "test-static", "test-browser"} {
		configuration, found := jobs[job]
		require.True(t, found)
		require.Empty(t, configuration.Env["GO_TEST_PARALLELISM"], "%s must retain the bounded default", job)
		require.Empty(t, configuration.Env["GO_TEST_TAGS"], "%s must retain generic tests", job)
	}
	step := jobs["test-host"].Steps[goJobsStepContaining(t, jobs["test-host"], "mise run test:go:native")]
	require.Equal(t, "mise run test:go:native", step.Run)
	require.Empty(t, step.If)
	require.False(t, step.ContinueOnError)
}
