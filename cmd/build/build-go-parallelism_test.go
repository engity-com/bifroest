package main

import (
	"bytes"
	"os"
	goexec "os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/BurntSushi/toml"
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
				`'gotestsum --format standard-verbose --jsonfile var/test-report/core.jsonl --junitfile var/test-report/core.xml -- -p={{env.GO_TEST_PARALLELISM | default(value="2")}} -tags={{env.GO_TEST_TAGS | default(value="")}} {% if env.GO_TEST_COUNT | default(value="") %}-count={{env.GO_TEST_COUNT}} {% endif %}./...'`,
				`'gotestsum --format standard-verbose --jsonfile var/test-report/alternatives.jsonl --junitfile var/test-report/alternatives.xml -- -p={{env.GO_TEST_PARALLELISM | default(value="2")}} -tags=local_build,local_kind,{{env.GO_TEST_TAGS | default(value="")}} {% if env.GO_TEST_COUNT | default(value="") %}-count={{env.GO_TEST_COUNT}} {% endif %}./pkg/alternatives'`,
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
		require.Empty(t, configuration.Env["GO_TEST_COUNT"], "%s must retain its test-result cache policy", job)
		for _, step := range configuration.Steps {
			require.Empty(t, step.Env["GO_TEST_COUNT"], "%s must not inherit the Windows-only override", job)
		}
	}
	step := jobs["test-host"].Steps[goJobsStepContaining(t, jobs["test-host"], "mise run test:go:native")]
	require.Equal(t, "mise run test:go:native", step.Run)
	require.Empty(t, step.If)
	require.False(t, step.ContinueOnError)
	require.Empty(t, jobs["test-host"].Env["GO_TEST_COUNT"], "the cache warm-up must not inherit a test execution option")
	require.Equal(t, "${{ matrix.os == 'windows' && '1' || '' }}", step.Env["GO_TEST_COUNT"])
}

func TestGoTestCountIsOptInAndPreservesBothBuildVariants(t *testing.T) {
	mise, err := goexec.LookPath("mise")
	if err != nil {
		t.Skip("MISE unavailable; structural task guards still run")
	}
	raw, err := os.ReadFile("../../mise.toml")
	require.NoError(t, err)
	var configuration struct {
		Tasks map[string]struct {
			Run any `toml:"run"`
		} `toml:"tasks"`
	}
	_, err = toml.Decode(string(raw), &configuration)
	require.NoError(t, err)

	for _, count := range []string{"", "1"} {
		t.Run("count="+count, func(t *testing.T) {
			directory := t.TempDir()
			var manifest bytes.Buffer
			require.NoError(t, toml.NewEncoder(&manifest).Encode(map[string]any{
				"tasks": map[string]any{"probe": map[string]any{"run": configuration.Tasks["test:go"].Run}},
			}))
			require.NoError(t, os.WriteFile(filepath.Join(directory, "mise.toml"), manifest.Bytes(), 0600))
			command := goexec.CommandContext(t.Context(), mise, "run", "--dry-run", "--skip-tools", "probe")
			command.Dir = directory
			command.Env = append(os.Environ(),
				"GO_TEST_COUNT="+count, "GO_TEST_PARALLELISM=3", "GO_TEST_TAGS=skip_generic_tests",
				"MISE_CONFIG_DIR="+filepath.Join(directory, "config"),
				"MISE_GLOBAL_CONFIG_FILE="+filepath.Join(directory, "global.toml"),
				"MISE_SYSTEM_CONFIG_FILE="+filepath.Join(directory, "system.toml"),
				"MISE_CEILING_PATHS="+filepath.Dir(directory),
				"MISE_DATA_DIR="+filepath.Join(directory, "data"),
				"MISE_CACHE_DIR="+filepath.Join(directory, "cache"),
				"MISE_STATE_DIR="+filepath.Join(directory, "state"),
				"MISE_TRUSTED_CONFIG_PATHS="+directory,
				"MISE_AUTO_INSTALL=false", "MISE_YES=1",
			)
			output, err := command.CombinedOutput()
			require.NoError(t, err, string(output))
			rendered := string(output)
			require.Equal(t, 2, strings.Count(rendered, "gotestsum --format standard-verbose"))
			require.Equal(t, 2, strings.Count(rendered, "-p=3"))
			require.Contains(t, rendered, "-tags=skip_generic_tests ")
			require.Contains(t, rendered, "-tags=local_build,local_kind,skip_generic_tests ")
			require.Contains(t, rendered, " ./...")
			require.Contains(t, rendered, " ./pkg/alternatives")
			if count == "" {
				require.NotContains(t, rendered, "-count", "default Linux/macOS test-result caching remains available")
			} else {
				require.Equal(t, 2, strings.Count(rendered, "-count=1 "))
			}
		})
	}
}
