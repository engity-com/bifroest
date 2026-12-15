package main

import (
	"go/ast"
	gobuild "go/build"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"testing"

	"github.com/BurntSushi/toml"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

func TestSkipGenericTestsExcludesOnlyTheSelectedPortableTestsOnEveryPlatform(t *testing.T) {
	packages := map[string][]string{
		"pkg/service": {
			"TestManagementAccessSSHRecursiveAndTemplateMatrix",
			"TestManagementAccessHTTPAndWebSocketReadMatrix",
			"TestForcedManagementSessionReadIntersectsFiltersAndWithholdsExtraMetadata",
			"TestForcedManagementAuditReadPagesWithoutCliAndCannotCrossOperation",
			"TestRecordingSessionScopeSelectsTheWholeDatasetAndDoesNotBecomeAQueryHint",
			"TestAuditOverviewPreservesTransferPolicyPrivateProjectionAndFlowScope",
		},
		"pkg/transporttls": {
			"TestACMEWithEmbeddedPebbleIssuesRenewsAndRestartsOffline",
		},
		"internal/build/charts": {
			"TestProjectChartWithRealHelm",
			"TestProjectChartRejectsUnsafeValuesWithRealHelm",
			"TestProjectChartRejectsIncompatibleOperatingSystemSettings",
		},
		"cmd/build": nil,
	}
	for _, platform := range []string{"linux", "darwin", "windows"} {
		for directory, selected := range packages {
			t.Run(platform+"/"+directory, func(t *testing.T) {
				full := genericTestDeclarations(t, directory, platform, false)
				native := genericTestDeclarations(t, directory, platform, true)
				var excluded []string
				for name := range full {
					if !native[name] {
						excluded = append(excluded, name)
					}
				}
				require.ElementsMatch(t, selected, excluded, "the tag must not remove shared helpers or additional tests")
				for name := range native {
					require.True(t, full[name], "the tag must not substitute a different test/helper")
				}
			})
		}
	}
}

func genericTestDeclarations(t *testing.T, directory, platform string, skip bool) map[string]bool {
	t.Helper()
	directory = filepath.Join("../..", directory)
	context := gobuild.Default
	context.GOOS, context.GOARCH, context.CgoEnabled = platform, "amd64", false
	context.BuildTags = nil
	if skip {
		context.BuildTags = []string{"skip_generic_tests"}
	}
	pkg, err := context.ImportDir(directory, 0)
	require.NoError(t, err)
	result := map[string]bool{}
	for _, name := range append(pkg.TestGoFiles, pkg.XTestGoFiles...) {
		file, err := parser.ParseFile(token.NewFileSet(), filepath.Join(directory, name), nil, parser.SkipObjectResolution)
		require.NoError(t, err)
		for _, declaration := range file.Decls {
			if function, ok := declaration.(*ast.FuncDecl); ok && function.Recv == nil {
				result[function.Name.Name] = true
			}
		}
	}
	return result
}

func TestNativeGoCacheWarmupIsMainOnlyAndMatchesHostTestInputs(t *testing.T) {
	raw, err := os.ReadFile("../../.github/workflows/go-cache.yml")
	require.NoError(t, err)
	var workflow struct {
		On          map[string]any    `yaml:"on"`
		Permissions map[string]string `yaml:"permissions"`
		Concurrency struct {
			Group  string `yaml:"group"`
			Cancel bool   `yaml:"cancel-in-progress"`
		} `yaml:"concurrency"`
	}
	require.NoError(t, yaml.Unmarshal(raw, &workflow))
	require.Len(t, workflow.On, 2)
	require.Contains(t, workflow.On, "workflow_dispatch")
	require.Equal(t, map[string]any{"branches": []any{"main"}}, workflow.On["push"])
	require.Equal(t, map[string]string{"contents": "read"}, workflow.Permissions)
	require.Equal(t, "go-cache-${{ github.ref }}", workflow.Concurrency.Group)
	require.True(t, workflow.Concurrency.Cancel)

	jobs := readGoJobsWorkflowFile(t, "go-cache.yml")
	require.Len(t, jobs, 2, "warm caches without running the release/package pipeline")
	require.Equal(t, "github.ref == 'refs/heads/main'", jobs["source-bundle"].If)
	require.Equal(t, "./.github/workflows/source-bundle.yml", jobs["source-bundle"].Uses)
	warm, host := jobs["warm"], readGoJobsWorkflow(t)["test-host"]
	require.Equal(t, "source-bundle", warm.Needs.Value)
	require.Equal(t, "${{ matrix.runner }}", warm.RunsOn)
	require.NotNil(t, warm.Strategy.FailFast)
	require.False(t, *warm.Strategy.FailFast)
	require.Equal(t, map[string]any{"include": []any{
		map[string]any{"os": "darwin", "runner": "macos-latest"},
		map[string]any{"os": "windows", "runner": "windows-latest"},
	}}, warm.Strategy.Matrix)
	require.Equal(t, host.Env, warm.Env)
	warmCache := warm.Steps[goJobsStepContaining(t, warm, "ci:go:warm")-1]
	var hostCache goJobsWorkflowStep
	var extraction goJobsWorkflowStep
	for _, step := range host.Steps {
		if step.Uses == "./.github/actions/cache-go" {
			hostCache = step
		}
	}
	for _, step := range warm.Steps {
		if step.Uses == "./.github/actions/source-bundle" {
			extraction = step
		}
	}
	require.Equal(t, hostCache, warmCache, "cache paths, scope and context must match the consumer")
	require.Equal(t, host.Steps[goJobsStepContaining(t, host, `checksum=(sha256sum)`)], warm.Steps[goJobsStepContaining(t, warm, `checksum=(sha256sum)`)])
	require.Equal(t, "${{ needs.source-bundle.outputs.metadata }}", extraction.With["bundle"])
	require.Equal(t, "backend", extraction.With["profile"])
	for _, step := range warm.Steps {
		require.False(t, step.ContinueOnError)
		require.Empty(t, step.If)
		require.NotContains(t, step.Uses, "actions/checkout@", "warm the verified vendored snapshot, not a module-cache checkout")
	}
}

func TestGoCacheWarmupCompilesBothVariantsWithoutSelectingAnyTests(t *testing.T) {
	raw, err := os.ReadFile("../../mise.toml")
	require.NoError(t, err)
	var configuration struct {
		Tasks map[string]struct {
			Tools map[string]any `toml:"tools"`
			Run   any            `toml:"run"`
		} `toml:"tasks"`
	}
	_, err = toml.Decode(string(raw), &configuration)
	require.NoError(t, err)
	warm := configuration.Tasks["ci:go:warm"]
	require.Equal(t, map[string]any{"go": "{{ vars.tool_version_go }}"}, warm.Tools)
	require.Equal(t, []any{
		`go test -p={{env.GO_TEST_PARALLELISM | default(value="2")}} -tags={{env.GO_TEST_TAGS | default(value="")}} -run="^$" ./...`,
		`go test -p={{env.GO_TEST_PARALLELISM | default(value="2")}} -tags=local_build,local_kind,{{env.GO_TEST_TAGS | default(value="")}} -run="^$" ./pkg/alternatives`,
	}, warm.Run)
}
