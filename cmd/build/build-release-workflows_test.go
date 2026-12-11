package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/BurntSushi/toml"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

func TestDocumentationWorkflowsUseTheSameNativeBuild(t *testing.T) {
	raw, err := os.ReadFile("../../mise.toml")
	require.NoError(t, err)
	var config struct{ Tasks map[string]map[string]any }
	_, err = toml.Decode(string(raw), &config)
	require.NoError(t, err)
	for _, task := range []string{"install:docs", "build:docs", "serve:docs", "test:docs", "test:docs:artifact"} {
		require.Contains(t, config.Tasks, task)
		require.NotContains(t, config.Tasks[task]["tools"], "python", task)
		require.NotContains(t, config.Tasks[task]["tools"], "bun", task)
	}
	require.Equal(t, "docs/tooling", config.Tasks["install:docs"]["dir"])
	require.Equal(t, "go run ./cmd/docs build", config.Tasks["build:docs"]["run"])
	require.Equal(t, true, config.Tasks["build:docs"]["raw_args"])
	require.NotContains(t, config.Tasks, "docs")
	exec := config.Tasks["exec:docs"]
	require.Equal(t, "go run ./cmd/docs", exec["run"])
	require.Equal(t, true, exec["hide"])
	require.Equal(t, true, exec["quiet"])
	require.Contains(t, config.Tasks["test:docs:artifact"]["run"], "go test")

	for _, file := range []string{"ci.yml", "release.yml"} {
		job := readGoJobsWorkflowFile(t, file)["documentation"]
		install := goJobsStepContaining(t, job, "mise run install:docs")
		build := goJobsStepContaining(t, job, "mise run build:docs")
		deploy := goJobsStepContaining(t, job, "git init")
		require.Less(t, install, build)
		require.Less(t, build, deploy)
		require.Equal(t, "var/doc", job.Steps[deploy].WorkingDirectory)
		require.Contains(t, job.Steps[build].Run, `BIFROEST_DOCS_PREFIX="${mount}" mise run test:docs:artifact`)
		require.Less(t, strings.Index(job.Steps[build].Run, "mise run build:docs"),
			strings.Index(job.Steps[build].Run, "mise run test:docs:artifact"))
		if file == "ci.yml" {
			require.Less(t, goJobsStepContaining(t, job, "mise run test:docs"), build)
			require.Contains(t, job.Steps[build].Run, "/pr-${PR_NUMBER}/")
			require.Contains(t, job.Steps[deploy].If, "stage-publish == 'true'")
		} else {
			require.Less(t, goJobsStepContaining(t, job, "gh release download"), build)
			require.Contains(t, job.Steps[build].Run, `--version "${RELEASE_TAG}"`)
			require.Contains(t, job.Steps[build].Run, "--manifest var/release/bifroest-release-manifest.json")
			require.Contains(t, job.Steps[build].Run, "--assets var/release/assets.txt")
		}
	}
}

func TestDocumentationDoesNotGateIndependentReleaseJobs(t *testing.T) {
	jobs := readGoJobsWorkflowFile(t, "release.yml")
	for _, name := range []string{"description", "copr"} {
		job := jobs[name]
		var needs []string
		require.NoError(t, job.Needs.Decode(&needs))
		require.ElementsMatch(t, []string{"evaluate", "build", "source-bundle"}, needs)
		extract := job.Steps[goJobsStepContaining(t, job, "sha256sum")+1]
		require.Equal(t, "./.github/actions/source-bundle", extract.Uses)
		require.Equal(t, "backend", extract.With["profile"])
		require.Equal(t, "${{ needs.source-bundle.outputs.metadata }}", extract.With["bundle"])
		for _, step := range job.Steps {
			require.False(t, strings.HasPrefix(step.Uses, "actions/checkout@"))
		}
	}
	description := jobs["description"]
	require.Empty(t, description.If)
	require.Equal(t, map[string]string{"contents": "write"}, description.Permissions)
	update := description.Steps[goJobsStepContaining(t, description, "mise run release:update")]
	require.Equal(t, `mise run release:update -- "$RELEASE_TAG"`, update.Run)
	require.Equal(t, "${{ needs.evaluate.outputs.release_tag }}", update.Env["RELEASE_TAG"])

	copr := jobs["copr"]
	require.Equal(t, "${{ vars.COPR_ENABLED == 'true' && needs.build.result == 'success' }}", copr.If)
	require.Equal(t, map[string]string{"contents": "read"}, copr.Permissions)
	require.False(t, copr.ContinueOnError)
	require.Equal(t, "copr", copr.Environment.Name)
	require.NotNil(t, copr.Environment.Deployment)
	require.False(t, *copr.Environment.Deployment)
	require.NotContains(t, copr.Env, "COPR_WEBHOOK_URL")
	submit := copr.Steps[len(copr.Steps)-1]
	for _, step := range copr.Steps[:len(copr.Steps)-1] {
		require.NotContains(t, step.Env, "COPR_WEBHOOK_URL")
	}
	require.Equal(t, "${{ secrets.COPR_WEBHOOK_URL }}", submit.Env["COPR_WEBHOOK_URL"])
	require.Equal(t, "${{ needs.build.outputs.source-with-webui-bundle-sha256 }}", submit.Env["SOURCE_SHA256"])
	require.Equal(t, "${{ needs.evaluate.outputs.commit }}", submit.Env["RELEASE_REVISION"])
	require.NotContains(t, submit.Run, "COPR_WEBHOOK_URL")
	require.NotContains(t, submit.Run, "--dry-run")
}

func TestWinGetRunsAfterTheReleaseAssetsArePublished(t *testing.T) {
	job := readGoJobsWorkflowFile(t, "release.yml")["winget"]
	var needs []string
	require.NoError(t, job.Needs.Decode(&needs))
	require.ElementsMatch(t, []string{"evaluate", "build"}, needs)
	require.Empty(t, job.Uses)
	require.Equal(t, "ubuntu-latest", job.RunsOn)
	require.Contains(t, job.If, "needs.build.result == 'success'")
	require.Contains(t, job.If, "!contains(needs.evaluate.outputs.version, '-')")
	require.NotContains(t, job.If, "vars.")
	require.Equal(t, map[string]string{"contents": "read"}, job.Permissions)
	require.Empty(t, job.Secrets)
	require.Equal(t, "winget", job.Environment.Name)
	prepare := goJobsStepContaining(t, job, "mise run release:winget:prepare")
	submit := goJobsStepContaining(t, job, "mise run release:winget:submit")
	require.Less(t, prepare, submit)
	require.Equal(t, "${{ needs.evaluate.outputs.commit }}", job.Steps[prepare].Env["RELEASE_REVISION"])
	require.NotContains(t, job.Env, "WINGET_PAT")
	for i, step := range job.Steps {
		if i == submit {
			require.Equal(t, "${{ secrets.WINGET_PAT }}", step.Env["WINGET_PAT"])
		} else {
			require.NotContains(t, step.Env, "WINGET_PAT")
		}
	}
}

func TestReleaseSourceBuildKeepsTheMinimumToolchainAndPreparedWebUI(t *testing.T) {
	jobs := readGoJobsWorkflow(t)
	minimum := jobs["build-minimum-go"]
	require.Equal(t, "local", minimum.Env["GOTOOLCHAIN"])
	require.Equal(t, "1", minimum.Env["BIFROEST_SKIP_TOOL_VERSION_CHECKS"])
	var commands strings.Builder
	for _, step := range minimum.Steps {
		commands.WriteString(step.Run + "\n")
		if strings.HasPrefix(step.Uses, "actions/setup-go@") {
			require.Equal(t, "go.mod", step.With["go-version-file"])
			require.NotContains(t, step.With, "go-version")
		}
	}
	require.NotRegexp(t, `\bgo test\b|\bbun\b`, commands.String())
	require.Contains(t, commands.String(), "./build.sh --edition extended")
	require.Contains(t, commands.String(), "CGO_ENABLED=0 go build")
	browser := jobs["browser"]
	require.Less(t, goJobsStepContaining(t, browser, "run build:web"),
		goJobsStepContaining(t, browser, "mise run build:source-with-webui-bundle"))
	require.Contains(t, jobs["assemble"].Env, "BIFROEST_SOURCE_WITH_WEBUI_BUNDLE_SHA256")
	require.Contains(t, jobs["package"].Env, "BIFROEST_SOURCE_WITH_WEBUI_BUNDLE_SHA256")
	require.NotContains(t, jobs["assemble"].Env, "BIFROEST_SOURCE_WITH_WEBUI_BUNDLE_ARCHIVE")

	files, err := filepath.Glob("../../.github/workflows/*.yml")
	require.NoError(t, err)
	for _, path := range files {
		raw, err := os.ReadFile(path)
		require.NoError(t, err)
		var workflow struct {
			Jobs map[string]struct{ Env map[string]string }
		}
		require.NoError(t, yaml.Unmarshal(raw, &workflow))
		for name, job := range workflow.Jobs {
			for key, value := range job.Env {
				require.NotRegexp(t, `\$\{\{[^}]*\brunner\s*[.\[]`, value, "%s:%s:%s", path, name, key)
			}
		}
	}
}
