package main

import (
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

type prConcurrencyGroup struct {
	Group            string `yaml:"group"`
	CancelInProgress string `yaml:"cancel-in-progress"`
	Queue            string `yaml:"queue"`
}

type prConcurrencyWorkflow struct {
	Name        string               `yaml:"name"`
	On          map[string]yaml.Node `yaml:"on"`
	Concurrency *prConcurrencyGroup  `yaml:"concurrency"`
	Jobs        map[string]struct {
		Uses        string              `yaml:"uses"`
		Concurrency *prConcurrencyGroup `yaml:"concurrency"`
		Strategy    struct {
			MaxParallel string `yaml:"max-parallel"`
		} `yaml:"strategy"`
	} `yaml:"jobs"`
}

func readPRConcurrencyWorkflow(t *testing.T, file string) prConcurrencyWorkflow {
	t.Helper()
	raw, err := os.ReadFile("../../.github/workflows/" + file)
	require.NoError(t, err)
	var workflow prConcurrencyWorkflow
	require.NoError(t, yaml.Unmarshal(raw, &workflow))
	return workflow
}

// These structured configuration guards do not execute GitHub's scheduler.
func TestPRWorkflowsShareDependabotQueue(t *testing.T) {
	const group = "${{ github.event_name == 'pull_request' && github.event.pull_request.user.login == 'dependabot[bot]' && " +
		"'bifroest-dependabot-pr' || format('{0}-{1}-{2}', github.workflow, github.event_name, github.event.pull_request.number || github.run_id) }}"
	names := map[string]bool{}
	for _, test := range []struct {
		file   string
		events []string
	}{
		{"ci.yml", []string{"pull_request", "workflow_call"}},
		{"codeql.yml", []string{"push", "pull_request", "schedule"}},
		{"e2e.yml", []string{"pull_request", "schedule", "workflow_dispatch"}},
		{"nanoserver.yml", []string{"pull_request", "workflow_dispatch"}},
	} {
		t.Run(test.file, func(t *testing.T) {
			workflow := readPRConcurrencyWorkflow(t, test.file)
			require.NotEmpty(t, workflow.Name)
			name := strings.ToLower(workflow.Name)
			require.NotContains(t, names, name, "GitHub concurrency groups are case-insensitive")
			names[name] = true
			require.ElementsMatch(t, test.events, prConcurrencyEventNames(workflow))
			pullRequest, exists := workflow.On["pull_request"]
			require.True(t, exists)
			var trigger struct {
				Types []string `yaml:"types"`
			}
			require.NoError(t, pullRequest.Decode(&trigger))
			if test.file == "codeql.yml" {
				require.Empty(t, trigger.Types, "CodeQL keeps the default PR events, including synchronize")
			} else {
				require.Contains(t, trigger.Types, "synchronize", "new PR commits must still be checked")
			}
			require.NotNil(t, workflow.Concurrency, "wait before the workflow schedules any jobs")
			if test.file == "ci.yml" {
				require.NotContains(t, trigger.Types, "labeled", "ordinary labels must not create skipped CI runs")
			}
			require.Equal(t,
				group,
				strings.Join(strings.Fields(workflow.Concurrency.Group), " "),
				"use the same queue for Dependabot PRs only, without serializing unrelated PRs and non-PR runs")
			require.Equal(t, "max", workflow.Concurrency.Queue, "retain all waiting runs up to the GitHub queue limit")
			require.Equal(t, "false", workflow.Concurrency.CancelInProgress, "older runs finish before newer runs start")
		})
	}
}

func TestDependabotBuildMatrixLimits(t *testing.T) {
	build := readPRConcurrencyWorkflow(t, "build.yml")
	const limit = "${{ github.event_name == 'pull_request' && github.event.pull_request.user.login == 'dependabot[bot]' && 2 || 256 }}"
	for _, name := range []string{"test-browser", "binary-container"} {
		t.Run(name, func(t *testing.T) {
			job, exists := build.Jobs[name]
			require.True(t, exists)
			require.Equal(t, limit, strings.Join(strings.Fields(job.Strategy.MaxParallel), " "),
				"limit only Dependabot PRs, not normal PRs or release builds")
		})
	}
}

func TestPRConcurrencyStaysInCallerWithoutCancellingReusableOrRelease(t *testing.T) {
	ci := readPRConcurrencyWorkflow(t, "ci.yml")
	release := readPRConcurrencyWorkflow(t, "release.yml")
	build := readPRConcurrencyWorkflow(t, "build.yml")
	require.ElementsMatch(t, []string{"workflow_call"}, prConcurrencyEventNames(build))
	require.Nil(t, build.Concurrency, "github.workflow in a reusable workflow names its caller; sharing its group would cancel the caller")
	for name, job := range build.Jobs {
		require.Nil(t, job.Concurrency, "reusable job %s must not compete with caller concurrency", name)
	}
	for _, caller := range []prConcurrencyWorkflow{ci, release} {
		job, exists := caller.Jobs["build"]
		require.True(t, exists)
		require.Equal(t, "./.github/workflows/build.yml", job.Uses)
		require.Nil(t, job.Concurrency, "the reusable call must not compete with workflow concurrency")
	}
	require.Nil(t, release.Concurrency, "new PR commits must never cancel release/publish runs")
	require.ElementsMatch(t, []string{"release", "workflow_dispatch"}, prConcurrencyEventNames(release))
	trigger := release.On["release"]
	var published struct {
		Types []string `yaml:"types"`
	}
	require.NoError(t, trigger.Decode(&published))
	require.Equal(t, []string{"published"}, published.Types)
}

func prConcurrencyEventNames(workflow prConcurrencyWorkflow) []string {
	names := make([]string, 0, len(workflow.On))
	for name := range workflow.On {
		names = append(names, name)
	}
	return names
}
