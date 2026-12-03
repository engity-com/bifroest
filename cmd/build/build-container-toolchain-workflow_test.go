package main

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestBinaryContainerWorkflowNeedsNoNodeHostBootstrap(t *testing.T) {
	job := readGoJobsWorkflow(t)["binary-container"]
	require.Equal(t, "${{ matrix.image }}", job.Container.Image)
	require.Equal(t, "${{ fromJSON(inputs.binary_container_matrix) }}", job.Strategy.Matrix)
	mise := -1
	for i, step := range job.Steps {
		require.Empty(t, step.Env["CGO_ENABLED"], "keep native compilation enabled in the prepared build image")
		require.NotContains(t, step.Run, "libatomic1:", "no host package installation for the removed Node runtime")
		if strings.HasPrefix(step.Uses, "jdx/mise-action@") {
			mise = i
			require.Regexp(t, `^jdx/mise-action@[0-9a-f]{40}$`, step.Uses)
		}
	}
	require.GreaterOrEqual(t, mise, 0)
	compile := goJobsStepContaining(t, job, "mise run build:go:binary")
	require.Greater(t, compile, mise)
	require.Equal(t, `mise run build:go:binary -- --os=${{ matrix.os }} --arch="${{ matrix.arch }}"`, job.Steps[compile].Run)
}

func TestGHCRJobContainersHaveRequiredPackageAccess(t *testing.T) {
	for _, file := range []string{"build.yml", "ci.yml"} {
		for name, job := range readGoJobsWorkflowFile(t, file) {
			if job.Container.Image == "" {
				continue
			}
			t.Run(file+"/"+name, func(t *testing.T) {
				expected := "read"
				if file == "build.yml" && name == "package" {
					expected = "write" // The gated release job also publishes packages.
				}
				require.Equal(t, expected, job.Permissions["packages"],
					"hosted runners automatically use the job token to authenticate GHCR pulls")
			})
		}
	}
}
