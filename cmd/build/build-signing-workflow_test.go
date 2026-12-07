package main

import (
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

func TestSigningLabelHasItsOwnOptionalWorkflowWithoutWeakeningPolicy(t *testing.T) {
	raw, err := os.ReadFile("../../.github/workflows/package-sign.yml")
	require.NoError(t, err)
	var workflow struct {
		On struct {
			PullRequest struct {
				Types []string `yaml:"types"`
			} `yaml:"pull_request"`
		} `yaml:"on"`
		Jobs map[string]struct {
			If          string            `yaml:"if"`
			Uses        string            `yaml:"uses"`
			Secrets     string            `yaml:"secrets"`
			Permissions map[string]string `yaml:"permissions"`
		} `yaml:"jobs"`
	}
	require.NoError(t, yaml.Unmarshal(raw, &workflow))
	require.Equal(t, []string{"labeled"}, workflow.On.PullRequest.Types)
	require.Len(t, workflow.Jobs, 1)
	job := workflow.Jobs["sign"]
	require.Equal(t, "./.github/workflows/ci.yml", job.Uses)
	require.Equal(t, "inherit", job.Secrets)
	require.Equal(t, "github.event.label.name == 'ci:package-sign' && "+
		"github.event.pull_request.draft == false && "+
		"github.event.pull_request.head.repo.full_name == github.repository", strings.Join(strings.Fields(job.If), " "))
	require.Equal(t, map[string]string{
		"contents": "write", "pull-requests": "read", "packages": "write", "id-token": "write",
	}, job.Permissions)
}

func TestBinaryJobScopesSigningMaterialOnceAndMapsConfigurationDirectly(t *testing.T) {
	job := readGoJobsWorkflow(t)["binary-host"]
	step := job.Steps[goJobsStepContaining(t, job, "mise run build:go:binary")]
	require.Empty(t, step.If, "the same Go invocation handles all platforms")
	require.Equal(t, "${{ inputs.package-sign == true && (matrix.os == 'darwin' || matrix.os == 'windows') && "+
		"format('{0}-signing', matrix.os) || 'build' }}", strings.Join(strings.Fields(job.Environment.Name), " "),
		"only opted-in native signers select their signing environment; ordinary/Linux builds use build")
	for environment, secret := range map[string]string{
		"BIFROEST_DARWIN_CERTIFICATE":                    "MACOS_DEVELOPER_ID_CERTIFICATE",
		"BIFROEST_DARWIN_CERTIFICATE_PASSWORD":           "MACOS_DEVELOPER_ID_CERTIFICATE_PASSWORD",
		"BIFROEST_DARWIN_INSTALLER_CERTIFICATE":          "MACOS_DEVELOPER_ID_INSTALLER_CERTIFICATE",
		"BIFROEST_DARWIN_INSTALLER_CERTIFICATE_PASSWORD": "MACOS_DEVELOPER_ID_INSTALLER_CERTIFICATE_PASSWORD",
		"BIFROEST_DARWIN_NOTARY_KEY":                     "MACOS_APP_STORE_CONNECT_KEY",
	} {
		require.Equal(t, "${{ secrets."+secret+" }}", step.Env[environment],
			"private material comes directly from the selected environment, without per-variable conditions")
	}
	for environment, variable := range map[string]string{
		"BIFROEST_DARWIN_SIGNING_IDENTITY":           "MACOS_SIGNING_IDENTITY",
		"BIFROEST_DARWIN_INSTALLER_SIGNING_IDENTITY": "MACOS_INSTALLER_SIGNING_IDENTITY",
		"BIFROEST_DARWIN_NOTARY_KEY_ID":              "MACOS_APP_STORE_CONNECT_KEY_ID",
		"BIFROEST_DARWIN_NOTARY_ISSUER_ID":           "MACOS_APP_STORE_CONNECT_ISSUER_ID",
	} {
		require.Equal(t, "${{ vars."+variable+" }}", step.Env[environment],
			"all public metadata comes from variables, not secrets")
	}
	for _, value := range step.Env {
		require.NotContains(t, value, "matrix.")
		require.NotContains(t, value, "&&")
		require.NotContains(t, value, "||")
	}
}

func TestSigningEnvironmentOptInIsFalseByDefaultAndExplicitForValidatedReleases(t *testing.T) {
	raw, err := os.ReadFile("../../.github/workflows/build.yml")
	require.NoError(t, err)
	var workflow struct {
		On struct {
			WorkflowCall struct {
				Inputs map[string]struct {
					Type    string `yaml:"type"`
					Default any    `yaml:"default"`
				} `yaml:"inputs"`
			} `yaml:"workflow_call"`
		} `yaml:"on"`
	}
	require.NoError(t, yaml.Unmarshal(raw, &workflow))
	request, exists := workflow.On.WorkflowCall.Inputs["package-sign"]
	require.True(t, exists)
	require.Equal(t, "boolean", request.Type)
	require.Equal(t, false, request.Default, "ordinary builds must not select a signing environment")

	pr := readGoJobsWorkflowFile(t, "ci.yml")["build"]
	require.Equal(t, "${{ needs.evaluate.outputs.package-sign == 'true' }}", pr.With["package-sign"],
		"PR opt-in must come from the evaluated ci:package-sign policy, not credential availability or artifact publication")

	releaseJobs := readGoJobsWorkflowFile(t, "release.yml")
	release := releaseJobs["build"]
	var releaseNeeds []string
	require.NoError(t, release.Needs.Decode(&releaseNeeds))
	require.ElementsMatch(t, []string{"evaluate", "source-bundle"}, releaseNeeds)
	require.Equal(t, "true", release.With["package-sign"], "the actual release workflow always requests signing")
	resolve := releaseJobs["evaluate"].Steps[goJobsStepContaining(t, releaseJobs["evaluate"], "Release ${release_tag} must be published")]
	require.Contains(t, resolve.Run, `gh api "repos/${GITHUB_REPOSITORY}/releases/tags/${release_tag}"`)
	require.Contains(t, resolve.Run, `if [[ "${draft}" != false || "${prerelease}" != "${expected_prerelease}" ]]`)

	for name, job := range readGoJobsWorkflow(t) {
		if name != "binary-host" {
			require.Empty(t, job.Environment.Name, "only the native binary job may select a signing environment")
		}
	}
}

func TestBinaryJobUsesEnvironmentWithoutCreatingDeployments(t *testing.T) {
	environment := readGoJobsWorkflow(t)["binary-host"].Environment
	require.NotNil(t, environment.Deployment, "disable automatic deployment records explicitly")
	require.False(t, *environment.Deployment, "builds and signing use environment configuration, not deployments")
}

func TestSigningEnvironmentSecretsAreExplicitlyAllowedThroughBothWorkflowCallers(t *testing.T) {
	raw, err := os.ReadFile("../../.github/workflows/build.yml")
	require.NoError(t, err)
	var workflow struct {
		On struct {
			WorkflowCall struct {
				Secrets map[string]struct {
					Required bool `yaml:"required"`
				} `yaml:"secrets"`
			} `yaml:"workflow_call"`
		} `yaml:"on"`
	}
	require.NoError(t, yaml.Unmarshal(raw, &workflow))
	secrets := []string{
		"MACOS_DEVELOPER_ID_CERTIFICATE",
		"MACOS_DEVELOPER_ID_CERTIFICATE_PASSWORD",
		"MACOS_DEVELOPER_ID_INSTALLER_CERTIFICATE",
		"MACOS_DEVELOPER_ID_INSTALLER_CERTIFICATE_PASSWORD",
		"MACOS_APP_STORE_CONNECT_KEY",
	}
	require.Len(t, workflow.On.WorkflowCall.Secrets, len(secrets), "declare only the required Apple secret names")
	for _, name := range secrets {
		declaration, exists := workflow.On.WorkflowCall.Secrets[name]
		require.True(t, exists, "declare %s for reusable workflow callers", name)
		require.False(t, declaration.Required, "ordinary unsigned builds must not require signing credentials")
	}
	for _, caller := range []string{"ci.yml", "release.yml"} {
		t.Run(caller, func(t *testing.T) {
			jobs := readGoJobsWorkflowFile(t, caller)
			for name, job := range jobs {
				if name != "build" {
					require.Empty(t, job.Secrets, "do not forward Apple credentials to unrelated jobs")
					continue
				}
				require.Len(t, job.Secrets, len(secrets), "allow only the five Apple secrets, not blanket inheritance")
				for _, secret := range secrets {
					require.Equal(t, "${{ secrets."+secret+" }}", job.Secrets[secret],
						"environment-only secrets also require explicit caller authorization; the selected environment supplies their values")
				}
			}
		})
	}
}
