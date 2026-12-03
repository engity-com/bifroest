package main

import (
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

func TestBinaryJobScopesSigningMaterialOnceAndMapsConfigurationDirectly(t *testing.T) {
	job := readGoJobsWorkflow(t)["binary-host"]
	step := job.Steps[goJobsStepContaining(t, job, "mise run build:go:binary")]
	require.Empty(t, step.If, "the same Go invocation handles all platforms")
	require.Equal(t, "${{ inputs.package-sign && (matrix.os == 'darwin' || matrix.os == 'windows') && "+
		"format('{0}-signing', matrix.os) || 'build' }}", strings.Join(strings.Fields(job.Environment.Name), " "),
		"only opted-in native signers select their signing environment; ordinary/Linux builds use build")
	for environment, secret := range map[string]string{
		"BIFROEST_DARWIN_CERTIFICATE":          "MACOS_DEVELOPER_ID_CERTIFICATE",
		"BIFROEST_DARWIN_CERTIFICATE_PASSWORD": "MACOS_DEVELOPER_ID_CERTIFICATE_PASSWORD",
		"BIFROEST_DARWIN_NOTARY_KEY":           "MACOS_APP_STORE_CONNECT_KEY",
	} {
		require.Equal(t, "${{ secrets."+secret+" }}", step.Env[environment],
			"private material comes directly from the selected environment, without per-variable conditions")
	}
	for environment, variable := range map[string]string{
		"BIFROEST_DARWIN_SIGNING_IDENTITY": "MACOS_SIGNING_IDENTITY",
		"BIFROEST_DARWIN_NOTARY_KEY_ID":    "MACOS_APP_STORE_CONNECT_KEY_ID",
		"BIFROEST_DARWIN_NOTARY_ISSUER_ID": "MACOS_APP_STORE_CONNECT_ISSUER_ID",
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

func TestBinaryJobUsesEnvironmentWithoutCreatingDeployments(t *testing.T) {
	environment := readGoJobsWorkflow(t)["binary-host"].Environment
	require.NotNil(t, environment.Deployment, "disable automatic deployment records explicitly")
	require.False(t, *environment.Deployment, "builds and signing use environment configuration, not deployments")
}

func TestSigningSecretsAreEnvironmentScopedRatherThanForwarded(t *testing.T) {
	raw, err := os.ReadFile("../../.github/workflows/build.yml")
	require.NoError(t, err)
	var workflow struct {
		On struct {
			WorkflowCall struct {
				Secrets map[string]any `yaml:"secrets"`
			} `yaml:"workflow_call"`
		} `yaml:"on"`
	}
	require.NoError(t, yaml.Unmarshal(raw, &workflow))
	require.Empty(t, workflow.On.WorkflowCall.Secrets, "environment secrets require no caller-side forwarding")
	raw, err = os.ReadFile("../../.github/workflows/release.yml")
	require.NoError(t, err)
	require.NotContains(t, string(raw), "MACOS_", "Apple credentials belong only in the darwin-signing environment")
}
