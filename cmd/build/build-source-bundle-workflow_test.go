package main

import (
	"crypto/sha256"
	"fmt"
	"os"
	goexec "os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

const sourceBundleExtractionStepName = "Verify and selectively extract source bundle"
const sourceBundleBootstrapStepName = "Provision the native archive bootstrap with MISE"

func assertSourceConsumer(t *testing.T, job goJobsWorkflowJob) {
	t.Helper()
	download, verified, extract := -1, -1, -1
	for i, step := range job.Steps {
		require.False(t, strings.HasPrefix(step.Uses, "actions/checkout@"))
		switch step.Name {
		case "Download snapshot bootstrap action":
			download = i
			require.Equal(t, "source-bundle-action", step.With["name"])
			require.Equal(t, ".github/actions/source-bundle", step.With["path"])
		case "Verify snapshot bootstrap action":
			verified = i
			require.Equal(t, "${{ fromJSON(needs.source-bundle.outputs.metadata).bootstrap-sha256 }}", step.Env["BOOTSTRAP_SHA256"])
			require.Contains(t, step.Run, `[[ "$BOOTSTRAP_SHA256" =~ ^[0-9a-f]{64}$ ]] || exit 1`,
				"metadata guards must also fail closed with macOS Bash 3")
			require.Contains(t, step.Run, "sha256sum")
			require.Contains(t, step.Run, "--check -")
			require.Contains(t, step.Run, ".github/actions/source-bundle/action.yml")
		case sourceBundleExtractionStepName:
			extract = i
			require.Equal(t, "./.github/actions/source-bundle", step.Uses)
			require.Equal(t, "${{ needs.source-bundle.outputs.metadata }}", step.With["bundle"])
			require.NotEmpty(t, step.With["profile"])
			require.Empty(t, step.Run, "all restore logic belongs to the composite action")
		default:
			if strings.HasPrefix(step.Uses, "./") || step.Name == "Install MISE" {
				require.NotEqual(t, -1, extract, "source-owned tasks/actions require extracted sources")
				require.Greater(t, i, extract)
			}
		}
	}
	require.NotEqual(t, -1, download)
	require.Greater(t, verified, download)
	require.Greater(t, extract, verified, "verify bootstrap code before executing a local action")
}

func TestBuildJobsUseOnlyTheImmutableSourceBundle(t *testing.T) {
	jobs := readGoJobsWorkflow(t)
	for name, job := range jobs {
		if name == "source-bundle" {
			continue
		}
		t.Run(name, func(t *testing.T) { assertSourceConsumer(t, job) })
	}
}

func TestEachPipelinePreparesOnceAndAllDownstreamBuildsUseItsSnapshot(t *testing.T) {
	consumers := map[string][]string{
		"ci.yml":         {"documentation"},
		"release.yml":    {"documentation", "description", "copr"},
		"e2e.yml":        {"runtime", "authorization", "pam", "darwin", "kind"},
		"nanoserver.yml": {"windows-local"},
	}
	for file, names := range consumers {
		t.Run(file, func(t *testing.T) {
			jobs := readGoJobsWorkflowFile(t, file)
			preparations := 0
			for _, job := range jobs {
				if job.Uses == "./.github/workflows/source-bundle.yml" {
					preparations++
				}
			}
			require.Equal(t, 1, preparations, "one immutable archive per pipeline, not one acquisition per consumer")
			for _, name := range names {
				job := jobs[name]
				assertSourceConsumer(t, job)
			}
			if file == "ci.yml" || file == "release.yml" {
				require.Equal(t, "${{ needs.source-bundle.outputs.metadata || '{}' }}", jobs["build"].With["source-bundle"],
					"failed preparation still reaches and fails the package gate via invalid metadata")
			}
		})
	}
}

func TestSourceBundleHandoffRejectsIncompleteOrUnsafeMetadata(t *testing.T) {
	bash, err := goexec.LookPath("bash")
	if err != nil {
		t.Skip("Bash is required to exercise the workflow metadata validator")
	}
	job := readGoJobsWorkflow(t)["source-bundle"]
	require.Empty(t, job.Uses, "the reusable build workflow must not acquire sources again")
	require.Len(t, job.Steps, 1)
	step := job.Steps[0]
	for name, value := range map[string]string{
		"SCHEMA": "schemaVersion", "FILE": "filename", "SHA256": "sha256", "EPOCH": "epoch", "BOOTSTRAP_SHA256": "bootstrap-sha256",
	} {
		require.Equal(t, "${{ fromJSON(inputs.source-bundle)."+value+" }}", step.Env[name])
	}
	for _, test := range []struct{ name, value string }{
		{}, {"SCHEMA", ""}, {"SCHEMA", "2"}, {"FILE", ""}, {"FILE", "../sources.tzst"},
		{"FILE", "bifroest-source-bundle.tzst\ninjected"},
		{"FILE", "bifroest-source-with-webui-bundle.tzst"}, {"FILE", "bifroest-source-bundle.zip"},
		{"FILE", "bifroest-v1.2.3-source-bundle.tzst"},
		{"SHA256", ""}, {"SHA256", strings.Repeat("A", 64)}, {"EPOCH", ""}, {"EPOCH", "-1"},
		{"BOOTSTRAP_SHA256", ""}, {"BOOTSTRAP_SHA256", "untrusted"},
	} {
		t.Run(test.name+"="+test.value, func(t *testing.T) {
			env := map[string]string{
				"SCHEMA": "1", "FILE": "bifroest-source-bundle.tzst",
				"SHA256": strings.Repeat("a", 64), "EPOCH": "1234567890",
				"BOOTSTRAP_SHA256": strings.Repeat("b", 64),
			}
			if test.name != "" {
				env[test.name] = test.value
			}
			// Bash 3 does not apply errexit to every failing compound command.
			// Metadata rejection must be explicit, not depend on set -e.
			script := strings.Replace(step.Run, "set -euo pipefail", "set -uo pipefail", 1)
			command := goexec.CommandContext(t.Context(), bash, "-c", script)
			for _, entry := range os.Environ() {
				name, _, _ := strings.Cut(entry, "=")
				if _, replaced := env[name]; !replaced {
					command.Env = append(command.Env, entry)
				}
			}
			for name, value := range env {
				command.Env = append(command.Env, name+"="+value)
			}
			raw, err := command.CombinedOutput()
			// Old tagged snapshots must remain consumable without renaming them.
			if test.name == "" || test.name == "FILE" && test.value == "bifroest-v1.2.3-source-bundle.tzst" {
				require.NoError(t, err, string(raw))
			} else {
				require.Error(t, err, string(raw))
			}
		})
	}
}

func TestSourceBundleActionOwnsTheVerifiedStreamingRestore(t *testing.T) {
	raw, err := os.ReadFile("../../.github/actions/source-bundle/action.yml")
	require.NoError(t, err)
	var action struct {
		Runs struct {
			Using string               `yaml:"using"`
			Steps []goJobsWorkflowStep `yaml:"steps"`
		} `yaml:"runs"`
	}
	require.NoError(t, yaml.Unmarshal(raw, &action))
	require.Equal(t, "composite", action.Runs.Using)
	require.Len(t, action.Runs.Steps, 3)
	download, bootstrap, extract := action.Runs.Steps[0], action.Runs.Steps[1], action.Runs.Steps[2]
	require.True(t, strings.HasPrefix(download.Uses, "actions/download-artifact@"))
	require.Equal(t, "${{ fromJSON(inputs.bundle).filename }}", download.With["name"])
	require.Equal(t, "false", bootstrap.With["install"])
	require.Equal(t, "false", bootstrap.With["cache"])
	require.Equal(t, "bash", extract.Shell)
	require.Contains(t, extract.Run, `--exclude-from="$exclude_file"`)
	require.NotContains(t, extract.Run, "--exclude=")
	unpack := strings.Index(extract.Run, `"$sevenzip" x -so`)
	verify := strings.Index(extract.Run, `"${checksum[@]}" --check -`)
	require.NotEqual(t, -1, verify)
	require.Greater(t, unpack, verify)
	require.Contains(t, extract.Run, `checksum=(sha256sum)`)
	require.Contains(t, extract.Run, `if [[ "${RUNNER_OS:-}" == macOS ]]; then checksum=(shasum -a 256); fi`)
	require.Contains(t, extract.Run, "Linux|macOS) sevenzip=7zz")
	require.Contains(t, extract.Run, "Windows) sevenzip=7z")
	require.Equal(t, "${{ fromJSON(inputs.bundle).sha256 }}", extract.Env["BUNDLE_SHA256"])
	require.Equal(t, "${{ inputs.profile }}", extract.Env["PROFILE"])
	for _, check := range []string{
		`test "$BUNDLE_SCHEMA" = 1`,
		`[[ "$BUNDLE_FILE" =~ ^bifroest-([A-Za-z0-9._-]+-)?source-bundle\.tzst$ ]]`,
		`[[ "$BUNDLE_SHA256" =~ ^[0-9a-f]{64}$ ]]`,
		`[[ "$BUNDLE_EPOCH" =~ ^[0-9]+$ ]]`,
		`[[ "$SEVENZIP_VERSION" =~ ^[0-9]+(\.[0-9]+)+$ ]]`,
	} {
		require.Contains(t, extract.Run, check+" || exit 1",
			"reject invalid metadata before any tool installation or extraction")
	}
	preparation := readGoJobsWorkflowFile(t, "source-bundle.yml")["bundle"]
	var upload goJobsWorkflowStep
	found := false
	for _, step := range preparation.Steps {
		if step.With["name"] == "source-bundle-action" {
			upload, found = step, true
		}
	}
	require.True(t, found)
	require.Equal(t, ".github/actions/source-bundle/action.yml", upload.With["path"])
	require.Equal(t, "true", upload.With["include-hidden-files"])
}

func TestMacOSSourceBootstrapsUseTheNativeChecksumTool(t *testing.T) {
	for file, names := range map[string][]string{
		"build.yml": {"test-host", "lint-go-host", "test-policy", "binary-host"},
		"e2e.yml":   {"darwin"},
	} {
		jobs := readGoJobsWorkflowFile(t, file)
		for _, name := range names {
			t.Run(file+"/"+name, func(t *testing.T) {
				step := jobs[name].Steps[goJobsStepContaining(t, jobs[name], `"${checksum[@]}" --check -`)]
				require.Equal(t, "Verify snapshot bootstrap action", step.Name)
				require.Contains(t, step.Run, `checksum=(sha256sum)`)
				require.Contains(t, step.Run, `if [[ "${RUNNER_OS:-}" == macOS ]]; then checksum=(shasum -a 256); fi`)
			})
		}
	}
}

func TestSourceBootstrapRejectsMissingOrChangedActionCode(t *testing.T) {
	bash, err := goexec.LookPath("bash")
	if err != nil {
		t.Skip("Bash is required to exercise the workflow bootstrap verifier")
	}
	if _, err := goexec.LookPath("sha256sum"); err != nil {
		t.Skip("sha256sum is required to exercise the workflow bootstrap verifier")
	}
	job := readGoJobsWorkflow(t)["browser"]
	var script string
	for _, step := range job.Steps {
		if step.Name == "Verify snapshot bootstrap action" {
			script = step.Run
		}
	}
	require.NotEmpty(t, script)
	action, err := os.ReadFile("../../.github/actions/source-bundle/action.yml")
	require.NoError(t, err)
	digest := fmt.Sprintf("%x", sha256.Sum256(action))
	for _, test := range []struct {
		name, digest string
		content      []byte
		valid        bool
	}{
		{name: "verified", digest: digest, content: action, valid: true},
		{name: "missing digest", content: action},
		{name: "malformed digest", digest: "not-a-digest", content: action},
		{name: "modified action", digest: digest, content: append(append([]byte(nil), action...), []byte("\n# changed\n")...)},
		{name: "missing action", digest: digest},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			if test.content != nil {
				target := filepath.Join(root, ".github", "actions", "source-bundle", "action.yml")
				require.NoError(t, os.MkdirAll(filepath.Dir(target), 0755))
				require.NoError(t, os.WriteFile(target, test.content, 0644))
			}
			command := goexec.CommandContext(t.Context(), bash, "-c", script)
			command.Dir = root
			command.Env = append(os.Environ(), "BOOTSTRAP_SHA256="+test.digest)
			raw, err := command.CombinedOutput()
			if test.valid {
				require.NoError(t, err, string(raw))
			} else {
				require.Error(t, err, string(raw))
			}
		})
	}
}

func TestDocumentationDeploymentInitializesOnlyItsBuiltOutput(t *testing.T) {
	job := readGoJobsWorkflowFile(t, "release.yml")["documentation"]
	deploy := job.Steps[goJobsStepContaining(t, job, "git init")]
	require.Equal(t, "var/doc", deploy.WorkingDirectory)
	require.Contains(t, deploy.Run, "git init --initial-branch=temp-deploy")
	require.Contains(t, deploy.Run, "git add -A")
	require.NotContains(t, deploy.Run, "git checkout")
	require.NotContains(t, deploy.Run, "git clone")
	require.NotContains(t, deploy.Run, "git fetch")
	require.Contains(t, deploy.Run, `git push origin "docs/v${VERSION}"`)
}

func TestReleaseDocumentationDownloadsAssetsWithoutAGitCheckout(t *testing.T) {
	bash, err := goexec.LookPath("bash")
	if err != nil {
		t.Skip("Bash is required to exercise release asset download")
	}
	job := readGoJobsWorkflowFile(t, "release.yml")["documentation"]
	step := job.Steps[goJobsStepContaining(t, job, "gh release download")]
	require.Equal(t, "${{ needs.evaluate.outputs.release_tag }}", step.Env["RELEASE_TAG"])
	const gh = `gh() {
  printf '%s\n' "$*" >> gh.calls
  case "$1" in
    release)
      test "$2" = download
      test "$3" = "$RELEASE_TAG"
      shift 3
      repository= pattern= directory=
      while [ "$#" -gt 0 ]; do
        case "$1" in
          --repo) repository="$2" ;;
          --pattern) pattern="$2" ;;
          --dir) directory="$2" ;;
          *) return 91 ;;
        esac
        shift 2
      done
      if [ "$repository" != "$GITHUB_REPOSITORY" ]; then
        echo 'A checkout-free release download needs the explicit workflow repository.' >&2
        return 92
      fi
      test "$pattern" = bifroest-release-manifest.json
      test "$directory" = var/release
      printf '{"fixture":true}\n' > "$directory/$pattern"
      ;;
    api)
      shift
      if [ "$1" = --paginate ]; then
        test "$2" = "repos/$GITHUB_REPOSITORY/releases/42/assets?per_page=100"
        test "$3" = --jq
        test "$4" = '.[].name'
        printf 'bifroest-release-manifest.json\nbifroest-checksums.txt\n'
      else
        test "$1" = "repos/$GITHUB_REPOSITORY/releases/tags/$RELEASE_TAG"
        test "$2" = --jq
        test "$3" = .id
        printf '42\n'
      fi
      ;;
    *) return 93 ;;
  esac
}
`
	for _, test := range []struct {
		name, run string
		valid     bool
	}{
		{"explicit-repository", step.Run, true},
		{"missing-repository", strings.ReplaceAll(step.Run, ` --repo "${GITHUB_REPOSITORY}"`, ""), false},
		{"wrong-repository", strings.ReplaceAll(step.Run, `--repo "${GITHUB_REPOSITORY}"`, `--repo other-owner/other-project`), false},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			command := goexec.CommandContext(t.Context(), bash, "--noprofile", "--norc", "-e", "-o", "pipefail", "-c", gh+test.run)
			command.Dir = root
			command.Env = append(os.Environ(),
				"GITHUB_REPOSITORY=fixture-owner/fixture-project", "RELEASE_TAG=v1.1.0",
				"GITHUB_TOKEN=", "GH_TOKEN=")
			output, err := command.CombinedOutput()
			require.NoDirExists(t, filepath.Join(root, ".git"), "release sources must stay checkout-free")
			if !test.valid {
				require.Error(t, err, string(output))
				require.Contains(t, string(output), "explicit workflow repository")
				require.NoFileExists(t, filepath.Join(root, "var/release/assets.txt"))
				return
			}
			require.NoError(t, err, string(output))
			manifest, err := os.ReadFile(filepath.Join(root, "var/release/bifroest-release-manifest.json"))
			require.NoError(t, err)
			require.JSONEq(t, `{"fixture":true}`, string(manifest))
			assets, err := os.ReadFile(filepath.Join(root, "var/release/assets.txt"))
			require.NoError(t, err)
			require.Equal(t, "bifroest-release-manifest.json\nbifroest-checksums.txt\n", string(assets))
			calls, err := os.ReadFile(filepath.Join(root, "gh.calls"))
			require.NoError(t, err)
			require.Len(t, strings.Split(strings.TrimSpace(string(calls)), "\n"), 3)
		})
	}
}
