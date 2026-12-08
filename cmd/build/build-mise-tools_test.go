package main

import (
	"bytes"
	"context"
	"debug/buildinfo"
	"encoding/json"
	gos "os"
	goexec "os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/BurntSushi/toml"
	"github.com/engity-com/bifroest"
	"github.com/stretchr/testify/require"
)

func TestMiseTaskToolsUseTheSingleVersionCatalog(t *testing.T) {
	raw, err := gos.ReadFile("../../mise.tools.yaml")
	require.NoError(t, err)
	catalog, err := parseDependencyToolCatalog(raw)
	require.NoError(t, err)
	referenced := map[string]bool{}
	t.Run("mise.toml", func(t *testing.T) {
		raw, err := gos.ReadFile("../../mise.toml")
		require.NoError(t, err)
		type task struct {
			Tools map[string]any `toml:"tools"`
			Run   any            `toml:"run"`
		}
		var configuration struct {
			Vars struct {
				Import struct {
					File string `toml:"file"`
				} `toml:"_"`
			} `toml:"vars"`
			Tools         map[string]any  `toml:"tools"`
			Tasks         map[string]task `toml:"tasks"`
			TaskTemplates map[string]task `toml:"task_templates"`
		}
		_, err = toml.Decode(string(raw), &configuration)
		require.NoError(t, err)
		require.Equal(t, dependencyToolsPath, configuration.Vars.Import.File)
		require.Equal(t, map[string]any{"go": "{{ vars.tool_version_go }}"}, configuration.Tools, "only the Go installer prerequisite may be selected globally")
		require.NotEmpty(t, configuration.Tasks)
		for name, template := range configuration.TaskTemplates {
			configuration.Tasks["template/"+name] = template
		}
		for taskName, task := range configuration.Tasks {
			for tool, options := range task.Tools {
				t.Run(taskName+"/"+tool, func(t *testing.T) {
					require.Contains(t, catalog.versions, tool)
					version, ok := options.(string)
					if !ok {
						table, ok := options.(map[string]any)
						require.True(t, ok)
						version, ok = table["version"].(string)
						require.True(t, ok)
					}
					require.Equal(t, "{{ vars."+toolVersionPrefix+tool+" }}", version)
					referenced[tool] = true
				})
			}
			if len(task.Tools) != 0 || taskName == "build:var" {
				continue
			}
			run, ok := task.Run.([]any)
			require.True(t, ok, "%s must declare tools unless it only delegates to other tasks", taskName)
			for _, entry := range run {
				invocation, ok := entry.(map[string]any)
				require.True(t, ok, "%s contains an executable command without tools", taskName)
				require.NotEmpty(t, invocation["task"])
			}
		}
	})
	t.Run("file tasks", func(t *testing.T) {
		if _, err := gos.Stat("../../mise-tasks"); gos.IsNotExist(err) {
			return
		}
		require.NoError(t, filepath.WalkDir("../../mise-tasks", func(path string, entry gos.DirEntry, err error) error {
			if err != nil || entry.IsDir() {
				return err
			}
			raw, err := gos.ReadFile(path)
			require.NoError(t, err)
			var headers strings.Builder
			for line := range strings.SplitSeq(string(raw), "\n") {
				if header, ok := strings.CutPrefix(line, "#MISE "); ok {
					headers.WriteString(header + "\n")
				}
			}
			var task struct{ Tools map[string]any }
			_, err = toml.Decode(headers.String(), &task)
			require.NoError(t, err, path)
			for tool, options := range task.Tools {
				require.Contains(t, catalog.versions, tool, path)
				require.Equal(t, "{{ vars."+toolVersionPrefix+tool+" }}", options, path)
				referenced[tool] = true
			}
			return nil
		}))
	})
	require.Len(t, referenced, len(catalog.versions), "every catalog tool must be used by a task")
	for _, name := range []string{".tool-versions", "web/.tool-versions", ".github/mise.toml"} {
		_, err := gos.Stat(filepath.Join("..", "..", filepath.FromSlash(name)))
		require.ErrorIs(t, err, gos.ErrNotExist, "do not reintroduce a duplicate version catalog")
	}
}

func TestMiseWorkflowsHaveNoJobSpecificToolListsAndSaveTaskInstalls(t *testing.T) {
	for _, name := range []string{"build.yml", "ci.yml", "release.yml", "e2e.yml", "nanoserver.yml", "pr-update.yml", "dependencies.yml"} {
		for jobName, job := range readGoJobsWorkflowFile(t, name) {
			for _, step := range job.Steps {
				if step.Name == sourceBundleExtractionStepName || step.Name == sourceBundleBootstrapStepName {
					continue // The separately tested bootstrap runs before source-owned tasks exist.
				}
				require.NotContains(t, step.Run, "mise exec", "invoke task-owned tools directly")
				require.NotContains(t, step.Run, "mise -C web exec")
				require.NotRegexp(t, `\bmise(?: -C \S+)? install(?:\s|$)`, step.Run, "no workflow-owned tool installation")
				require.NotContains(t, step.Run, "mise.tools.yaml", "do not probe for legacy task support")
				require.NotEqual(t, "var/ci-workflow", step.With["path"], "use helpers from the selected source")
				if !strings.HasPrefix(step.Uses, "jdx/mise-action@") {
					continue
				}
				require.Empty(t, step.With["install_args"], name+"/"+jobName)
				require.Empty(t, step.With["tool_versions"], name+"/"+jobName)
				require.Empty(t, step.With["mise_toml"], name+"/"+jobName)
				require.NotEqual(t, "false", step.With["install"], "install the global Go prerequisite and register post-cache saving")
				require.Equal(t, "true", step.With["cache_save_post"], "include tools installed by later tasks")
				require.Contains(t, step.With["cache_key"], "mise.tools.yaml", "a catalog bump must invalidate the tool cache")
				require.NotContains(t, step.With["cache_key"], "install_args")
			}
		}
	}
}

func TestMiseBuildIsTheCentralEntryPointAndForwardsFlagsOnlyToGo(t *testing.T) {
	raw, err := gos.ReadFile("../../mise.toml")
	require.NoError(t, err)
	var configuration struct {
		Tasks map[string]struct {
			Alias       string   `toml:"alias"`
			Run         any      `toml:"run"`
			RawArgs     bool     `toml:"raw_args"`
			DependsPost []string `toml:"depends_post"`
		} `toml:"tasks"`
	}
	_, err = toml.Decode(string(raw), &configuration)
	require.NoError(t, err)
	task := configuration.Tasks["build"]
	require.Equal(t, "go run ./cmd/build build", task.Run)
	require.Equal(t, "build:all", task.Alias)
	require.True(t, task.RawArgs)
	require.Equal(t, []string{"build:docs"}, task.DependsPost)
	require.NotContains(t, configuration.Tasks, "build:go:local")
	require.NotContains(t, configuration.Tasks, "build:go")
	mise, err := goexec.LookPath("mise")
	if err != nil {
		t.Skip("MISE unavailable; structural guards still run")
	}
	// Even a MISE dry-run activates task environments. Exercise argument
	// forwarding with the real commands, but without provisioning tools or
	// creating the documentation venv inside the checkout.
	directory := t.TempDir()
	data := filepath.Join(directory, "data")
	var manifest bytes.Buffer
	require.NoError(t, toml.NewEncoder(&manifest).Encode(map[string]any{
		"tasks": map[string]any{
			"build": map[string]any{
				"alias": task.Alias, "run": task.Run,
				"raw_args": task.RawArgs, "depends_post": task.DependsPost,
			},
			"build:docs": map[string]any{"run": configuration.Tasks["build:docs"].Run},
		},
	}))
	require.NoError(t, gos.WriteFile(filepath.Join(directory, "mise.toml"), manifest.Bytes(), 0600))
	command := goexec.CommandContext(t.Context(), mise, "run", "--dry-run", "--skip-tools", "build", "--", "--sign", "--os=windows")
	command.Dir = directory
	command.Env = append(gos.Environ(),
		"MISE_CONFIG_DIR="+filepath.Join(directory, "config"),
		"MISE_GLOBAL_CONFIG_FILE="+filepath.Join(directory, "global.toml"),
		"MISE_SYSTEM_CONFIG_FILE="+filepath.Join(directory, "system.toml"),
		"MISE_CEILING_PATHS="+filepath.Dir(directory),
		"MISE_DATA_DIR="+data,
		"MISE_CACHE_DIR="+filepath.Join(directory, "cache"),
		"MISE_STATE_DIR="+filepath.Join(directory, "state"),
		"MISE_TRUSTED_CONFIG_PATHS="+directory,
		"MISE_AUTO_INSTALL=false",
		"MISE_YES=1",
	)
	output, err := command.CombinedOutput()
	require.NoError(t, err, string(output))
	require.Contains(t, string(output), "go run ./cmd/build build --sign")
	for line := range strings.SplitSeq(string(output), "\n") {
		if strings.Contains(line, "[build:docs]") {
			require.NotContains(t, line, "--sign", "documentation must not receive builder flags")
		}
	}
	require.NoDirExists(t, filepath.Join(directory, ".pyvenv"))
	require.NoDirExists(t, filepath.Join(data, "installs"))
}

func TestMiseNativeTaskParsingDoesNotInstallAnyTool(t *testing.T) {
	mise, err := goexec.LookPath("mise")
	if err != nil {
		t.Skip("MISE is required to check native task parsing")
	}
	root, err := filepath.Abs("../..")
	require.NoError(t, err)
	data := filepath.Join(t.TempDir(), "data")
	for _, directory := range []string{root, filepath.Join(root, ".github")} {
		command := goexec.CommandContext(t.Context(), mise, "-C", directory, "tasks", "ls", "--json", "--hidden")
		command.Env = append(gos.Environ(), "MISE_TRUSTED_CONFIG_PATHS="+root, "MISE_DATA_DIR="+data)
		var stderr strings.Builder
		command.Stderr = &stderr
		raw, err := command.Output()
		require.NoError(t, err, stderr.String())
		var tasks []struct {
			Name  string         `json:"name"`
			Tools map[string]any `json:"tools"`
			File  string         `json:"file"`
		}
		require.NoError(t, json.Unmarshal(raw, &tasks))
		parsed := map[string]map[string]any{}
		for _, task := range tasks {
			parsed[task.Name] = task.Tools
			tools, err := json.Marshal(task.Tools)
			require.NoError(t, err)
			require.NotContains(t, string(tools), "{{", "MISE itself must resolve all catalog references")
		}
		require.Equal(t, bifroest.ToolVersion("go"), parsed["ci:go:env"]["go"])
		require.Equal(t, bifroest.ToolVersion("bun"), parsed["test:go:native"]["bun"])
		require.Equal(t, map[string]any{"bun": bifroest.ToolVersion("bun")}, parsed["ci:group-binary-matrices"])
		require.Equal(t, bifroest.ToolVersion("sevenzip"), parsed["build:go:prepare-packages"]["sevenzip"])
		for _, task := range []string{"build", "build:go:binary", "build:go:package"} {
			require.Contains(t, parsed[task], "signtool")
			require.Contains(t, parsed[task], "azure_signing")
		}
		for _, name := range []string{"build:msi:compile", "build:msi:sign", "build:msi:verify"} {
			require.NotContains(t, parsed, name, "MSI execution belongs to Go, not a file task")
		}
		for name, tools := range parsed {
			require.NotContains(t, tools, "node", name+" must not require Node")
		}
	}
	_, err = gos.Stat(filepath.Join(data, "installs"))
	require.ErrorIs(t, err, gos.ErrNotExist)
}

func TestMiseWindowsAuthorizationTaskPreservesScopeAndCmdQuoting(t *testing.T) {
	raw, err := gos.ReadFile("../../mise.toml")
	require.NoError(t, err)
	var configuration struct {
		Tasks map[string]struct {
			Run any `toml:"run"`
		} `toml:"tasks"`
	}
	_, err = toml.Decode(string(raw), &configuration)
	require.NoError(t, err)
	require.Equal(t, `go test ./pkg/configuration ./pkg/authorization ./pkg/windowslocal ./pkg/environment ./pkg/service ./test/nanoserver/browserfixture -run "^(TestWindowsLocal.*|TestEnvironmentLocalWindows.*|TestPrivilegeLevel.*|TestLocalSessionPrivilegeToken.*|TestPrivilegeOwner.*|TestNativePrivilegeProbeRoundTrip|TestLocalWindowsAuthorizationAccountReplacement|TestLocalSAMIntegration|TestSIDMatching|TestMissingIdentity|TestNames|TestFieldsWithoutConfiguration|TestInvalidCredentials|TestAccountUnavailable|TestS4ULogonBuffer)$"`, configuration.Tasks["test:go:windows-local"].Run, "single quotes would be literal under cmd.exe and silently select no tests")
}

// Opt-in because this downloads a compiler and builds the licensing tool.
// An unusable ambient Go must never be used, even when it is first on PATH.
func TestMiseGoBackedInstallerUsesCatalogCompilerFromEmptyData(t *testing.T) {
	if gos.Getenv("BIFROEST_TEST_MISE_INSTALLS") != "1" {
		t.Skip("set BIFROEST_TEST_MISE_INSTALLS=1 for native installer integration")
	}
	mise, err := goexec.LookPath("mise")
	require.NoError(t, err)
	root := t.TempDir()
	for _, name := range []string{"mise.toml", dependencyToolsPath} {
		raw, err := gos.ReadFile(filepath.Join("..", "..", name))
		require.NoError(t, err)
		if name == "mise.toml" {
			var configuration struct {
				Tasks map[string]struct {
					Tools map[string]any `toml:"tools"`
				} `toml:"tasks"`
			}
			_, err := toml.Decode(string(raw), &configuration)
			require.NoError(t, err)
			single := configuration.Tasks["build:go:binary:single"].Tools
			probe, err := toml.Marshal(map[string]any{"tasks": map[string]any{"installer-probe": map[string]any{
				"tools": map[string]any{"go": single["go"], "go_licenses": single["go_licenses"]},
				"run":   "go-licenses --help",
			}}})
			require.NoError(t, err)
			raw = append(append(raw, '\n'), probe...)
		}
		require.NoError(t, gos.WriteFile(filepath.Join(root, name), raw, 0o600))
	}
	bin := filepath.Join(root, "ambient")
	require.NoError(t, gos.Mkdir(bin, 0o700))
	fakeGo, payload := "go", "#!/bin/sh\necho 'ambient Go must not be used' >&2\nexit 97\n"
	if runtime.GOOS == "windows" {
		fakeGo, payload = "go.exe", "not a Windows executable: ambient Go must not be used"
	}
	require.NoError(t, gos.WriteFile(filepath.Join(bin, fakeGo), []byte(payload), 0o700))
	data := filepath.Join(root, "data")
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Minute)
	defer cancel()
	command := goexec.CommandContext(ctx, mise, "run", "--quiet", "installer-probe")
	command.Dir = root
	for _, entry := range gos.Environ() {
		key, _, _ := strings.Cut(entry, "=")
		upper := strings.ToUpper(key)
		if (strings.HasPrefix(upper, "MISE_") && upper != "MISE_GITHUB_TOKEN") ||
			strings.HasPrefix(upper, "__MISE_") || upper == "PATH" || upper == "GOROOT" {
			continue
		}
		command.Env = append(command.Env, entry)
	}
	command.Env = append(command.Env,
		"PATH="+bin+string(filepath.ListSeparator)+gos.Getenv("PATH"),
		"MISE_DATA_DIR="+data,
		"MISE_CONFIG_DIR="+filepath.Join(root, "config"),
		"MISE_GLOBAL_CONFIG_FILE="+filepath.Join(root, "global.toml"),
		"MISE_SYSTEM_CONFIG_FILE="+filepath.Join(root, "system.toml"),
		"MISE_STATE_DIR="+filepath.Join(root, "state"),
		"MISE_CEILING_PATHS="+filepath.Dir(root),
		"MISE_TRUSTED_CONFIG_PATHS="+root,
		"GOOS=windows",
		"GOARCH=arm64",
		"CGO_ENABLED=1",
	)
	output, err := command.CombinedOutput()
	require.NoError(t, err, string(output))
	require.NotContains(t, string(output), "ambient Go must not be used")
	entries, err := gos.ReadDir(filepath.Join(data, "installs"))
	require.NoError(t, err)
	var installed []string
	for _, entry := range entries {
		if entry.IsDir() {
			installed = append(installed, entry.Name())
		}
	}
	require.ElementsMatch(t, []string{"go", "go-licenses"}, installed, "do not install unrelated task tools")
	raw, err := gos.ReadFile(filepath.Join(root, dependencyToolsPath))
	require.NoError(t, err)
	catalog, err := parseDependencyToolCatalog(raw)
	require.NoError(t, err)
	name := "go-licenses"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	info, err := buildinfo.ReadFile(filepath.Join(data, "installs", "go-licenses", strings.TrimPrefix(catalog.versions["go_licenses"].Value, "v"), "bin", name))
	require.NoError(t, err)
	require.Equal(t, "github.com/google/go-licenses/v2", info.Main.Path)
	require.Equal(t, "v"+strings.TrimPrefix(catalog.versions["go_licenses"].Value, "v"), info.Main.Version)
	require.Equal(t, "go"+catalog.versions["go"].Value, info.GoVersion, "the installer must use the catalog compiler, not system Go")
	settings := map[string]string{}
	for _, setting := range info.Settings {
		settings[setting.Key] = setting.Value
	}
	require.Equal(t, runtime.GOOS, settings["GOOS"], "the installed tool must run on the host, not the requested binary target")
	require.Equal(t, runtime.GOARCH, settings["GOARCH"])
	require.Equal(t, "0", settings["CGO_ENABLED"])
}
