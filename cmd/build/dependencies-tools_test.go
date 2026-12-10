package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	gos "os"
	goexec "os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/BurntSushi/toml"
	"github.com/stretchr/testify/require"

	"github.com/engity-com/bifroest/internal/build/gotool"
)

const testToolCatalog = "# Keep comments and precision.\ntool_version_node: \"22.0.0\"\ntool_version_python: \"3.14\" # Python series\ntool_version_go_example: \"2.0.1\"\n"

func testSourceGuide(goVersion, bunVersion string) string {
	return fmt.Sprintf("# Offline build\r\n\r\n* [Go](https://go.dev/dl/) `%s`.\r\n* [Bun](https://bun.sh/docs/installation) `%s` — complete bundle only.\r\n", goVersion, bunVersion)
}

func testToolFiles() map[string][]byte {
	return map[string][]byte{
		dependencyToolsPath: []byte(testToolCatalog),
		dependencyMisePath:  []byte("[tool_alias]\ngo_example = \"go:github.com/google/go-licenses/v2\"\n[tasks.example]\nrun = \"must not execute\"\n"),
	}
}

func testToolResults() map[string]any {
	return map[string]any{
		"node":       map[string]any{"name": "node", "requested": "22.0.0", "bump": "26.13.1", "latest": "26.13.1"},
		"python":     map[string]any{"name": "python", "requested": "3.14", "bump": "3.15", "latest": "3.15.2"},
		"go_example": map[string]any{"name": "go_example", "requested": "2.0.1", "bump": nil, "latest": "2.0.1"},
	}
}

func TestParseDependencyToolCatalogRejectsInvalidEntries(t *testing.T) {
	for _, raw := range []string{
		"", "[]", "{}", "node: \"22.0.0\"", "tool_version_: \"1.0\"",
		"tool_version_node: 22", "tool_version_python: 3.14", "tool_version_node: null",
		"tool_version_node: [\"22.0.0\"]", "tool_version_node:\n  version: \"22.0.0\"",
		"tool_version_node: \"latest\"", "tool_version_node: \"^22\"", "tool_version_node: \"system\"",
		"tool_version_node: \"22.0.0\"\ntool_version_node: \"24.0.0\"",
		"tool_version_node: &version \"22.0.0\"\ntool_version_bun: *version",
		"tool_version_node: \"22.0.0\"\n---\ntool_version_bun: \"1.0.0\"",
	} {
		t.Run(raw, func(t *testing.T) {
			_, err := parseDependencyToolCatalog([]byte(raw))
			require.Error(t, err)
		})
	}
}

func TestApplyToolUpdatesUsesOnlyCatalogAndMiseBumps(t *testing.T) {
	files := testToolFiles()
	configuration := string(files[dependencyMisePath])
	var temporary string
	dependencies := &dependencies{miseCommand: func(_ context.Context, directory string, args ...string) ([]byte, error) {
		temporary = directory
		require.Equal(t, []string{"outdated", "--bump", "--json"}, args)
		raw, err := gos.ReadFile(filepath.Join(directory, "mise.toml"))
		require.NoError(t, err)
		var manifest map[string]any
		_, err = toml.Decode(string(raw), &manifest)
		require.NoError(t, err)
		require.Len(t, manifest, 2, "never copy tasks, environment, hooks, or settings into the temporary config")
		require.Equal(t, map[string]any{"go_example": "go:github.com/google/go-licenses/v2"}, manifest["tool_alias"])
		require.Equal(t, map[string]any{"node": "22.0.0", "python": "3.14", "go_example": "2.0.1"}, manifest["tools"])
		return json.Marshal(testToolResults())
	}}

	checks, err := dependencies.applyToolUpdates(t.Context(), files)

	require.NoError(t, err)
	require.Len(t, checks, 3)
	require.Equal(t, "go:github.com/google/go-licenses/v2", checks[0].source)
	require.False(t, checks[0].changed)
	require.True(t, checks[1].changed)
	require.True(t, checks[2].changed)
	require.Equal(t, strings.ReplaceAll(strings.ReplaceAll(testToolCatalog, `"22.0.0"`, `"26.13.1"`), `"3.14"`, `"3.15"`), string(files[dependencyToolsPath]))
	require.Equal(t, configuration, string(files[dependencyMisePath]))
	_, err = gos.Stat(temporary)
	require.ErrorIs(t, err, gos.ErrNotExist)
}

func TestApplyToolUpdatesNoOpRetainsExactBytes(t *testing.T) {
	files := testToolFiles()
	files[dependencyToolsPath] = []byte(strings.ReplaceAll(testToolCatalog, "\n", "\r\n"))
	previous := string(files[dependencyToolsPath])
	results := testToolResults()
	for _, value := range results {
		value.(map[string]any)["bump"] = nil
	}
	dependencies := &dependencies{miseCommand: func(context.Context, string, ...string) ([]byte, error) {
		return json.Marshal(results)
	}}
	checks, err := dependencies.applyToolUpdates(t.Context(), files)
	require.NoError(t, err)
	for _, check := range checks {
		require.False(t, check.changed)
	}
	require.Equal(t, previous, string(files[dependencyToolsPath]))
}

func TestToolUpdatesKeepWixWithinTheReviewedMajor(t *testing.T) {
	for _, latest := range []string{"5.0.2", "5.0.3", "7.0.1", "5.0.1", "5.0.3-preview", "not a version"} {
		t.Run(latest, func(t *testing.T) {
			files := map[string][]byte{
				dependencyToolsPath: []byte("tool_version_wix: \"5.0.2\"\n"),
				dependencyMisePath:  []byte("[tool_alias]\nwix = \"dotnet:wix\"\n"),
			}
			before := cloneDependencyToolFiles(files)
			dependencies := &dependencies{miseCommand: func(_ context.Context, _ string, args ...string) ([]byte, error) {
				switch args[0] {
				case "outdated":
					return []byte(`{"wix":{"name":"wix","requested":"5.0.2","bump":"7.0.1","latest":"7.0.1"}}`), nil
				case "latest":
					require.Equal(t, []string{"latest", "wix@5"}, args)
					return []byte(latest + "\n"), nil
				default:
					t.Fatalf("unexpected MISE command: %v", args)
					return nil, nil
				}
			}}
			checks, err := dependencies.applyToolUpdates(t.Context(), files)
			if latest != "5.0.2" && latest != "5.0.3" {
				require.Error(t, err)
				require.Equal(t, before, files)
				return
			}
			require.NoError(t, err)
			require.Len(t, checks, 1)
			require.Equal(t, latest, checks[0].current)
			require.Equal(t, latest != "5.0.2", checks[0].changed)
			require.Contains(t, strings.Join(checks[0].details, "\n"), "compatibility/EULA review")
			require.Contains(t, string(files[dependencyToolsPath]), `tool_version_wix: "`+latest+`"`)
		})
	}
}

func TestWixUpdatesWithNativeMiseWithoutInstallingTools(t *testing.T) {
	if gos.Getenv("BIFROEST_TEST_MISE_UPDATES") != "1" {
		t.Skip("set BIFROEST_TEST_MISE_UPDATES=1 for native MISE metadata integration")
	}
	files := map[string][]byte{
		dependencyToolsPath: []byte("tool_version_wix: \"5.0.2\"\n"),
		dependencyMisePath:  []byte("[tool_alias]\nwix = \"dotnet:wix\"\n"),
	}
	dependencies := &dependencies{miseCommand: func(ctx context.Context, directory string, args ...string) ([]byte, error) {
		raw, err := runDependencyMise(ctx, directory, args...)
		_, statErr := gos.Stat(filepath.Join(directory, "data", "installs"))
		require.ErrorIs(t, statErr, gos.ErrNotExist, "WiX version checks must never install tools")
		return raw, err
	}}
	checks, err := dependencies.applyToolUpdates(t.Context(), files)
	require.NoError(t, err)
	require.Len(t, checks, 1)
	require.True(t, strings.HasPrefix(checks[0].current, "5."))
}

func TestToolUpdatesKeepRequiredLiteralCompanionsInTheSamePlan(t *testing.T) {
	for _, bump := range []bool{false, true} {
		t.Run(fmt.Sprintf("bump=%t", bump), func(t *testing.T) {
			files := map[string][]byte{
				dependencyToolsPath:       []byte("tool_version_biome: \"2.6.3\"\ntool_version_bun: \"1.4.4\"\n"),
				dependencyMisePath:        []byte("[tool_alias]\nbiome = \"aqua:biomejs/biome\"\n"),
				"biome.json":              []byte("{\r\n  \"$schema\": \"https://biomejs.dev/schemas/2.6.0/schema.json\"\r\n}\r\n"),
				"web/package.json":        []byte("{\"packageManager\": \"bun@1.4.0\", \"scripts\": {\"test\": \"untouched\"}}\n"),
				dependencySourceGuidePath: []byte(testSourceGuide("1.27.4", "1.4.0")),
			}
			results := map[string]any{
				"biome": map[string]any{"name": "biome", "requested": "2.6.3", "bump": nil, "latest": "2.6.3"},
				"bun":   map[string]any{"name": "bun", "requested": "1.4.4", "bump": nil, "latest": "1.4.4"},
			}
			if bump {
				results["biome"].(map[string]any)["bump"] = "2.6.9"
				results["bun"].(map[string]any)["bump"] = "1.4.5"
			}
			dependencies := &dependencies{miseCommand: func(context.Context, string, ...string) ([]byte, error) {
				return json.Marshal(results)
			}}
			checks, err := dependencies.applyToolUpdates(t.Context(), files)
			require.NoError(t, err)
			require.Len(t, checks, 2)
			for _, check := range checks {
				require.True(t, check.changed, "repair stale literal companions even without a new tool version")
			}
			require.Equal(t, []string{dependencyToolsPath, "biome.json"}, checks[0].files)
			require.Equal(t, []string{dependencyToolsPath, "web/package.json", dependencySourceGuidePath}, checks[1].files)
			catalog, err := parseDependencyToolCatalog(files[dependencyToolsPath])
			require.NoError(t, err)
			require.Equal(t, "{\r\n  \"$schema\": \"https://biomejs.dev/schemas/"+catalog.versions["biome"].Value+"/schema.json\"\r\n}\r\n", string(files["biome.json"]))
			require.Equal(t, "{\"packageManager\": \"bun@"+catalog.versions["bun"].Value+"\", \"scripts\": {\"test\": \"untouched\"}}\n", string(files["web/package.json"]))
			require.Equal(t, testSourceGuide("1.27.4", catalog.versions["bun"].Value), string(files[dependencySourceGuidePath]))
			next, _, err := dependencyToolCompanionUpdates(catalog, files)
			require.NoError(t, err)
			require.Empty(t, next, "reconciliation is idempotent")
		})
	}
}

func TestInvalidToolCompanionsCannotPartiallyUpdateThePlan(t *testing.T) {
	for _, invalid := range []string{
		"", "not json", `{}`, `{"packageManager":"npm@1.0.0"}`,
		`{"packageManager":"bun@1.4.4","packageManager":"bun@1.4.5"}`,
	} {
		t.Run(invalid, func(t *testing.T) {
			files := map[string][]byte{
				dependencyToolsPath: []byte("tool_version_biome: \"2.6.3\"\ntool_version_bun: \"1.4.4\"\n"),
				dependencyMisePath:  []byte(""),
				"biome.json":        []byte(`{"$schema":"https://biomejs.dev/schemas/2.6.3/schema.json"}`),
				"web/package.json":  []byte(invalid),
			}
			original := map[string][]byte{}
			for path, raw := range files {
				original[path] = append([]byte{}, raw...)
			}
			dependencies := &dependencies{miseCommand: func(context.Context, string, ...string) ([]byte, error) {
				return []byte(`{"biome":{"name":"biome","requested":"2.6.3","bump":"2.6.9","latest":"2.6.9"},"bun":{"name":"bun","requested":"1.4.4","bump":"1.4.5","latest":"1.4.5"}}`), nil
			}}
			_, err := dependencies.applyToolUpdates(t.Context(), files)
			require.ErrorContains(t, err, "web/package.json")
			require.Equal(t, original, files, "no catalog or first companion published after a later companion failure")
		})
	}
}

func TestRepositoryToolCompanionsMatchTheCanonicalCatalog(t *testing.T) {
	files := map[string][]byte{}
	for _, path := range dependencyToolPaths() {
		raw, err := gos.ReadFile(filepath.Join("..", "..", filepath.FromSlash(path)))
		require.NoError(t, err)
		files[path] = raw
	}
	catalog, err := parseDependencyToolCatalog(files[dependencyToolsPath])
	require.NoError(t, err)
	updates, _, err := dependencyToolCompanionUpdates(catalog, files)
	require.NoError(t, err)
	require.Empty(t, updates, "literal references must never drift from the canonical tool catalog")
}

func TestApplyToolUpdatesRejectsPartialOrInvalidResultsAtomically(t *testing.T) {
	for _, tt := range []struct {
		name   string
		change func(map[string]any)
		raw    string
		err    error
	}{
		{name: "missing", change: func(results map[string]any) { delete(results, "python") }},
		{name: "extra", change: func(results map[string]any) { results["other"] = results["node"] }},
		{name: "wrong-name", change: func(results map[string]any) { results["python"].(map[string]any)["name"] = "other" }},
		{name: "wrong-request", change: func(results map[string]any) { results["python"].(map[string]any)["requested"] = "3.13" }},
		{name: "empty-bump", change: func(results map[string]any) { results["python"].(map[string]any)["bump"] = "" }},
		{name: "invalid-bump", change: func(results map[string]any) { results["python"].(map[string]any)["bump"] = "{{ exec(command='bad') }}" }},
		{name: "empty-latest", change: func(results map[string]any) { results["python"].(map[string]any)["latest"] = "" }},
		{name: "invalid-json", raw: "not JSON"},
		{name: "null", raw: "null"},
		{name: "command-error", err: errors.New("metadata lookup failed")},
	} {
		t.Run(tt.name, func(t *testing.T) {
			files := testToolFiles()
			original := string(files[dependencyToolsPath])
			var temporary string
			dependencies := &dependencies{miseCommand: func(_ context.Context, directory string, _ ...string) ([]byte, error) {
				temporary = directory
				results := testToolResults()
				if tt.change != nil {
					tt.change(results)
				}
				if tt.raw != "" || tt.err != nil {
					return []byte(tt.raw), tt.err
				}
				return json.Marshal(results)
			}}
			_, err := dependencies.applyToolUpdates(t.Context(), files)
			require.Error(t, err)
			require.Equal(t, original, string(files[dependencyToolsPath]), "no partial catalog update")
			_, err = gos.Stat(temporary)
			require.ErrorIs(t, err, gos.ErrNotExist)
		})
	}
}

func TestToolResolutionFailureCannotPublishAnyDependencyUpdate(t *testing.T) {
	writes := 0
	client := newDependencyTestGitHubClient(t, func(response http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodGet {
			writes++
			t.Errorf("unexpected write: %s %s", request.Method, request.URL.Path)
		}
		response.Header().Set("Content-Type", "application/json")
		switch {
		case request.URL.Path == "/repos/owner/repository":
			_, _ = response.Write([]byte(`{"default_branch":"main"}`))
		case request.URL.Path == "/repos/owner/repository/git/ref/heads/main":
			_, _ = response.Write([]byte(`{"object":{"sha":"base"}}`))
		case strings.HasPrefix(request.URL.Path, "/repos/owner/repository/contents/"):
			name := strings.TrimPrefix(request.URL.Path, "/repos/owner/repository/contents/")
			require.Equal(t, "base", request.URL.Query().Get("ref"))
			raw, err := gos.ReadFile(filepath.Join("..", "..", filepath.FromSlash(name)))
			require.NoError(t, err)
			_, _ = fmt.Fprintf(response, `{"type":"file","encoding":"base64","content":%q}`, base64.StdEncoding.EncodeToString(raw))
		default:
			t.Errorf("unexpected request: %s", request.URL.Path)
			http.NotFound(response, request)
		}
	})
	dependencies := newDependencies(newDependencyTestRepo(client).base)
	dependencies.miseCommand = func(context.Context, string, ...string) ([]byte, error) {
		return nil, errors.New("tool metadata unavailable")
	}
	err := dependencies.updatePrInRepository(t.Context(), "dependency-bot[bot]")
	require.ErrorContains(t, err, "tool metadata unavailable")
	require.Zero(t, writes, "no blobs, tree, branch, PR updates or closures after a tool lookup failure")
}

// Opt in explicitly: these checks use real upstream metadata and may inspect a
// Go source archive, but never install tools. The ordinary suite stays offline.
func TestToolUpdatesWithNativeMiseWithoutInstallingTools(t *testing.T) {
	if gos.Getenv("BIFROEST_TEST_MISE_UPDATES") != "1" {
		t.Skip("set BIFROEST_TEST_MISE_UPDATES=1 for native MISE metadata integration")
	}
	_, err := goexec.LookPath("mise")
	require.NoError(t, err)
	for _, name := range []string{"MISE_NODE_VERSION", "MISE_ENV", "MISE_CONFIG_FILE"} {
		t.Setenv(name, "must-not-affect-the-isolated-check")
	}
	files := testToolFiles()
	files[dependencyToolsPath] = append(files[dependencyToolsPath], []byte("tool_version_go: \"1.27.4\"\ntool_version_docker_cli: \"29.7.2\"\ntool_version_luacheck: \"1.2.0\"\n")...)
	files[dependencySourceGuidePath] = []byte(testSourceGuide("1.27.4", "1.4.5"))
	files[gotool.ReviewedLicensePath], err = gos.ReadFile(filepath.Join("..", "..", gotool.ReviewedLicensePath))
	require.NoError(t, err)
	files[dependencyMisePath] = []byte("[tool_alias]\ngo_example = \"go:github.com/google/go-licenses/v2\"\ndocker_cli = \"docker-cli\"\nluacheck = \"github:lunarmodules/luacheck\"\n")
	dependencies := &dependencies{miseCommand: func(ctx context.Context, directory string, args ...string) ([]byte, error) {
		raw, err := runDependencyMise(ctx, directory, args...)
		_, statErr := gos.Stat(filepath.Join(directory, "data", "installs"))
		require.ErrorIs(t, statErr, gos.ErrNotExist, "outdated must never install tools")
		return raw, err
	}}
	checks, err := dependencies.applyToolUpdates(t.Context(), files)
	require.NoError(t, err)
	require.Len(t, checks, 6, "include unchanged tools and aliased Go, Aqua and GitHub backends")
	require.Equal(t, "MISE go", checks[1].name)
	require.Contains(t, strings.Join(checks[1].details, "\n"), "Upstream `go/LICENSE` SHA-256:")
}
