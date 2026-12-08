// SPDX-License-Identifier: Apache-2.0

package main

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func testNugetToolFiles() map[string][]byte {
	var configuration strings.Builder
	configuration.WriteString("# Keep task configuration and comments.\n")
	for _, tool := range dependencyNugetTools {
		variable := "{{ vars.tool_version_" + tool.name + " }}"
		fmt.Fprintf(&configuration, "[task_templates.\"windows-build\".tools.%s]\nversion = %q\nurl = %q\nformat = \"zip\"\nbin_path = \"old/path\" # Keep this comment.\nchecksum = \"sha256:%s\"\n\n",
			tool.name, variable, tool.packageURL(variable), strings.Repeat("0", 64))
	}
	configuration.WriteString("[tasks.example]\nrun = \"never execute\"\n")
	return map[string][]byte{
		dependencyToolsPath: []byte("tool_version_signtool: \"10.0.26100.9457\"\ntool_version_azure_signing: \"1.0.150\"\ntool_version_biome: \"2.6.9\"\n"),
		dependencyMisePath:  []byte(configuration.String()),
		"biome.json":        []byte("{\"$schema\":\"https://biomejs.dev/schemas/2.6.9/schema.json\"}\n"),
	}
}

func testNugetToolResults() map[string]any {
	return map[string]any{
		"signtool":      map[string]any{"name": "signtool", "requested": "10.0.26100.9457", "bump": "10.0.28000.3231", "latest": "10.0.28000.3231"},
		"azure_signing": map[string]any{"name": "azure_signing", "requested": "1.0.150", "bump": "1.0.151", "latest": "1.0.151"},
		"biome":         map[string]any{"name": "biome", "requested": "2.6.9", "bump": "2.6.10", "latest": "2.6.10"},
	}
}

func testNugetToolPackage(t *testing.T, tool dependencyNugetTool, version, payload string, extra map[string]string) []byte {
	t.Helper()
	members := map[string]string{
		tool.packageID + ".nuspec": fmt.Sprintf("<package><metadata><id>%s</id><version>%s</version></metadata></package>", tool.packageID, version),
		payload:                    "synthetic payload; never executed",
	}
	for name, content := range extra {
		members[name] = content
	}
	names := make([]string, 0, len(members))
	for name := range members {
		names = append(names, name)
	}
	slices.Sort(names)
	var raw bytes.Buffer
	archive := zip.NewWriter(&raw)
	for _, name := range names {
		file, err := archive.Create(name)
		require.NoError(t, err)
		_, err = file.Write([]byte(members[name]))
		require.NoError(t, err)
	}
	require.NoError(t, archive.Close())
	return raw.Bytes()
}

func TestToolUpdatesReconcileNugetVersionsHashesAndLayoutsAtomically(t *testing.T) {
	for _, bump := range []bool{false, true} {
		t.Run(fmt.Sprintf("bump=%t", bump), func(t *testing.T) {
			files, results := testNugetToolFiles(), testNugetToolResults()
			files[dependencyMisePath] = bytes.ReplaceAll(files[dependencyMisePath], []byte("\n"), []byte("\r\n"))
			if !bump {
				for _, raw := range results {
					result := raw.(map[string]any)
					result["latest"], result["bump"] = result["requested"], nil
				}
			}
			archives := map[string][]byte{}
			directories := map[string]string{"signtool": "bin/10.0.28000.0/x64", "azure_signing": "bin/x64"}
			for _, tool := range dependencyNugetTools {
				version := results[tool.name].(map[string]any)["latest"].(string)
				executable := "signtool.exe"
				if tool.name == "azure_signing" {
					executable = "Azure.CodeSigning.Dlib.dll"
				}
				archives[tool.packageURL(version)] = testNugetToolPackage(t, tool, version, directories[tool.name]+"/"+executable, nil)
			}
			dependencies := &dependencies{
				miseCommand: func(context.Context, string, ...string) ([]byte, error) { return json.Marshal(results) },
				toolHTTPClient: testConptyHTTPClient(t, func(request *http.Request) ([]byte, int) {
					raw, exists := archives[request.URL.String()]
					require.True(t, exists, request.URL.String())
					return raw, http.StatusOK
				}),
			}

			checks, err := dependencies.applyToolUpdates(t.Context(), files)

			require.NoError(t, err)
			configuration := string(files[dependencyMisePath])
			require.Contains(t, configuration, "# Keep task configuration and comments.\r\n")
			require.Contains(t, configuration, "[tasks.example]\r\nrun = \"never execute\"\r\n")
			for _, check := range checks {
				if check.name == "MISE biome" {
					continue
				}
				require.True(t, check.changed, "repair package pins even if the version was already bumped")
				require.Contains(t, check.files, dependencyMisePath)
				name := strings.TrimPrefix(check.name, "MISE ")
				require.Contains(t, configuration, `bin_path = "`+directories[name]+`" # Keep this comment.`+"\r\n")
				for _, tool := range dependencyNugetTools {
					if tool.name == name {
						raw := archives[tool.packageURL(check.current)]
						digest := fmt.Sprintf("%x", sha256.Sum256(raw))
						require.Contains(t, configuration, `checksum = "sha256:`+digest+`"`)
						require.Contains(t, strings.Join(check.details, "\n"), digest)
					}
				}
			}
			for _, raw := range results {
				result := raw.(map[string]any)
				result["requested"], result["bump"] = result["latest"], nil
			}
			before := cloneDependencyToolFiles(files)
			checks, err = dependencies.applyToolUpdates(t.Context(), files)
			require.NoError(t, err)
			require.Equal(t, before, files, "reconciliation is byte-for-byte idempotent")
			for _, check := range checks {
				require.False(t, check.changed)
			}
		})
	}
}

func cloneDependencyToolFiles(files map[string][]byte) map[string][]byte {
	result := make(map[string][]byte, len(files))
	for name, raw := range files {
		result[name] = bytes.Clone(raw)
	}
	return result
}

func TestInvalidNugetToolPackagesCannotPartiallyUpdateThePlan(t *testing.T) {
	for _, failure := range []string{
		"download", "not zip", "wrong id", "wrong version", "missing payload",
		"ambiguous payload", "duplicate metadata", "oversized metadata",
		"missing pin", "changed url", "unsupported quoting", "later package",
	} {
		t.Run(failure, func(t *testing.T) {
			files := testNugetToolFiles()
			switch failure {
			case "missing pin":
				files[dependencyMisePath] = []byte("")
			case "changed url":
				files[dependencyMisePath] = bytes.ReplaceAll(files[dependencyMisePath], []byte("https://api.nuget.org"), []byte("https://unexpected.example"))
			case "unsupported quoting":
				files[dependencyMisePath] = bytes.ReplaceAll(files[dependencyMisePath], []byte(`bin_path = "old/path"`), []byte(`bin_path = 'old/path'`))
			}
			before := cloneDependencyToolFiles(files)
			dependencies := &dependencies{
				miseCommand: func(context.Context, string, ...string) ([]byte, error) { return json.Marshal(testNugetToolResults()) },
				toolHTTPClient: testConptyHTTPClient(t, func(request *http.Request) ([]byte, int) {
					if failure == "download" {
						return nil, http.StatusServiceUnavailable
					}
					if failure == "not zip" {
						return []byte("not a ZIP archive"), http.StatusOK
					}
					tool, version, payload := dependencyNugetTools[0], "10.0.28000.3231", "bin/10.0.28000.0/x64/signtool.exe"
					if strings.Contains(request.URL.Path, "microsoft.artifactsigning.client") {
						if failure == "later package" {
							return nil, http.StatusServiceUnavailable
						}
						tool, version, payload = dependencyNugetTools[1], "1.0.151", "bin/x64/Azure.CodeSigning.Dlib.dll"
					}
					extra := map[string]string{}
					switch failure {
					case "wrong id":
						extra[tool.packageID+".nuspec"] = "<package><metadata><id>Unexpected</id><version>" + version + "</version></metadata></package>"
					case "wrong version":
						version = "0.0.1"
					case "missing payload":
						payload = "bin/x86/not-the-x64-tool.exe"
					case "ambiguous payload":
						extra["bin/10.0.99999.0/x64/signtool.exe"] = "ambiguous"
					case "duplicate metadata":
						extra[strings.ToUpper(tool.packageID)+".nuspec"] = "duplicate"
					case "oversized metadata":
						extra[tool.packageID+".nuspec"] = strings.Repeat(" ", 1<<20+1)
					}
					return testNugetToolPackage(t, tool, version, payload, extra), http.StatusOK
				}),
			}
			_, err := dependencies.applyToolUpdates(t.Context(), files)
			require.Error(t, err)
			require.Equal(t, before, files, "no versions, literal companions, or earlier package pins may leak into the plan")
		})
	}
}

func TestToolPackageDownloadFailureCannotPublishAnyDependencyUpdate(t *testing.T) {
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
			raw, err := os.ReadFile(filepath.Join("..", "..", filepath.FromSlash(name)))
			require.NoError(t, err)
			require.Equal(t, "base", request.URL.Query().Get("ref"))
			_ = json.NewEncoder(response).Encode(map[string]any{"type": "file", "encoding": "base64", "content": raw})
		default:
			t.Errorf("unexpected request: %s", request.URL.Path)
			http.NotFound(response, request)
		}
	})
	dependencies := newDependencies(newDependencyTestRepo(client).base)
	var licensingVersion string
	dependencies.miseCommand = func(_ context.Context, directory string, _ ...string) ([]byte, error) {
		raw, err := os.ReadFile(filepath.Join(directory, "mise.toml"))
		require.NoError(t, err)
		catalog, err := os.ReadFile(filepath.Join("..", "..", dependencyToolsPath))
		require.NoError(t, err)
		parsed, err := parseDependencyToolCatalog(catalog)
		require.NoError(t, err)
		require.Contains(t, string(raw), "[tools]")
		results := map[string]any{}
		for name, version := range parsed.versions {
			if name == "go_licenses" {
				licensingVersion = "v" + strings.TrimPrefix(version.Value, "v")
				continue
			}
			results[name] = map[string]any{"name": name, "requested": version.Value, "bump": nil, "latest": version.Value}
		}
		return json.Marshal(results)
	}
	dependencies.goLicensesLatest = func(context.Context) (string, error) { return licensingVersion, nil }
	dependencies.toolHTTPClient = testConptyHTTPClient(t, func(*http.Request) ([]byte, int) {
		return nil, http.StatusServiceUnavailable
	})
	err := dependencies.updatePrInRepository(t.Context(), "dependency-bot[bot]")
	require.ErrorContains(t, err, "resolve signtool package")
	require.Zero(t, writes, "no blobs, tree, branch, PR updates or closures after package validation fails")
}

func TestRepositoryNugetToolPinsMatchPackages(t *testing.T) {
	if os.Getenv("BIFROEST_TEST_NUGET_TOOL_UPDATES") != "1" {
		t.Skip("set BIFROEST_TEST_NUGET_TOOL_UPDATES=1 to inspect real NuGet packages without installing tools")
	}
	raw, err := os.ReadFile(filepath.Join("..", "..", dependencyToolsPath))
	require.NoError(t, err)
	catalog, err := parseDependencyToolCatalog(raw)
	require.NoError(t, err)
	configuration, err := os.ReadFile(filepath.Join("..", "..", dependencyMisePath))
	require.NoError(t, err)
	updated, checks, err := newDependencies(nil).dependencyToolPackageUpdates(t.Context(), catalog, configuration)
	require.NoError(t, err)
	require.Equal(t, string(configuration), string(updated))
	for name, check := range checks {
		require.False(t, check.changed, name)
		t.Logf("%s: %s", name, strings.Join(check.details, "; "))
	}
}
