package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestVendoredLicensingToolVersionsNeverEnterMise(t *testing.T) {
	for _, latest := range []string{"v2.0.1", "v2.0.2", "v2.0.0", "invalid"} {
		t.Run(latest, func(t *testing.T) {
			original := []byte("tool_version_go_licenses: \"2.0.1\"\n")
			files := map[string][]byte{dependencyToolsPath: original, dependencyMisePath: nil}
			dependencies := &dependencies{
				miseCommand: func(_ context.Context, directory string, _ ...string) ([]byte, error) {
					raw, err := os.ReadFile(filepath.Join(directory, "mise.toml"))
					require.NoError(t, err)
					require.NotContains(t, string(raw), "go_licenses")
					require.NotContains(t, string(raw), "go-licenses")
					return []byte("{}"), nil
				},
				goLicensesLatest: func(context.Context) (string, error) { return latest, nil },
			}
			checks, err := dependencies.applyToolUpdates(t.Context(), files)
			if latest == "invalid" {
				require.Error(t, err)
				require.Equal(t, original, files[dependencyToolsPath], "no partial catalog update")
				return
			}
			require.NoError(t, err)
			require.Len(t, checks, 1)
			expected := "2.0.1"
			if latest == "v2.0.2" {
				expected = "2.0.2"
			}
			require.Equal(t, expected, checks[0].current)
			require.Contains(t, string(files[dependencyToolsPath]), `"`+expected+`"`)
			require.False(t, strings.HasPrefix(checks[0].name, "MISE"))
		})
	}
}

func TestVendoredToolMetadataFailureKeepsTheWholePlanUnchanged(t *testing.T) {
	original := []byte("tool_version_go_licenses: \"2.0.1\"\n")
	files := map[string][]byte{dependencyToolsPath: original, dependencyMisePath: nil}
	dependencies := &dependencies{
		miseCommand:      func(context.Context, string, ...string) ([]byte, error) { return []byte("{}"), nil },
		goLicensesLatest: func(context.Context) (string, error) { return "", errors.New("metadata unavailable") },
	}
	_, err := dependencies.applyToolUpdates(t.Context(), files)
	require.ErrorContains(t, err, "metadata unavailable")
	require.Equal(t, original, files[dependencyToolsPath])
}

func TestVendoredToolUpdatesPreserveWixReviewAndNugetPackageChecks(t *testing.T) {
	files, results := testNugetToolFiles(), testNugetToolResults()
	files[dependencyToolsPath] = append(files[dependencyToolsPath],
		[]byte("tool_version_go_licenses: \"2.0.1\"\ntool_version_wix: \"5.0.2\"\n")...)
	files[dependencyMisePath] = append(files[dependencyMisePath], []byte("\n[tool_alias]\nwix = \"dotnet:wix\"\n")...)
	results["wix"] = map[string]any{"name": "wix", "requested": "5.0.2", "bump": "7.0.1", "latest": "7.0.1"}
	dependencies := &dependencies{
		goLicensesLatest: func(context.Context) (string, error) { return "v2.0.2", nil },
		miseCommand: func(_ context.Context, directory string, args ...string) ([]byte, error) {
			manifest, err := os.ReadFile(filepath.Join(directory, "mise.toml"))
			require.NoError(t, err)
			require.NotContains(t, string(manifest), "go_licenses")
			switch args[0] {
			case "outdated":
				return json.Marshal(results)
			case "latest":
				require.Equal(t, []string{"latest", "wix@5"}, args)
				return []byte("5.0.3\n"), nil
			default:
				t.Fatalf("unexpected MISE command: %v", args)
				return nil, nil
			}
		},
		toolHTTPClient: testConptyHTTPClient(t, func(request *http.Request) ([]byte, int) {
			for _, tool := range dependencyNugetTools {
				version := results[tool.name].(map[string]any)["latest"].(string)
				if request.URL.String() == tool.packageURL(version) {
					payload := "bin/10.0.28000.0/x64/signtool.exe"
					if tool.name == "azure_signing" {
						payload = "bin/x64/Azure.CodeSigning.Dlib.dll"
					}
					return testNugetToolPackage(t, tool, version, payload, nil), http.StatusOK
				}
			}
			t.Fatalf("unexpected package request: %s", request.URL)
			return nil, http.StatusNotFound
		}),
	}
	checks, err := dependencies.applyToolUpdates(t.Context(), files)
	require.NoError(t, err)
	require.Len(t, checks, 5)
	for _, check := range checks {
		require.True(t, check.changed)
		switch check.name {
		case "Go build tool go-licenses":
			require.Equal(t, "2.0.2", check.current)
		case "MISE wix":
			require.Equal(t, "5.0.3", check.current)
			require.Contains(t, strings.Join(check.details, "\n"), "compatibility/EULA review")
		case "MISE signtool", "MISE azure_signing":
			require.Contains(t, check.files, dependencyMisePath)
			require.Contains(t, strings.Join(check.details, "\n"), "Source package SHA-256:")
		}
	}
	require.Contains(t, string(files[dependencyToolsPath]), `tool_version_go_licenses: "2.0.2"`)
	require.Contains(t, string(files[dependencyToolsPath]), `tool_version_wix: "5.0.3"`)
	require.Contains(t, string(files[dependencyMisePath]), `bin_path = "bin/10.0.28000.0/x64"`)
}
