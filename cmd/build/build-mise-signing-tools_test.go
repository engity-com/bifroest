// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/json"
	"net/url"
	"os"
	goexec "os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/BurntSushi/toml"
	"github.com/engity-com/bifroest"
	"github.com/stretchr/testify/require"
)

func TestMiseSigningToolsArePinnedWindowsBuildDependencies(t *testing.T) {
	raw, err := os.ReadFile("../../mise.toml")
	require.NoError(t, err)
	var configuration struct {
		Tasks map[string]struct {
			Extends string `toml:"extends"`
		} `toml:"tasks"`
		Templates map[string]struct {
			Tools map[string]struct {
				Version, URL, Format, Checksum string
				OS                             []string `toml:"os"`
				BinPath                        string   `toml:"bin_path"`
			} `toml:"tools"`
		} `toml:"task_templates"`
	}
	_, err = toml.Decode(string(raw), &configuration)
	require.NoError(t, err)
	for _, task := range []string{"build", "build:go:binary", "build:go:package"} {
		require.Equal(t, "windows-build", configuration.Tasks[task].Extends)
	}
	for _, name := range []string{"signtool", "azure_signing"} {
		tool := configuration.Templates["windows-build"].Tools[name]
		require.Equal(t, "{{ vars.tool_version_"+name+" }}", tool.Version)
		require.Equal(t, []string{"windows"}, tool.OS)
		require.Equal(t, "zip", tool.Format, "NuGet packages must be extracted, never executed")
		require.True(t, strings.HasPrefix(tool.URL, "https://api.nuget.org/v3-flatcontainer/"))
		require.Contains(t, tool.URL, "{{ vars.tool_version_"+name+" }}")
		require.Regexp(t, `^sha256:[a-f0-9]{64}$`, tool.Checksum)
		require.True(t, strings.HasSuffix(tool.BinPath, "/x64"), "tool architecture follows the build host, not the signed target")
	}
}

// Opt-in: use the real, downloaded Microsoft archives, but install only into an
// isolated MISE directory. This never runs SignTool, a DLL, or any Azure request.
func TestMiseSigningToolArchiveProvisioning(t *testing.T) {
	archives := os.Getenv("BIFROEST_TEST_SIGNING_TOOL_ARCHIVES")
	if archives == "" {
		t.Skip("set BIFROEST_TEST_SIGNING_TOOL_ARCHIVES to a directory containing the pinned Microsoft NuGet packages")
	}
	mise, err := goexec.LookPath("mise")
	require.NoError(t, err)
	info := goexec.CommandContext(t.Context(), mise, "tasks", "info", "build:go:binary", "--json")
	info.Dir = filepath.Join("..", "..")
	raw, err := info.Output()
	require.NoError(t, err)
	// Other task tools may be version strings.
	var source struct {
		Tools map[string]json.RawMessage `json:"tools"`
	}
	require.NoError(t, json.Unmarshal(raw, &source))
	tools := map[string]map[string]any{}
	aliases := map[string]string{}
	for name, packageName := range map[string]string{
		"signtool": "microsoft.windows.sdk.buildtools", "azure_signing": "microsoft.artifactsigning.client",
	} {
		var options map[string]any
		require.NoError(t, json.Unmarshal(source.Tools[name], &options))
		version := bifroest.ToolVersion(name)
		require.Equal(t, version, options["version"])
		file, err := filepath.Abs(filepath.Join(archives, packageName+"."+version+".nupkg"))
		require.NoError(t, err)
		require.FileExists(t, file)
		// Exercise the real HTTP/ZIP backend and checksum verification offline.
		options["url"] = (&url.URL{Scheme: "file", Path: "/" + strings.TrimPrefix(filepath.ToSlash(file), "/")}).String()
		delete(options, "os")
		tools[name], aliases[name] = options, "http:"+name
	}
	var manifest bytes.Buffer
	require.NoError(t, toml.NewEncoder(&manifest).Encode(map[string]any{"tool_alias": aliases, "tools": tools}))
	directory := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(directory, "mise.toml"), manifest.Bytes(), 0600))
	_, err = runDependencyMise(t.Context(), directory, "install")
	require.NoError(t, err)
	raw, err = runDependencyMise(t.Context(), directory, "env", "--json")
	require.NoError(t, err)
	var environment map[string]string
	require.NoError(t, json.Unmarshal(raw, &environment))
	for _, file := range []string{"signtool.exe", "Azure.CodeSigning.Dlib.dll", "Azure.CodeSigning.Dlib.Core.dll", "Azure.Identity.dll"} {
		found := false
		for _, path := range filepath.SplitList(environment["PATH"]) {
			if strings.HasPrefix(path, directory) {
				if info, err := os.Stat(filepath.Join(path, file)); err == nil && info.Mode().IsRegular() {
					found = true
					break
				}
			}
		}
		require.True(t, found, "MISE must expose %s from its isolated install on PATH", file)
	}
}
