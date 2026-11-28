package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BurntSushi/toml"
	"github.com/alecthomas/kingpin/v2"
	"github.com/stretchr/testify/require"

	bib "github.com/engity-com/bifroest/internal/build"
	"github.com/engity-com/bifroest/pkg/sys"
)

func TestSingleBinarySelectsOnePlatform(t *testing.T) {
	tests := []struct {
		os, arch, arm, edition string
		expected               string
		error                  string
	}{
		{os: "linux", arch: "amd64", expected: "linux/amd64/generic"},
		{os: "linux", arch: "arm64", expected: "linux/arm64/generic"},
		{os: "windows", arch: "arm64", expected: "windows/arm64/generic"},
		{os: "linux", arch: "arm", expected: "linux/armv7/generic"},
		{os: "linux", arch: "arm", arm: "6", expected: "linux/armv6/generic"},
		{os: "linux", arch: "arm", arm: "7", expected: "linux/armv7/generic"},
		{os: "linux", arch: "armv6", expected: "linux/armv6/generic"},
		{os: "linux", arch: "riscv64", expected: "linux/riscv64/generic"},
		{os: "linux", arch: "amd64", edition: "extended", expected: "linux/amd64/extended"},
		{os: "linux,windows", arch: "amd64", error: "illegal-os"},
		{os: "linux", arch: "amd64,arm64", error: "illegal-arch"},
		{os: "linux", arch: "amd64", edition: "generic,extended", error: "illegal-edition"},
		{os: "linux", arch: "arm", arm: "5", error: "unsupported GOARM"},
		{os: "linux", arch: "wasm", error: "illegal-arch"},
		{os: "windows", arch: "riscv64", error: "not supported"},
		{os: "darwin", arch: "arm64", error: "not supported"},
	}
	for _, tt := range tests {
		t.Run(tt.os+"/"+tt.arch+"/"+tt.arm+"/"+tt.edition, func(t *testing.T) {
			p, err := singleBinaryPlatform(singleBinaryOptions{
				os: tt.os, arch: tt.arch, arm: tt.arm, edition: tt.edition,
			}, sys.OsLinux, sys.ArchAmd64)
			if tt.error != "" {
				require.ErrorContains(t, err, tt.error)
			} else {
				require.NoError(t, err)
				require.Equal(t, tt.expected, p.String())
			}
		})
	}
}

func TestSingleBinaryHasNoGitHubOrReleaseCommandTree(t *testing.T) {
	t.Setenv("GITHUB_TOKEN", "")
	t.Setenv("GITHUB_REF_NAME", "v1.2.3")
	t.Setenv("BIFROEST_DARWIN_RELEASE_REQUIRED", "true")
	t.Setenv("BIFROEST_DARWIN_CERTIFICATE", "invalid secret")
	for _, args := range [][]string{
		{"--version=v1.2.3", "--revision=invalid"},
		{"--stages=publish"},
		{"--darwin.release.required"},
		{"--githubToken=not-used"},
		{"--os=linux,windows"},
		{"--arch=amd64,arm64"},
		{"--edition=generic,extended"},
	} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			app := kingpin.New("build", "test")
			initSingleBinary(t.Context(), app, newBase().build)
			_, err := app.Parse(append([]string{"build-binary-single"}, args...))
			require.Error(t, err)
			require.NotContains(t, err.Error(), "required flag --githubToken")
			require.NotContains(t, err.Error(), "cannot find required tool")
			if strings.HasPrefix(args[0], "--version=") {
				require.ErrorContains(t, err, "invalid source revision")
			}
		})
	}
}

func TestSingleBinaryDefaultsToTheNativeArmVariant(t *testing.T) {
	p, err := singleBinaryPlatform(singleBinaryOptions{os: "linux", arch: "arm"}, sys.OsLinux, sys.ArchArmV6)
	require.NoError(t, err)
	require.Equal(t, sys.ArchArmV6, p.Arch)
	p, err = singleBinaryPlatform(singleBinaryOptions{os: "linux", arch: "arm", arm: "7"}, sys.OsLinux, sys.ArchArmV6)
	require.NoError(t, err)
	require.Equal(t, sys.ArchArmV7, p.Arch)
}

func TestSingleBinaryRevisionWorksWithoutGit(t *testing.T) {
	t.Chdir(t.TempDir())
	t.Setenv("PATH", t.TempDir())
	revision := strings.Repeat("a", 40)
	actual, err := singleBinaryRevision(t.Context(), revision)
	require.NoError(t, err)
	require.Equal(t, revision, actual)
	_, err = singleBinaryRevision(t.Context(), "")
	require.ErrorContains(t, err, "provide --revision")
	for _, value := range []string{"main", "abc123", strings.Repeat("A", 40), revision + "\n"} {
		_, err := singleBinaryRevision(t.Context(), value)
		require.ErrorContains(t, err, "invalid source revision")
	}
}

func TestSingleBinaryFailsBeforeWebBuildForInvalidEpoch(t *testing.T) {
	t.Setenv("SOURCE_DATE_EPOCH", "invalid")
	err := newBase().build.runSingleBinary(t.Context(), singleBinaryOptions{
		os: bib.Goos.String(), arch: bib.Goarch.String(),
		revision: strings.Repeat("a", 40), version: "v1.2.3",
	})
	require.ErrorContains(t, err, "invalid SOURCE_DATE_EPOCH")
}

func TestSingleBinaryUsesSourceDateEpoch(t *testing.T) {
	t.Setenv("SOURCE_DATE_EPOCH", "1234567890")
	actual, err := newBase().build.resolveTime()
	require.NoError(t, err)
	require.Equal(t, time.Unix(1234567890, 0).UTC(), actual)
}

func TestSingleBinaryModuleMode(t *testing.T) {
	for flags, expected := range map[string]string{
		"":                             "readonly",
		"-p=2":                         "readonly",
		"-mod=readonly":                "readonly",
		"-mod=vendor":                  "vendor",
		"-p=2 -mod=vendor -trimpath":   "vendor",
		"-mod=readonly -mod=vendor":    "vendor",
		"-mod vendor":                  "vendor",
		`"-mod=vendor"`:                "vendor",
		`-ldflags="-s -w" -mod=vendor`: "vendor",
	} {
		t.Run(flags, func(t *testing.T) {
			actual, err := singleBinaryModuleMode(flags)
			require.NoError(t, err)
			require.Equal(t, expected, actual)
		})
	}
	for _, flags := range []string{"-mod", "-mod=mod", "-mod=unknown", `"`} {
		_, err := singleBinaryModuleMode(flags)
		require.Error(t, err, flags)
	}
}

func TestSingleBinaryNoticeIncludesLocalLicenseTexts(t *testing.T) {
	root := t.TempDir()
	testWriteFile(t, root, "LICENSE", "project license")
	testWriteFile(t, root, "LICENSES/BSD-3-Clause.txt", "modified Go license")
	testWriteFile(t, root, "cmd/build/third-party-licenses/"+goToolchainLicenseFile, "Go toolchain license")
	notice := filepath.Join(root, "notices.txt")
	require.NoError(t, os.WriteFile(notice, []byte("collected dependency notices\n"), 0644))
	t.Chdir(root)
	require.NoError(t, appendSingleBinaryLicenses(notice))
	raw, err := os.ReadFile(notice)
	require.NoError(t, err)
	for _, text := range []string{"collected dependency notices", "project license", "modified Go license", "Go toolchain license", "LICENSES/" + goToolchainLicenseFile} {
		require.Contains(t, string(raw), text)
	}
}

func TestSingleBinaryMiseTaskCannotEnterTheReleaseGraph(t *testing.T) {
	raw, err := os.ReadFile("../../mise.toml")
	require.NoError(t, err)
	var configuration struct {
		Tasks map[string]struct {
			Tools   map[string]any `toml:"tools"`
			Depends []string       `toml:"depends"`
			Run     any            `toml:"run"`
			RawArgs bool           `toml:"raw_args"`
		} `toml:"tasks"`
	}
	_, err = toml.Decode(string(raw), &configuration)
	require.NoError(t, err)
	task := configuration.Tasks["build:go:binary:single"]
	require.Equal(t, "bun web/scripts/build-single.ts", task.Run)
	require.True(t, task.RawArgs)
	require.Empty(t, task.Depends, "the single build owns only its necessary frontend/compiler steps")
	require.Equal(t, map[string]any{
		"go": "{{ vars.tool_version_go }}",
		"go_licenses": map[string]any{
			"version": "{{ vars.tool_version_go_licenses }}",
			"install_env": map[string]any{
				"GOOS": "", "GOARCH": "", "GOARM": "", "GOARM64": "", "GOAMD64": "", "GO386": "", "GORISCV64": "",
				"CGO_ENABLED": "0", "GOENV": "off", "GOWORK": "off", "GOTOOLCHAIN": "local",
			},
		},
		"bun": "{{ vars.tool_version_bun }}",
	}, task.Tools)
}
