package main

import (
	"bytes"
	"debug/buildinfo"
	"os"
	osexec "os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/engity-com/bifroest/internal/build/browser"
	"github.com/engity-com/bifroest/pkg/sys"
)

// Supply all three pinned tools and node_modules before running this opt-in.
// Running the task under `unshare -Urn` additionally proves network isolation.
func TestSingleBinaryIntegration(t *testing.T) {
	if os.Getenv("BIFROEST_TEST_SINGLE_BUILD") != "1" {
		t.Skip("run mise run test:build:single to exercise full native/cross builds")
	}
	if runtime.GOOS != "linux" {
		t.Skip("the archive/vendor/network-isolation fixture is Linux-specific")
	}
	root, err := filepath.Abs("../..")
	require.NoError(t, err)
	directory := t.TempDir()
	source := filepath.Join(directory, "source")
	files, err := osexec.CommandContext(t.Context(), "git", "-C", root, "ls-files", "-z", "--cached", "--others", "--exclude-standard").Output()
	require.NoError(t, err)
	for _, name := range bytes.Split(files, []byte{0}) {
		if len(name) == 0 {
			continue
		}
		from := filepath.Join(root, string(name))
		info, err := os.Stat(from)
		require.NoError(t, err)
		require.True(t, info.Mode().IsRegular(), from)
		raw, err := os.ReadFile(from)
		require.NoError(t, err)
		to := filepath.Join(source, string(name))
		require.NoError(t, os.MkdirAll(filepath.Dir(to), 0755))
		require.NoError(t, os.WriteFile(to, raw, info.Mode().Perm()))
	}
	require.NoError(t, os.Symlink(filepath.Join(root, "web", "node_modules"), filepath.Join(source, "web", "node_modules")))
	_, err = os.Stat(filepath.Join(source, ".git"))
	require.ErrorIs(t, err, os.ErrNotExist)

	environment := sys.EnvVars{}
	environment.Add(os.Environ()...)
	environment.SetCanonical("GOENV", "off", "GOWORK", "off", "CGO_ENABLED", "0", "GOTOOLCHAIN", "local", "GOPROXY", "off", "GOSUMDB", "off", "GOFLAGS", "-mod=readonly")
	vendor := osexec.CommandContext(t.Context(), "go", "mod", "vendor")
	vendor.Dir, vendor.Env = source, environment.Strings()
	raw, err := vendor.CombinedOutput()
	require.NoError(t, err, string(raw))

	// This PATH still contains the provided tools, but any unexpected Git
	// invocation fails. All mutable MISE state and the module cache start empty.
	bin := filepath.Join(directory, "bin")
	require.NoError(t, os.Mkdir(bin, 0755))
	for _, tool := range []string{"go", "bun", "go-licenses"} {
		provided, err := osexec.LookPath(tool)
		require.NoError(t, err)
		provided, err = filepath.EvalSymlinks(provided)
		require.NoError(t, err)
		require.NoError(t, os.Symlink(provided, filepath.Join(bin, tool)))
	}
	// Model a fresh Nix process, not nested activation state from the MISE
	// task that launched this test. Tool discovery comes from the supplied bin.
	for name := range environment {
		if strings.HasPrefix(name, "MISE_") || strings.HasPrefix(name, "__MISE_") {
			delete(environment, name)
		}
	}
	marker := filepath.Join(directory, "unexpected-git")
	require.NoError(t, os.WriteFile(filepath.Join(bin, "git"), []byte("#!/bin/sh\n: > \"$BIFROEST_TEST_GIT_MARKER\"\nexit 91\n"), 0755))
	nodeMarker := filepath.Join(directory, "unexpected-node")
	require.NoError(t, os.WriteFile(filepath.Join(bin, "node"), []byte("#!/bin/sh\n: > \"$BIFROEST_TEST_NODE_MARKER\"\nprintf 'Node must not be invoked\\n' >&2\nexit 92\n"), 0755))
	environment.SetCanonical(
		"PATH", bin+string(filepath.ListSeparator)+os.Getenv("PATH"),
		"BIFROEST_TEST_GIT_MARKER", marker,
		"BIFROEST_TEST_NODE_MARKER", nodeMarker,
		"GOFLAGS", "-mod=vendor", "GOMODCACHE", filepath.Join(directory, "empty-modules"),
		"MISE_ENABLE_TOOLS", "", "MISE_AUTO_INSTALL", "false", "MISE_OFFLINE", "true",
		"MISE_DATA_DIR", filepath.Join(directory, "mise-data"),
		"MISE_CACHE_DIR", filepath.Join(directory, "mise-cache"),
		"MISE_STATE_DIR", filepath.Join(directory, "mise-state"),
		"MISE_GLOBAL_CONFIG_FILE", filepath.Join(directory, "global.toml"),
		"MISE_SYSTEM_CONFIG_FILE", filepath.Join(directory, "system.toml"),
		"MISE_CEILING_PATHS", directory, "MISE_TRUSTED_CONFIG_PATHS", source,
		"GITHUB_TOKEN", "", "GH_TOKEN", "", "GITHUB_ACTIONS", "true", "GITHUB_REF_NAME", "v1.2.3",
		"BIFROEST_DARWIN_RELEASE_REQUIRED", "true", "BIFROEST_DARWIN_CERTIFICATE", "not signing",
		"SOURCE_DATE_EPOCH", "1234567890",
	)
	revision := strings.Repeat("a", 40)
	run := func(targetOS, targetArch, name string) string {
		t.Helper()
		env := environment.Clone()
		env.SetCanonical("GOOS", targetOS, "GOARCH", targetArch)
		output := filepath.Join(source, "dist", name)
		cmd := osexec.CommandContext(t.Context(), "mise", "run", "build:go:binary:single",
			"--skip-web-install", "--revision", revision, "--version", "v1.2.3", "--output", output)
		cmd.Dir, cmd.Env = source, env.Strings()
		raw, err := cmd.CombinedOutput()
		require.NoError(t, err, string(raw))
		info, err := buildinfo.ReadFile(output)
		require.NoError(t, err)
		settings := map[string]string{}
		for _, setting := range info.Settings {
			settings[setting.Key] = setting.Value
		}
		require.Equal(t, targetOS, settings["GOOS"])
		require.Equal(t, targetArch, settings["GOARCH"])
		require.Equal(t, "0", settings["CGO_ENABLED"])
		notice, err := os.ReadFile(output + ".third-party-notices.txt")
		require.NoError(t, err)
		for _, text := range []string{"Bundled browser notices", "LICENSES/" + goToolchainLicenseFile, "Mozilla NSS CA certificate data"} {
			require.Contains(t, string(notice), text)
		}
		digest, err := sha256File(output)
		require.NoError(t, err)
		return digest
	}
	first := run(runtime.GOOS, runtime.GOARCH, "native")
	version := osexec.CommandContext(t.Context(), filepath.Join(source, "dist", "native"), "version")
	raw, err = version.CombinedOutput()
	require.NoError(t, err, string(raw))
	for _, value := range []string{"v1.2.3", revision, "2009-02-13T23:31:30Z", "generic"} {
		require.Contains(t, string(raw), value)
	}
	// Same source and epoch must also survive another complete frontend build.
	second := run(runtime.GOOS, runtime.GOARCH, "native")
	require.Equal(t, first, second, "repeated single builds must be byte-identical")
	crossArch := "arm64"
	if runtime.GOARCH == crossArch {
		crossArch = "amd64"
	}
	run("linux", crossArch, "cross")
	run("windows", "arm64", "cross-windows.exe")
	manifest, _, err := browser.Read(os.DirFS(source), browserAssetDirectory+"/"+browser.Filename)
	require.NoError(t, err)
	require.Equal(t, revision, manifest.Revision)
	require.True(t, manifest.Dirty, "a supplied revision must not claim a clean release checkout")
	require.NoError(t, manifest.VerifyAssets(os.DirFS(filepath.Join(source, browserAssetDirectory))))
	entries, err := os.ReadDir(filepath.Join(source, "dist"))
	require.NoError(t, err)
	require.Len(t, entries, 6, "only the three explicitly requested binaries and their notices, never matrix/release artifacts")
	for _, absent := range []string{marker, nodeMarker, filepath.Join(directory, "mise-data", "installs"), filepath.Join(directory, "empty-modules", "cache", "download")} {
		_, err := os.Stat(absent)
		require.ErrorIs(t, err, os.ErrNotExist, absent)
	}
}
