package main

import (
	"debug/buildinfo"
	"os"
	osexec "os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/engity-com/bifroest/internal/build/browser"
	"github.com/engity-com/bifroest/internal/sourcebundle"
	"github.com/engity-com/bifroest/pkg/sys"
)

// Provide the exact archive/digest and pinned tools. Running the task in a
// network namespace additionally proves OS-level isolation, not just disabled
// Go/Bun download paths. No checkout, module vendoring or global node_modules
// are inputs to the consumer fixture.
func TestSingleBinaryIntegration(t *testing.T) {
	if os.Getenv("BIFROEST_TEST_SINGLE_BUILD") != "1" {
		t.Skip("run mise run test:build:single with BIFROEST_TEST_SOURCE_BUNDLE and its SHA256")
	}
	if runtime.GOOS != "linux" {
		t.Skip("the network-isolation fixture is Linux-specific")
	}
	archive := os.Getenv("BIFROEST_TEST_SOURCE_BUNDLE")
	digest := os.Getenv("BIFROEST_TEST_SOURCE_BUNDLE_SHA256")
	require.NotEmpty(t, archive, "provide the prepared source archive, not a checkout")
	require.Len(t, digest, 64)
	archive, err := filepath.Abs(archive)
	require.NoError(t, err)
	root, err := filepath.Abs("../..")
	require.NoError(t, err)
	base := filepath.Join(root, ".cache", "source-bundle")
	require.NoError(t, os.MkdirAll(base, 0755))
	directory, err := os.MkdirTemp(base, "single-integration-")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(directory) })
	source := filepath.Join(directory, "source")
	extract := osexec.CommandContext(t.Context(), "go", "run", "-buildvcs=false", "./cmd/source-bundle",
		"extract", "--archive", archive, "--sha256", digest, "--output", source, "--profile", "frontend")
	extract.Dir = root
	output, err := extract.CombinedOutput()
	require.NoError(t, err, string(output))
	snapshot, err := sourcebundle.Read(os.DirFS(source))
	require.NoError(t, err)
	require.NoDirExists(t, filepath.Join(source, ".git"))
	for _, name := range []string{"build.sh", "build.cmd", "build.ps1", "source-bundle.md"} {
		require.NoError(t, snapshot.VerifyFile(os.DirFS(source), name))
	}
	for name, mode := range map[string]uint32{"build.sh": 0755, "build.cmd": 0644, "build.ps1": 0644} {
		templateName := "cmd/source-bundle/templates/" + name
		require.NoError(t, snapshot.VerifyFile(os.DirFS(source), templateName))
		entry, found := snapshot.Find(name)
		require.True(t, found)
		template, found := snapshot.Find(templateName)
		require.True(t, found)
		require.Equal(t, template.SHA256, entry.SHA256, "root script must match its frozen template")
		require.Equal(t, template.Size, entry.Size)
		require.Equal(t, mode, entry.Mode)
	}
	script, err := os.Stat(filepath.Join(source, "build.sh"))
	require.NoError(t, err)
	require.NotZero(t, script.Mode()&0111, "the archived shell entry must be executable")
	require.NoDirExists(t, filepath.Join(source, "node_modules"))
	require.NoFileExists(t, filepath.Join(source, "offline", "frontend", "darwin.pack"))
	require.NoFileExists(t, filepath.Join(source, "offline", "frontend", "win32.pack"))

	environment := sys.EnvVars{}
	environment.Add(os.Environ()...)
	for name := range environment {
		if strings.HasPrefix(name, "MISE_") || strings.HasPrefix(name, "__MISE_") {
			delete(environment, name)
		}
	}
	bin := filepath.Join(directory, "bin")
	require.NoError(t, os.Mkdir(bin, 0755))
	for _, tool := range []string{"go", "bun", "go-licenses"} {
		provided, err := osexec.LookPath(tool)
		require.NoError(t, err)
		provided, err = filepath.EvalSymlinks(provided)
		require.NoError(t, err)
		require.NoError(t, os.Symlink(provided, filepath.Join(bin, tool)))
	}
	var markers []string
	for _, tool := range []string{"git", "node", "mise"} {
		marker := filepath.Join(directory, "unexpected-"+tool)
		markers = append(markers, marker)
		require.NoError(t, os.WriteFile(filepath.Join(bin, tool),
			[]byte("#!/bin/sh\n: > \"$BIFROEST_TEST_TOOL_MARKER_DIRECTORY/unexpected-"+tool+"\"\nexit 91\n"), 0755))
	}
	temporary := filepath.Join(directory, "tmp")
	require.NoError(t, os.Mkdir(temporary, 0755))
	environment.SetCanonical(
		"PATH", bin+string(filepath.ListSeparator)+os.Getenv("PATH"),
		"GOENV", "off", "GOWORK", "off", "GOOS", "", "GOARCH", "", "CGO_ENABLED", "0",
		"GOTOOLCHAIN", "local", "GOPROXY", "off", "GOSUMDB", "off",
		"GOFLAGS", "-mod=vendor -buildvcs=false",
		"GOMODCACHE", filepath.Join(directory, "empty-modules"),
		"GOCACHE", filepath.Join(directory, "empty-build"),
		"TMPDIR", temporary,
		"BUN_INSTALL_CACHE_DIR", filepath.Join(directory, "empty-bun"),
		"BIFROEST_TEST_TOOL_MARKER_DIRECTORY", directory,
		"GITHUB_TOKEN", "", "GH_TOKEN", "", "GITHUB_ACTIONS", "true", "GITHUB_REF_NAME", "v1.2.3",
		"BIFROEST_DARWIN_RELEASE_REQUIRED", "true", "BIFROEST_DARWIN_CERTIFICATE", "not signing",
		"SOURCE_DATE_EPOCH", "1234567890",
	)
	for _, args := range [][]string{{"check-tools"}, {"--help"}} {
		command := osexec.CommandContext(t.Context(), filepath.Join(source, "build.sh"), args...)
		command.Dir, command.Env = directory, environment.Strings()
		raw, err := command.CombinedOutput()
		require.NoError(t, err, string(raw))
	}
	run := func(targetOS, targetArch, name string) string {
		t.Helper()
		output := filepath.Join(source, "dist", name)
		command := osexec.CommandContext(t.Context(), filepath.Join(source, "build.sh"),
			"--os", targetOS, "--arch", targetArch,
			"--version", "v1.2.3", "--output", output)
		command.Dir, command.Env = source, environment.Strings()
		raw, err := command.CombinedOutput()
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
	raw, err := version.CombinedOutput()
	require.NoError(t, err, string(raw))
	for _, value := range []string{"v1.2.3", snapshot.Revision, "2009-02-13T23:31:30Z", "generic"} {
		require.Contains(t, string(raw), value)
	}
	require.Equal(t, first, run(runtime.GOOS, runtime.GOARCH, "native"), "complete repeated builds must be byte-identical")
	crossArch := "arm64"
	if runtime.GOARCH == crossArch {
		crossArch = "amd64"
	}
	run("linux", crossArch, "cross")
	run("windows", "arm64", "cross-windows.exe")
	manifest, _, err := browser.Read(os.DirFS(source), browserAssetDirectory+"/"+browser.Filename)
	require.NoError(t, err)
	require.Equal(t, snapshot.Revision, manifest.Revision)
	require.Equal(t, snapshot.Dirty, manifest.Dirty, "snapshot cleanliness must not depend on a Git checkout")
	require.NoError(t, manifest.VerifyAssets(os.DirFS(filepath.Join(source, browserAssetDirectory))))
	// Exercise the real CI/release entry point on the narrower backend profile.
	// It leaves ModuleMode implicit, unlike cmd/build-single. Its syntactically
	// mandatory GitHub token is a dummy, never a credential or network input.
	backend := filepath.Join(directory, "backend")
	extract = osexec.CommandContext(t.Context(), "go", "run", "-buildvcs=false", "./cmd/source-bundle",
		"extract", "--archive", archive, "--sha256", digest, "--output", backend, "--profile", "backend")
	extract.Dir = root
	raw, err = extract.CombinedOutput()
	require.NoError(t, err, string(raw))
	require.NoDirExists(t, filepath.Join(backend, "offline", "frontend"))
	require.NoDirExists(t, filepath.Join(backend, ".git"))
	for _, file := range append(append([]browser.File{}, manifest.Assets...), browser.File{Name: browser.Filename}) {
		raw, err := os.ReadFile(filepath.Join(source, browserAssetDirectory, filepath.FromSlash(file.Name)))
		require.NoError(t, err)
		target := filepath.Join(backend, browserAssetDirectory, filepath.FromSlash(file.Name))
		require.NoError(t, os.MkdirAll(filepath.Dir(target), 0755))
		require.NoError(t, os.WriteFile(target, raw, 0644))
	}
	environment.SetCanonical("GITHUB_ACTIONS", "false", "GITHUB_REF_NAME", "offline-profile",
		"GITHUB_SHA", snapshot.Revision, "GITHUB_TOKEN", "offline-validation-not-a-credential", "BIFROEST_SIGN", "false")
	ci := osexec.CommandContext(t.Context(), filepath.Join(bin, "go"), "run", "-buildvcs=false",
		"./cmd/build", "build-binary", "--os=linux", "--arch=amd64", "--edition=generic")
	ci.Dir, ci.Env = backend, environment.Strings()
	raw, err = ci.CombinedOutput()
	require.NoError(t, err, string(raw))
	notices, err := filepath.Glob(filepath.Join(backend, "var", "dist", "*", "*.third-party-notices.txt"))
	require.NoError(t, err)
	require.Len(t, notices, 1)
	notice, err := os.ReadFile(notices[0])
	require.NoError(t, err)
	require.Contains(t, string(notice), "Bundled browser notices")
	require.Contains(t, string(notice), "dario.cat/mergo")
	entries, err := os.ReadDir(filepath.Join(source, "dist"))
	require.NoError(t, err)
	require.Len(t, entries, 6, "only the requested binaries and their notices, never release artifacts")
	for _, absent := range append(markers, filepath.Join(directory, "empty-modules", "cache", "download")) {
		_, err := os.Stat(absent)
		require.ErrorIs(t, err, os.ErrNotExist, absent)
	}
}
