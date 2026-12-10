package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"

	"github.com/engity-com/bifroest/internal/build/gotool"
	"github.com/engity-com/bifroest/internal/sourcebundle"
	"github.com/engity-com/bifroest/internal/toolcatalog"
)

type prepareOptions struct {
	root, output, version, cache, platforms string
	epoch                                   int64
	allowDirty                              bool
}

func (options prepareOptions) archiveFilename(root string) string {
	if options.output != "" {
		return options.output
	}
	return filepath.Join(root, "var", "dist", sourcebundle.ArchiveFilename)
}

func prepare(ctx context.Context, options prepareOptions) error {
	root, err := filepath.Abs(options.root)
	if err != nil {
		return err
	}
	if options.cache == "" {
		options.cache = filepath.Join(root, ".cache", "source-bundle", "dependencies")
	}
	cache, err := filepath.Abs(options.cache)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(cache, 0755); err != nil {
		return err
	}
	env := acquisitionEnvironment(cache)
	git := func(args ...string) ([]byte, error) { return command(ctx, root, env, "git", args...) }
	revision, err := git("rev-parse", "--verify", "HEAD")
	if err != nil {
		return err
	}
	status, err := git("status", "--porcelain", "--untracked-files=normal")
	if err != nil {
		return err
	}
	if len(status) != 0 && !options.allowDirty {
		return fmt.Errorf("source bundle requires a clean checkout (use --allow-dirty only for development)")
	}
	if options.epoch == 0 {
		raw, err := git("show", "-s", "--format=%ct", "HEAD")
		if err != nil {
			return err
		}
		options.epoch, err = strconv.ParseInt(strings.TrimSpace(string(raw)), 10, 64)
		if err != nil {
			return err
		}
	}
	listArgs := []string{"ls-files", "-z"}
	if options.allowDirty {
		listArgs = append(listArgs, "--cached", "--others", "--exclude-standard")
	}
	tracked, err := git(listArgs...)
	if err != nil {
		return err
	}
	index, err := git("ls-files", "--stage", "-z")
	if err != nil {
		return err
	}
	modes, err := gitSourceModes(index)
	if err != nil {
		return err
	}
	var files []inputFile
	for _, name := range bytes.Split(tracked, []byte{0}) {
		if len(name) != 0 {
			if _, err := os.Lstat(filepath.Join(root, filepath.FromSlash(string(name)))); options.allowDirty && os.IsNotExist(err) {
				continue // Explicit development snapshots may include tracked deletions.
			}
			if strings.HasPrefix(string(name), "vendor/") || strings.HasPrefix(string(name), "offline/") ||
				string(name) == sourcebundle.Filename {
				return fmt.Errorf("generated bundle files must not be tracked: %s", name)
			}
			files = append(files, inputFile{string(name), filepath.Join(root, filepath.FromSlash(string(name)))})
		}
	}
	// Freeze project sources before acquisition, so even transient editor changes
	// cannot influence Go/Bun resolution without appearing in the snapshot.
	sourceFiles, err := inventoryWithModes(files, modes)
	if err != nil {
		return err
	}
	stage, err := os.MkdirTemp(cache, "staging-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(stage) }()
	originalFiles := append([]inputFile(nil), files...)
	workRoot := filepath.Join(stage, "project")
	frozen, err := freezeProjectInputs(workRoot, files, sourceFiles)
	if err != nil {
		return err
	}
	files, err = addBundleBuildScripts(frozen, modes)
	if err != nil {
		return err
	}
	tools, err := pinnedTools(workRoot)
	if err != nil {
		return err
	}
	for tool, expected := range map[string]string{"go": "go" + tools["go"], "bun": tools["bun"]} {
		args := []string{"--version"}
		if tool == "go" {
			args = []string{"env", "GOVERSION"}
		}
		raw, err := command(ctx, workRoot, env, tool, args...)
		if err != nil {
			return fmt.Errorf("%s must be the pinned version %s: %w", tool, expected, err)
		}
		if actual := strings.TrimSpace(string(raw)); !toolcatalog.SkipVersionChecks() && actual != expected {
			return fmt.Errorf("%s must be the pinned version %s, got %q", tool, expected, actual)
		}
	}
	fmt.Fprintln(os.Stderr, "Preparing Go vendor sources and original license evidence...")
	vendor := filepath.Join(stage, "vendor")
	if _, err := command(ctx, workRoot, env, "go", "mod", "vendor", "-o", vendor); err != nil {
		return err
	}
	vendored, err := directoryFiles(vendor, "vendor")
	if err != nil {
		return err
	}
	files = append(files, vendored...)
	components, err := projectComponents(workRoot, strings.TrimSpace(string(revision)), options.version, sourceFiles)
	if err != nil {
		return err
	}
	modules, evidence, err := goComponents(ctx, workRoot, vendor, stage, env)
	if err != nil {
		return err
	}
	files = append(files, evidence...)
	components = append(components, modules...)
	fmt.Fprintln(os.Stderr, "Preparing isolated vendored go-licenses sources...")
	toolRoot := filepath.Join(stage, filepath.FromSlash(gotool.Directory))
	if err := gotool.Prepare(ctx, workRoot, toolRoot, env); err != nil {
		return err
	}
	toolFiles, err := directoryFiles(toolRoot, gotool.Directory)
	if err != nil {
		return err
	}
	files = append(files, toolFiles...)
	toolModules, toolEvidence, err := goComponents(ctx, toolRoot, filepath.Join(toolRoot, "vendor"), stage, env)
	if err != nil {
		return err
	}
	for i := range toolModules {
		toolModules[i].Scope = "build-tool/go-licenses (isolated vendored tool, not application dependencies)"
	}
	files = append(files, toolEvidence...)
	components = append(components, toolModules...)
	for _, platform := range strings.Split(options.platforms, ",") {
		if !slices.Contains([]string{"linux", "darwin", "win32"}, platform) {
			return fmt.Errorf("unsupported Bun build host %q", platform)
		}
		fmt.Fprintf(os.Stderr, "Preparing Bun packages for %s (all locked CPU/libc variants)...\n", platform)
		packages, inputs, err := frontendComponents(ctx, workRoot, stage, cache, platform, env)
		if err != nil {
			return err
		}
		components = append(components, packages...)
		files = append(files, inputs...)
	}
	slices.SortFunc(components, func(a, b sourcebundle.Component) int {
		return strings.Compare(a.Ecosystem+"\x00"+a.Name+"\x00"+a.Version+"\x00"+a.Scope,
			b.Ecosystem+"\x00"+b.Name+"\x00"+b.Version+"\x00"+b.Scope)
	})
	files, err = uniqueInputs(files)
	if err != nil {
		return err
	}
	sbom, err := writeSourceSBOM(stage, strings.TrimSpace(string(revision)), options.version, options.epoch, components, files)
	if err != nil {
		return err
	}
	files = append(files, sbom)
	entries, err := inventoryWithModes(files, modes)
	if err != nil {
		return err
	}
	// Source files occupy an arbitrary position after sorting the extra inputs.
	for _, expected := range sourceFiles {
		index, found := slices.BinarySearchFunc(entries, expected.Name, func(file sourcebundle.File, name string) int {
			return strings.Compare(file.Name, name)
		})
		if !found || entries[index] != expected {
			return fmt.Errorf("project input %q changed during source preparation", expected.Name)
		}
	}
	current, err := inventoryWithModes(originalFiles, modes)
	if err != nil || !slices.Equal(current, sourceFiles) {
		return fmt.Errorf("working tree inputs changed during source preparation: %v", err)
	}
	for _, check := range []struct {
		args     []string
		expected []byte
	}{
		{[]string{"rev-parse", "--verify", "HEAD"}, revision},
		{[]string{"status", "--porcelain", "--untracked-files=normal"}, status},
		{listArgs, tracked},
		{[]string{"ls-files", "--stage", "-z"}, index},
	} {
		actual, err := git(check.args...)
		if err != nil {
			return err
		}
		if !bytes.Equal(actual, check.expected) {
			return fmt.Errorf("git source state changed during preparation")
		}
	}
	manifest := &sourcebundle.Manifest{
		SchemaVersion: sourcebundle.SchemaVersion, Revision: strings.TrimSpace(string(revision)),
		Version: options.version, SourceDateEpoch: options.epoch, Dirty: len(status) != 0,
		Tools: tools, Files: entries, Components: components,
	}
	options.output = options.archiveFilename(root)
	if err := writeArchive(options.output, manifest, files); err != nil {
		return err
	}
	digest, err := sourcebundle.DigestFile(options.output)
	if err != nil {
		return err
	}
	if err := os.WriteFile(options.output+".sha256", []byte(digest+"  "+filepath.Base(options.output)+"\n"), 0644); err != nil {
		return err
	}
	fmt.Printf("%s  %s\n", digest, options.output)
	if output := os.Getenv("GITHUB_OUTPUT"); output != "" {
		f, err := os.OpenFile(output, os.O_APPEND|os.O_WRONLY, 0600)
		if err != nil {
			return err
		}
		defer func() { _ = f.Close() }()
		if _, err = fmt.Fprintf(f, "filename=%s\nsha256=%s\nrevision=%s\nepoch=%d\nsevenzip-version=%s\n",
			filepath.Base(options.output), digest, manifest.Revision, manifest.SourceDateEpoch, tools["sevenzip"]); err != nil {
			return err
		}
		for _, profile := range []struct{ name, profile, host string }{
			{"backend", "backend", ""},
			{"frontend-linux", "frontend", "linux"},
			{"frontend-darwin", "frontend", "darwin"},
			{"frontend-win32", "frontend", "win32"},
		} {
			// SafeName rejects newlines, so no archive filename can terminate
			// this GitHub Actions multiline value.
			if _, err := fmt.Fprintf(f, "excludes-%s<<BIFROEST_SOURCE_BUNDLE_PROFILE\n%sBIFROEST_SOURCE_BUNDLE_PROFILE\n",
				profile.name, manifest.TarExcludes(profile.profile, profile.host)); err != nil {
				return err
			}
		}
		metadata := map[string]string{
			"schemaVersion": "1", "filename": filepath.Base(options.output), "sha256": digest,
			"revision": manifest.Revision, "epoch": strconv.FormatInt(manifest.SourceDateEpoch, 10),
			"sevenzip-version":         tools["sevenzip"],
			"excludes-backend":         manifest.TarExcludes("backend", ""),
			"excludes-frontend-linux":  manifest.TarExcludes("frontend", "linux"),
			"excludes-frontend-darwin": manifest.TarExcludes("frontend", "darwin"),
			"excludes-frontend-win32":  manifest.TarExcludes("frontend", "win32"),
		}
		bootstrap, found := manifest.Find(".github/actions/source-bundle/action.yml")
		if !found {
			return fmt.Errorf("source bundle is missing its bootstrap action")
		}
		metadata["bootstrap-sha256"] = bootstrap.SHA256
		encoded, err := json.Marshal(metadata)
		if err != nil {
			return err
		}
		if _, err := fmt.Fprintf(f, "metadata=%s\n", encoded); err != nil {
			return err
		}
		return f.Close()
	}
	return nil
}

// Application and build-tool modules may share an original notice. Retain one
// byte-identical copy, while keeping their distinct component scopes in the SBOM.
func uniqueInputs(files []inputFile) ([]inputFile, error) {
	seen := map[string]string{}
	var result []inputFile
	for _, file := range files {
		if previous, found := seen[file.name]; found {
			left, err := sourcebundle.DigestFile(previous)
			if err != nil {
				return nil, err
			}
			right, err := sourcebundle.DigestFile(file.source)
			if err != nil || left != right {
				return nil, fmt.Errorf("conflicting duplicate source input %s", file.name)
			}
			continue
		}
		seen[file.name] = file.source
		result = append(result, file)
	}
	return result, nil
}

func freezeProjectInputs(root string, files []inputFile, expected []sourcebundle.File) ([]inputFile, error) {
	manifest := &sourcebundle.Manifest{Files: expected}
	result := make([]inputFile, 0, len(files))
	for i, file := range files {
		target := filepath.Join(root, filepath.FromSlash(file.name))
		if err := copyInput(file.source, target); err != nil {
			return nil, err
		}
		if err := os.Chmod(target, os.FileMode(expected[i].Mode)); err != nil {
			return nil, err
		}
		if err := manifest.VerifyFile(os.DirFS(root), file.name); err != nil {
			return nil, fmt.Errorf("project input changed while freezing sources: %w", err)
		}
		result = append(result, inputFile{file.name, target})
	}
	return result, nil
}

// Git owns executable intent even on hosts/filesystems without POSIX mode
// bits. Never make a Windows-prepared snapshot silently lose installer scripts'
// executable modes. Untracked development inputs retain their local modes.
func gitSourceModes(raw []byte) (map[string]uint32, error) {
	result := map[string]uint32{}
	for _, record := range bytes.Split(raw, []byte{0}) {
		if len(record) == 0 {
			continue
		}
		header, name, ok := strings.Cut(string(record), "\t")
		fields := strings.Fields(header)
		if !ok || len(fields) != 3 || fields[2] != "0" || !sourcebundle.SafeName(name) {
			return nil, fmt.Errorf("unsupported or unmerged Git source entry %q", record)
		}
		var mode uint32
		switch fields[0] {
		case "100644":
			mode = 0644
		case "100755":
			mode = 0755
		default:
			return nil, fmt.Errorf("source bundle requires regular Git files, not %s: %s", fields[0], name)
		}
		if _, found := result[name]; found {
			return nil, fmt.Errorf("duplicate Git source entry %q", name)
		}
		result[name] = mode
	}
	return result, nil
}

func command(ctx context.Context, dir string, env []string, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Dir, cmd.Env, cmd.Stderr = dir, env, os.Stderr
	raw, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("%s %v: %w", name, args, err)
	}
	return raw, nil
}

func acquisitionEnvironment(cache string) []string {
	values := map[string]string{}
	for _, line := range os.Environ() {
		key, value, _ := strings.Cut(line, "=")
		upper := strings.ToUpper(key)
		if upper == "GOOS" || upper == "GOARCH" || upper == "GOARM" || upper == "GOARM64" ||
			upper == "GOAMD64" || upper == "GO386" || upper == "GORISCV64" || upper == "GOPPC64" ||
			upper == "GITHUB_TOKEN" || upper == "GH_TOKEN" || upper == "MISE_GITHUB_TOKEN" ||
			strings.HasPrefix(upper, "BIFROEST_DARWIN_") || strings.HasPrefix(upper, "BIFROEST_AZURE_") {
			continue
		}
		values[key] = value
	}
	// Never inherit the tiny tool cache into dependency acquisition.
	for key, value := range map[string]string{
		"GOENV": "off", "GOWORK": "off", "GOFLAGS": "-mod=readonly", "GOTOOLCHAIN": "local",
		"GOOS": runtime.GOOS, "GOARCH": runtime.GOARCH, "CGO_ENABLED": "0",
		"GOCACHE": filepath.Join(cache, "go-build"), "GOMODCACHE": filepath.Join(cache, "go-mod"),
		"BUN_CONFIG_NO_CLEAR_TERMINAL": "1",
	} {
		for existing := range values {
			if strings.EqualFold(existing, key) {
				delete(values, existing)
			}
		}
		values[key] = value
	}
	result := make([]string, 0, len(values))
	for key, value := range values {
		result = append(result, key+"="+value)
	}
	slices.Sort(result)
	return result
}

func withEnvironment(env []string, key, value string) []string {
	result := make([]string, 0, len(env)+1)
	for _, line := range env {
		name, _, _ := strings.Cut(line, "=")
		if !strings.EqualFold(name, key) {
			result = append(result, line)
		}
	}
	return append(result, key+"="+value)
}

func pinnedTools(root string) (map[string]string, error) {
	result, err := toolcatalog.Read(root)
	if err != nil {
		return nil, err
	}
	if result["go"] == "" || result["bun"] == "" {
		return nil, fmt.Errorf("missing pinned Go/Bun versions")
	}
	return result, nil
}

func directoryFiles(directory, prefix string) ([]inputFile, error) {
	var result []inputFile
	err := filepath.WalkDir(directory, func(name string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			return nil
		}
		relative, err := filepath.Rel(directory, name)
		if err != nil {
			return err
		}
		result = append(result, inputFile{prefix + "/" + filepath.ToSlash(relative), name})
		return nil
	})
	return result, err
}

func copyInput(from, to string) error {
	source, err := os.Open(from)
	if err != nil {
		return err
	}
	defer func() { _ = source.Close() }()
	if err := os.MkdirAll(filepath.Dir(to), 0755); err != nil {
		return err
	}
	target, err := os.OpenFile(to, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0644)
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(target, source)
	closeErr := target.Close()
	if copyErr != nil {
		return copyErr
	}
	return closeErr
}

func writeJSON(filename string, value any) error {
	raw, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(filename), 0755); err != nil {
		return err
	}
	return os.WriteFile(filename, append(raw, '\n'), 0644)
}
