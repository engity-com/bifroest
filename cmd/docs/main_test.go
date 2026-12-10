package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/BurntSushi/toml"
	"github.com/anmitsu/go-shlex"
	"github.com/engity-com/bifroest/internal/docsite"
)

func TestCommandRejectsIncompleteArguments(t *testing.T) {
	for _, args := range [][]string{
		nil, {"unknown"}, {"snapshot", "extra"},
		{"build", "--manifest", "manifest.json"},
		{"build", "--assets", "assets.txt"},
		{"build", "--version", "v1.2.3"},
		{"build", "--serve-production"},
		{"build", "--serve", "--serve-production"},
		{"build", "--serve", "--preview-release", "../manifest.json"},
		{"snapshot", "--serve-production"},
	} {
		if err := run(args); err == nil {
			t.Fatalf("accepted invalid arguments: %v", args)
		}
	}
}

func TestDefaultPreviewRendersPublishedDownloads(t *testing.T) {
	if os.Getenv("BIFROEST_TEST_DOCS_HUGO") != "1" {
		t.Skip("run mise run test:docs")
	}
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	var config struct {
		Tasks map[string]map[string]any
	}
	if _, err := toml.DecodeFile(filepath.Join(root, "mise.toml"), &config); err != nil {
		t.Fatal(err)
	}
	command, ok := config.Tasks["serve:docs"]["run"].(string)
	if !ok {
		t.Fatal("default preview command missing")
	}
	args, err := shlex.Split(command, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(args) < 4 || !slices.Equal(args[:4], []string{"go", "run", "./cmd/docs", "build"}) ||
		!slices.Contains(args, "--serve") {
		t.Fatal("default preview no longer uses the native documentation CLI")
	}
	capture := slices.Index(args, "--preview-release")
	if capture < 0 || capture+1 >= len(args) {
		t.Fatal("default preview lost its release capture")
	}
	manifest, assets, version, err := previewCapture(root, args[capture+1])
	if err != nil {
		t.Fatal(err)
	}
	if version == "" {
		t.Skip("capture the public preview inputs as described in CONTRIBUTING.md")
	}
	t.Chdir(root)
	// Exercise the actual serve task's inputs through the same CLI, replacing
	// only the long-running watcher with a disposable static build.
	directory := t.TempDir()
	args = slices.Delete(args, capture, capture+2)
	args = slices.DeleteFunc(args[3:], func(value string) bool { return value == "--serve" })
	if err := run(append(args, "--output", directory, "--manifest", manifest, "--assets", assets, "--version", version)); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(directory, "versions-v2.json")); !os.IsNotExist(err) {
		t.Fatalf("the preview versions index must not exist in static output: %v", err)
	}
	for _, platform := range []string{"linux", "macos", "windows"} {
		raw, err := os.ReadFile(filepath.Join(directory, "setup", platform, "index.html"))
		if err != nil {
			t.Fatal(err)
		}
		content := string(raw)
		if !strings.Contains(content, `data-kind="package_downloads"`) ||
			!strings.Contains(content, "https://github.com/engity-com/bifroest/releases/download/") ||
			!strings.Contains(content, "Download SPDX SBOM") ||
			strings.Contains(content, "No verified release data supplied") {
			t.Fatalf("%s: default preview does not show real package/SBOM tables", platform)
		}
		if strings.Contains(content, "data-bifroest-version-preview") {
			t.Fatalf("%s: static output links as if it were the preview", platform)
		}
	}
	for _, path := range []string{"index.html", "setup/index.html"} {
		raw, err := os.ReadFile(filepath.Join(directory, filepath.FromSlash(path)))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(raw), `data-bifroest-release-banner="preview">`) ||
			!strings.Contains(string(raw), "You're viewing a development preview.") {
			t.Fatalf("%s: the development notice must render even without JavaScript", path)
		}
	}
}

func TestPreviewCaptureIsOptionalButMustBeComplete(t *testing.T) {
	root := t.TempDir()
	const tag = "v1.1.2"
	if manifest, assets, version, err := previewCapture(root, tag); err != nil ||
		manifest != "" || assets != "" || version != "" {
		t.Fatalf("a fresh checkout must support a preview without release data: %v", err)
	}
	dir := filepath.Join(root, "var", "docs-migration", "releases", tag)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := previewCapture(root, tag); err == nil {
		t.Fatal("a partial release capture must not silently fall back")
	}
}

func TestSnapshotAndCompareCommands(t *testing.T) {
	directory := t.TempDir()
	site := filepath.Join(directory, "site")
	if err := os.Mkdir(site, 0755); err != nil {
		t.Fatal(err)
	}
	page := filepath.Join(site, "index.html")
	if err := os.WriteFile(page, []byte(`<article class="td-content"><h2 id="MixedCase">Title</h2></article>`), 0644); err != nil {
		t.Fatal(err)
	}
	before := filepath.Join(directory, "before.json")
	if err := run([]string{"snapshot", "--site", site, "--output", before}); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(before)
	if err != nil {
		t.Fatal(err)
	}
	var snapshot docsite.Snapshot
	if err := json.Unmarshal(raw, &snapshot); err != nil {
		t.Fatal(err)
	}
	if len(snapshot.Pages) != 1 || snapshot.Pages[0].URL != "/" {
		t.Fatalf("bad snapshot: %+v", snapshot)
	}
	if err := os.WriteFile(page, []byte(`<h2 id="mixedcase">Title</h2>`), 0644); err != nil {
		t.Fatal(err)
	}
	difference := filepath.Join(directory, "difference.json")
	err = run([]string{"compare", "--site", site, "--before", before, "--output", difference})
	if err == nil || !strings.Contains(err.Error(), "1 public") {
		t.Fatalf("missing anchor was not rejected: %v", err)
	}
}
