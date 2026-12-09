package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/engity-com/bifroest"
	"github.com/engity-com/bifroest/internal/build/browser"
	"github.com/engity-com/bifroest/internal/sourcebundle"
)

func webuiFixture(t *testing.T) (string, string) {
	t.Helper()
	root := t.TempDir()
	put := func(name, content string) {
		t.Helper()
		filename := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(filename), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filename, []byte(content), 0644); err != nil {
			t.Fatal(err)
		}
	}
	inputs := map[string]string{
		"go.mod":                                       "",
		"pkg/webui/assets/README.txt":                  "",
		"offline/frontend/linux.pack":                  "frontend compiler/cache inputs",
		"offline/tools/go-licenses/go.mod":             "isolated tool module",
		"offline/tools/go-licenses/vendor/modules.txt": "vendored tool dependencies",
		"offline/licenses/_runtime/LICENSE":            "runtime notice",
		"offline/licenses/_compiler/LICENSE":           "frontend build-tool notice",
		"offline/source-bundle.spdx.json":              "{}",
	}
	var files []inputFile
	for name, content := range inputs {
		put(name, content)
		files = append(files, inputFile{name, filepath.Join(root, filepath.FromSlash(name))})
	}
	entries, err := inventory(files)
	if err != nil {
		t.Fatal(err)
	}
	snapshot := sourcebundle.Manifest{
		SchemaVersion: 1, Revision: strings.Repeat("a", 40), Version: "v1.2.3",
		SourceDateEpoch: 1234567890, Files: entries,
		Components: []sourcebundle.Component{
			{Name: "@fixture/library", Version: "1.2.3", Ecosystem: "npm", Source: "https://registry.npmjs.org/@fixture/library",
				Integrity:       "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==",
				LicenseDeclared: "MIT", LicenseFiles: []string{"offline/licenses/_runtime/LICENSE"}, Scope: "source-bundle/linux"},
			{Name: "fixture-compiler", Version: "1.0.0", Ecosystem: "npm", Source: "https://registry.npmjs.org/fixture-compiler",
				LicenseDeclared: "MIT", LicenseFiles: []string{"offline/licenses/_compiler/LICENSE"}, Scope: "source-bundle/linux"},
		},
	}
	raw, err := json.Marshal(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	put(sourcebundle.Filename, string(raw))
	archive := filepath.Join(root, sourcebundle.ArchiveFilename)
	if err := writeArchive(archive, &snapshot, files); err != nil {
		t.Fatal(err)
	}
	parent, err := sourcebundle.DigestFile(archive)
	if err != nil {
		t.Fatal(err)
	}
	uiRaw, err := os.ReadFile("../../internal/build/browser/testdata/minimal.json")
	if err != nil {
		t.Fatal(err)
	}
	var ui browser.Manifest
	if err := json.Unmarshal(uiRaw, &ui); err != nil {
		t.Fatal(err)
	}
	ui.Bun, ui.Go = bifroest.ToolVersion("bun"), "go"+bifroest.ToolVersion("go")
	for _, file := range ui.Assets {
		put("pkg/webui/assets/"+file.Name, "")
	}
	ui.Assets = append(ui.Assets, browser.File{Name: "frontend-licenses.txt",
		SHA256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"})
	put("pkg/webui/assets/frontend-licenses.txt", "")
	uiRaw, err = json.Marshal(ui)
	if err != nil {
		t.Fatal(err)
	}
	put("pkg/webui/assets/"+browser.Filename, string(uiRaw))
	put("web/node_modules/@fixture/library/package.json", `{"name":"@fixture/library","version":"1.2.3","license":"MIT"}`)
	put("web/node_modules/@fixture/library/src/index.ts", "export const originalSource = true;\n")
	put("web/node_modules/fixture-compiler/package.json", `{"name":"fixture-compiler","version":"1.0.0","license":"MIT"}`)
	put("web/node_modules/fixture-compiler/compiler.node", "native frontend compiler must not ship")
	return root, parent
}

func TestWebUISourceBundlePreservesOriginalAndOmitsFrontendToolsAndGoOutputs(t *testing.T) {
	root, parent := webuiFixture(t)
	metadata := filepath.Join(t.TempDir(), "outputs")
	if err := os.WriteFile(metadata, nil, 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GITHUB_OUTPUT", metadata)
	output := filepath.Join(root, "var", "dist", "bifroest-source-with-webui-bundle.tzst")
	if err := withWebUI(t.Context(), root, "", parent); err != nil {
		t.Fatal(err)
	}
	digest, err := sourcebundle.DigestFile(output)
	if err != nil {
		t.Fatal(err)
	}
	checksum, err := os.ReadFile(output + ".sha256")
	if err != nil || string(checksum) != digest+"  bifroest-source-with-webui-bundle.tzst\n" {
		t.Fatal("checksum must reference the version-independent archive filename", err)
	}
	outputs, err := os.ReadFile(metadata)
	if err != nil || string(outputs) != "filename=bifroest-source-with-webui-bundle.tzst\nsha256="+digest+"\n" {
		t.Fatal("workflow outputs must reference the version-independent archive filename", err)
	}
	extracted := filepath.Join(t.TempDir(), "source")
	if err := extract(output, digest, extracted, "all"); err != nil {
		t.Fatal(err)
	}
	if err := verify(extracted, "all"); err != nil {
		t.Fatal(err)
	}
	snapshot, err := sourcebundle.Read(os.DirFS(extracted))
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.Variant != "with-webui" || snapshot.ParentSHA256 != parent ||
		snapshot.Version != "v1.2.3" || snapshot.Revision != strings.Repeat("a", 40) {
		t.Fatal("prepared archive lost its original source identity", snapshot)
	}
	for _, file := range snapshot.Files {
		if strings.HasPrefix(file.Name, "offline/frontend/") || strings.Contains(file.Name, "compiler.node") ||
			strings.HasPrefix(file.Name, "pkg/webui/assets/") && browser.GoAsset(strings.TrimPrefix(file.Name, "pkg/webui/assets/")) {
			t.Fatal("unwanted generated frontend/Go input", file.Name)
		}
	}
	for _, name := range []string{"offline/tools/go-licenses/vendor/modules.txt", "offline/webui-build.json", "pkg/webui/assets/frontend-licenses.txt"} {
		if _, found := snapshot.Find(name); !found {
			t.Fatal("required source input missing", name)
		}
	}
	key := sha256.Sum256([]byte("@fixture/library@1.2.3"))
	if _, found := snapshot.Find("offline/webui-sources/_" + hex.EncodeToString(key[:]) + "/src/index.ts"); !found {
		t.Fatal("runtime source input was not retained")
	}
	if _, found := snapshot.Find("offline/licenses/_compiler/LICENSE"); found {
		t.Fatal("discarded build-tool evidence should not imply the tool is shipped")
	}
	after, err := sourcebundle.DigestFile(filepath.Join(root, sourcebundle.ArchiveFilename))
	if err != nil || after != parent {
		t.Fatal("complete original archive changed", err)
	}
	repeated := filepath.Join(t.TempDir(), "repeated.tzst")
	if err := withWebUI(t.Context(), root, repeated, parent); err != nil {
		t.Fatal(err)
	}
	again, err := sourcebundle.DigestFile(repeated)
	if err != nil || again != digest {
		t.Fatal("derived archive is not reproducible", err)
	}
}

func TestWebUISourceBundleNeverOverwritesTheCompleteArchive(t *testing.T) {
	root, parent := webuiFixture(t)
	for _, name := range []string{"bifroest-source-bundle.tzst", "bifroest-v1.2.3-source-bundle.tzst"} {
		if err := withWebUI(t.Context(), root, filepath.Join(root, name), parent); err == nil ||
			!strings.Contains(err.Error(), "must not be overwritten") {
			t.Fatalf("complete archive %q was not protected: %v", name, err)
		}
	}
	after, err := sourcebundle.DigestFile(filepath.Join(root, sourcebundle.ArchiveFilename))
	if err != nil || after != parent {
		t.Fatal("complete original archive changed", err)
	}
}

func TestWebUISourceBundleRejectsChangedSourceAssetsAndLinkedNpmInputs(t *testing.T) {
	for _, change := range []string{"source", "asset", "npm-link"} {
		t.Run(change, func(t *testing.T) {
			root, parent := webuiFixture(t)
			if change == "npm-link" {
				if err := os.Symlink(filepath.Join(root, "go.mod"), filepath.Join(root, "web/node_modules/@fixture/library/linked")); err != nil {
					t.Skipf("symlinks unavailable: %v", err)
				}
			} else {
				name := "go.mod"
				if change == "asset" {
					name = "pkg/webui/assets/index.html"
				}
				if err := os.WriteFile(filepath.Join(root, filepath.FromSlash(name)), []byte("tampered"), 0644); err != nil {
					t.Fatal(err)
				}
			}
			if err := withWebUI(t.Context(), root, filepath.Join(t.TempDir(), "rejected.tzst"), parent); err == nil {
				t.Fatal("changed or linked input was accepted")
			}
		})
	}
}
