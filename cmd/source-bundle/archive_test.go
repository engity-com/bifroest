package main

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/klauspost/compress/zstd"

	"github.com/engity-com/bifroest/internal/sourcebundle"
)

func testBundle(t *testing.T) (string, *sourcebundle.Manifest, []inputFile) {
	t.Helper()
	root := t.TempDir()
	var files []inputFile
	for name, content := range map[string]string{
		"go.mod": "module example.org/project\n", "vendor/example.org/LICENSE": "original copyright\n",
		"web/src/main.ts": "export {};\n", "offline/frontend/linux.pack": "local package data",
		"docs/index.md": "# Docs\n", "docs/assets/favicon.svg": "<svg/>\n",
		"docs/.theme/marcos/main.py":                                    "# Documentation theme\n",
		"docs/guides/evidence.md":                                       "# Evidence\n",
		"docs/setup/kubernetes.md":                                      "# Kubernetes\n",
		"docs/assets/audit-format-vectors/v1/manifest.json":             "{}\n",
		"docs/assets/audit-format-vectors/v1/baudit-v1.baudit":          "\x00\x01audit evidence\xff",
		"docs/assets/recording-format-vectors/cast-v3.cast":             "{\"version\":3}\n",
		"docs/assets/recording-format-vectors/native-v1/bcast-v1.bcast": "\x00\x01recording evidence\xff",
		"docs/assets/downloads/tgz.svg":                                 "<svg/>\n",
		"cmd/source-bundle/templates/build.sh":                          "#!/bin/sh\n",
		"cmd/source-bundle/templates/build.cmd":                         "@echo off\n",
		"cmd/source-bundle/templates/build.ps1":                         "# PowerShell\n",
		"source-bundle.md":                                              "# Offline build\n",
	} {
		filename := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(filename), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filename, []byte(content), 0644); err != nil {
			t.Fatal(err)
		}
		files = append(files, inputFile{name, filename})
	}
	modes := map[string]uint32{}
	files, err := addBundleBuildScripts(files, modes)
	if err != nil {
		t.Fatal(err)
	}
	entries, err := inventoryWithModes(files, modes)
	if err != nil {
		t.Fatal(err)
	}
	manifest := &sourcebundle.Manifest{
		SchemaVersion: 1, Revision: strings.Repeat("a", 40), Version: "v1.2.3",
		SourceDateEpoch: 1234567890, Files: entries, Tools: map[string]string{"go": "1.27.4"},
	}
	return root, manifest, files
}

func TestFrontendExtractionSkipsOtherHostPacksAndUnusedNativeArchives(t *testing.T) {
	root, manifest, files := testBundle(t)
	for _, name := range []string{"offline/frontend/darwin.pack", "offline/frontend/linux-extra/native.tgz"} {
		filename := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(filename), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filename, []byte("unused here"), 0644); err != nil {
			t.Fatal(err)
		}
		files = append(files, inputFile{name, filename})
	}
	var err error
	manifest.Files, err = inventoryWithModes(files, map[string]uint32{"build.sh": 0755})
	if err != nil {
		t.Fatal(err)
	}
	filename := filepath.Join(root, "hosts.tzst")
	if err := writeArchive(filename, manifest, files); err != nil {
		t.Fatal(err)
	}
	digest, _ := sourcebundle.DigestFile(filename)
	output := filepath.Join(t.TempDir(), "out")
	if err := extractForHost(filename, digest, output, "frontend", "linux"); err != nil {
		t.Fatal(err)
	}
	if err := verifyForHost(output, "frontend", "linux"); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"offline/frontend/darwin.pack", "offline/frontend/linux-extra/native.tgz"} {
		if _, err := os.Stat(filepath.Join(output, filepath.FromSlash(name))); !os.IsNotExist(err) {
			t.Fatal("an unused host input was written", name, err)
		}
	}
	if err := verifyForHost(output, "frontend", "win32"); err == nil {
		t.Fatal("missing host pack accepted")
	}
}

func TestArchiveIsReproducibleAndProfilesSkipWrites(t *testing.T) {
	root, manifest, files := testBundle(t)
	first, second := filepath.Join(root, "first.tzst"), filepath.Join(root, "second.tzst")
	for _, name := range []string{first, second} {
		if err := writeArchive(name, manifest, files); err != nil {
			t.Fatal(err)
		}
	}
	a, _ := os.ReadFile(first)
	b, _ := os.ReadFile(second)
	if !bytes.Equal(a, b) {
		t.Fatal("identical inputs must produce byte-identical .tzst files")
	}
	digest, _ := sourcebundle.DigestFile(first)
	for _, profile := range []string{"all", "frontend", "backend"} {
		t.Run(profile, func(t *testing.T) {
			output := filepath.Join(t.TempDir(), "extracted")
			if err := extract(first, digest, output, profile); err != nil {
				t.Fatal(err)
			}
			if err := verify(output, profile); err != nil {
				t.Fatal(err)
			}
			if _, err := os.Stat(filepath.Join(output, ".git")); !os.IsNotExist(err) {
				t.Fatal("source bundle must not depend on a Git checkout")
			}
			for _, file := range files {
				extracted := filepath.Join(output, filepath.FromSlash(file.name))
				_, err := os.Stat(extracted)
				if sourcebundle.Included(file.name, profile) != (err == nil) {
					t.Fatalf("unexpected extraction of %s: %v", file.name, err)
				}
				if !strings.HasPrefix(file.name, "offline/frontend/") {
					actual, err := os.ReadFile(extracted)
					if err != nil {
						t.Fatalf("project input must be retained in every profile: %s: %v", file.name, err)
					}
					expected, err := os.ReadFile(file.source)
					if err != nil || !bytes.Equal(actual, expected) {
						t.Fatalf("project input changed during extraction: %s: %v", file.name, err)
					}
				}
			}
			for name, mode := range map[string]uint32{"build.sh": 0755, "build.cmd": 0644, "build.ps1": 0644} {
				entry, found := manifest.Find(name)
				template, templateFound := manifest.Find("cmd/source-bundle/templates/" + name)
				if !found || !templateFound || entry.SHA256 != template.SHA256 ||
					entry.Size != template.Size || entry.Mode != mode {
					t.Fatal("bundle root script differs from its template or canonical mode", name, entry, template)
				}
				info, err := os.Stat(filepath.Join(output, name))
				if err != nil {
					t.Fatal(err)
				}
				if runtime.GOOS != "windows" && uint32(info.Mode().Perm()) != mode {
					t.Fatal("extracted build script mode differs", name, info.Mode())
				}
			}
		})
	}
}

func TestArchiveRejectsWrongDigestChangedInputsAndUnsafePaths(t *testing.T) {
	root, manifest, files := testBundle(t)
	archive := filepath.Join(root, "input.tzst")
	if err := writeArchive(archive, manifest, files); err != nil {
		t.Fatal(err)
	}
	if err := extract(archive, strings.Repeat("0", 64), filepath.Join(t.TempDir(), "out"), "all"); err == nil {
		t.Fatal("wrong checksum accepted")
	}
	if err := os.WriteFile(files[0].source, []byte("changed"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := writeArchive(filepath.Join(root, "changed.tzst"), manifest, files); err == nil {
		t.Fatal("changed input accepted")
	}
	for _, name := range []string{"../outside", "/absolute", "C:/windows", ".git/config", `a\b`} {
		candidate := *manifest
		candidate.Files = append([]sourcebundle.File(nil), manifest.Files...)
		candidate.Files[0].Name = name
		if err := candidate.Validate(); err == nil {
			t.Errorf("unsafe path %q accepted", name)
		}
	}
}

func TestArchiveRejectsUnlistedPayloadAndSymlinks(t *testing.T) {
	root, manifest, files := testBundle(t)
	archive := filepath.Join(root, "malicious.tzst")
	out, err := os.Create(archive)
	if err != nil {
		t.Fatal(err)
	}
	compressor, _ := zstd.NewWriter(out)
	tw := tar.NewWriter(compressor)
	raw, _ := json.Marshal(manifest)
	if err := tw.WriteHeader(&tar.Header{Name: sourcebundle.Filename, Size: int64(len(raw)), Mode: 0644}); err != nil {
		t.Fatal(err)
	}
	_, _ = tw.Write(raw)
	if err := tw.WriteHeader(&tar.Header{Name: files[0].name, Typeflag: tar.TypeSymlink, Linkname: "../outside"}); err != nil {
		t.Fatal(err)
	}
	_ = tw.Close()
	_ = compressor.Close()
	_ = out.Close()
	digest, _ := sourcebundle.DigestFile(archive)
	if err := extract(archive, digest, filepath.Join(t.TempDir(), "out"), "all"); err == nil {
		t.Fatal("symlink payload accepted")
	}
}

func TestVerifyDetectsMissingAndModifiedFiles(t *testing.T) {
	root, manifest, files := testBundle(t)
	archive := filepath.Join(root, "input.tzst")
	if err := writeArchive(archive, manifest, files); err != nil {
		t.Fatal(err)
	}
	digest, _ := sourcebundle.DigestFile(archive)
	output := filepath.Join(t.TempDir(), "out")
	if err := extract(archive, digest, output, "all"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(output, "go.mod"), []byte("tampered"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := verify(output, "all"); err == nil {
		t.Fatal("tampered source accepted")
	}
	if err := os.Remove(filepath.Join(output, "go.mod")); err != nil {
		t.Fatal(err)
	}
	if err := verify(output, "all"); err == nil {
		t.Fatal("missing source accepted")
	}
}

func TestAcquisitionDoesNotPolluteToolCaches(t *testing.T) {
	t.Setenv("GOCACHE", filepath.Join(t.TempDir(), "tool-build"))
	t.Setenv("GOMODCACHE", filepath.Join(t.TempDir(), "tool-modules"))
	t.Setenv("GOOS", "windows")
	t.Setenv("GITHUB_TOKEN", "must-not-reach-build")
	dependencies := t.TempDir()
	env := acquisitionEnvironment(dependencies)
	joined := strings.Join(env, "\n")
	for _, expected := range []string{
		"GOCACHE=" + filepath.Join(dependencies, "go-build"),
		"GOMODCACHE=" + filepath.Join(dependencies, "go-mod"),
		"GOOS=" + runtime.GOOS,
	} {
		if !strings.Contains(joined, expected) {
			t.Fatal(expected, joined)
		}
	}
	if strings.Contains(joined, "must-not-reach-build") || strings.Contains(joined, "tool-modules") {
		t.Fatal("tool caches or release secrets leaked into acquisition")
	}
}

func TestSourceExecutableModesComeFromGitNotHostFilesystem(t *testing.T) {
	modes, err := gitSourceModes([]byte("100755 abc 0\tcontrib/install\x00100644 def 0\tgo.mod\x00"))
	if err != nil || modes["contrib/install"] != 0755 || modes["go.mod"] != 0644 {
		t.Fatal(modes, err)
	}
	root := t.TempDir()
	filename := filepath.Join(root, "script")
	if err := os.WriteFile(filename, []byte("script"), 0644); err != nil {
		t.Fatal(err)
	}
	files, err := inventoryWithModes([]inputFile{{"contrib/install", filename}}, modes)
	if err != nil || files[0].Mode != 0755 {
		t.Fatal("Git executable intent was lost on a non-executable filesystem", files, err)
	}
	for _, raw := range []string{"120000 abc 0\tlink\x00", "100644 abc 1\tconflict\x00"} {
		if _, err := gitSourceModes([]byte(raw)); err == nil {
			t.Fatal("unsupported Git entry accepted", raw)
		}
	}
}

func TestAcquisitionUsesFrozenProjectInputs(t *testing.T) {
	_, expected, files := testBundle(t)
	frozen, err := freezeProjectInputs(t.TempDir(), files, expected.Files)
	if err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(frozen[0].source)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(files[0].source, []byte("editor changed original"), 0644); err != nil {
		t.Fatal(err)
	}
	after, err := os.ReadFile(frozen[0].source)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("dependency acquisition still reads mutable working-tree sources", err)
	}
	if _, err := freezeProjectInputs(t.TempDir(), files, expected.Files); err == nil {
		t.Fatal("changed inputs were accepted while freezing")
	}
}

func TestOriginalLicenseEvidenceAndSPDX(t *testing.T) {
	module := t.TempDir()
	license := filepath.Join(module, "LICENSE")
	notice := filepath.Join(module, "bundled", "NOTICE.txt")
	if err := os.MkdirAll(filepath.Dir(notice), 0755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{license, notice} {
		if err := os.WriteFile(name, []byte("Original copyright\r\nDo not rewrite.\r\n"), 0644); err != nil {
			t.Fatal(err)
		}
	}
	names, err := licenseEvidence(module)
	if err != nil || len(names) != 2 {
		t.Fatal(names, err)
	}
	stage := t.TempDir()
	files, paths, err := storeEvidence(stage, "go:example.org/lib@v1", module, names)
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range files {
		raw, _ := os.ReadFile(file.source)
		if !bytes.Contains(raw, []byte("\r\n")) {
			t.Fatal("original license bytes were normalized")
		}
	}
	id := sha256.Sum256([]byte("go:example.org/lib@v1"))
	component := sourcebundle.Component{Name: "example.org/lib", Version: "v1",
		Source: "https://example.org/lib", LicenseDeclared: "LicenseRef-" + hex.EncodeToString(id[:]),
		LicenseFiles: paths}
	sbom, err := writeSourceSBOM(stage, strings.Repeat("a", 40), "v1", 1, []sourcebundle.Component{component}, files)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(sbom.source)
	if !bytes.Contains(raw, []byte(`"licenseConcluded": "NOASSERTION"`)) ||
		!bytes.Contains(raw, []byte("Original copyright")) {
		t.Fatal("SBOM must preserve evidence without claiming legal approval")
	}
}

func TestHelpDoesNotRunAcquisition(t *testing.T) {
	if err := run(context.Background(), []string{"--help"}); err != nil {
		t.Fatal(err)
	}
}

func BenchmarkArchiveStreaming(b *testing.B) {
	root := b.TempDir()
	name := filepath.Join(root, "source")
	if err := os.WriteFile(name, bytes.Repeat([]byte("source code and license text\n"), 1<<16), 0644); err != nil {
		b.Fatal(err)
	}
	files := []inputFile{{"source", name}}
	entries, err := inventory(files)
	if err != nil {
		b.Fatal(err)
	}
	manifest := &sourcebundle.Manifest{SchemaVersion: 1, Revision: strings.Repeat("a", 40), Version: "test", Files: entries}
	b.SetBytes(entries[0].Size)
	b.ReportAllocs()
	for b.Loop() {
		if err := writeArchive(filepath.Join(root, "bundle.tzst"), manifest, files); err != nil {
			b.Fatal(err)
		}
	}
}

var _ io.Reader = (*bytes.Reader)(nil)
