package gotool

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type compilerLicenseFixture struct {
	compiler           Compiler
	project, relocated string
	text               []byte
}

func newCompilerLicenseFixture(t *testing.T) compilerLicenseFixture {
	t.Helper()
	text, err := os.ReadFile(filepath.Join("..", "..", "..", ReviewedLicensePath))
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	fixture := compilerLicenseFixture{
		compiler:  Compiler{Version: "go1.26.9+fedora", Root: filepath.Join(root, "usr", "lib", "golang")},
		project:   filepath.Join(root, "project"),
		relocated: filepath.Join(root, "usr", "share", "licenses", "golang", "LICENSE"),
		text:      text,
	}
	if err := os.MkdirAll(fixture.compiler.Root, 0755); err != nil {
		t.Fatal(err)
	}
	writeCompilerLicenseFixture(t, filepath.Join(fixture.project, ReviewedLicensePath), text)
	return fixture
}

func TestCompilerLicenseReusesReviewedTextAcrossGoReleases(t *testing.T) {
	fixture := newCompilerLicenseFixture(t)
	writeCompilerLicenseFixture(t, filepath.Join(fixture.compiler.Root, "LICENSE"), fixture.text)
	for version, expected := range map[string]string{
		"go1.27.5":        "BSD-3-Clause-Go-1.27.5.txt",
		"go1.60.1+fedora": "BSD-3-Clause-Go-1.60.1.txt",
	} {
		fixture.compiler.Version = version
		_, name, err := fixture.compiler.License(fixture.project)
		if err != nil || name != expected {
			t.Fatalf("compiler %s: wanted %s, got %q (%v)", version, expected, name, err)
		}
	}
}

func writeCompilerLicenseFixture(t *testing.T, name string, raw []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(name), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(name, raw, 0644); err != nil {
		t.Fatal(err)
	}
}

func TestCompilerLicenseSupportsUpstreamAndFedoraLayouts(t *testing.T) {
	for _, layout := range []string{"upstream", "upstream-custom", "fedora", "fedora-symlinked-root"} {
		t.Run(layout, func(t *testing.T) {
			fixture := newCompilerLicenseFixture(t)
			wantSource := fixture.relocated
			writeCompilerLicenseFixture(t, fixture.relocated, fixture.text)
			if layout == "upstream-custom" {
				fixture.compiler.Root = filepath.Join(t.TempDir(), "custom-sdk")
			}
			switch layout {
			case "upstream", "upstream-custom":
				wantSource = filepath.Join(fixture.compiler.Root, "LICENSE")
				writeCompilerLicenseFixture(t, wantSource, fixture.text)
				writeCompilerLicenseFixture(t, fixture.relocated, []byte("do not replace the selected SDK's license\n"))
			case "fedora-symlinked-root":
				alias := filepath.Join(t.TempDir(), "selected-go")
				if err := os.Symlink(fixture.compiler.Root, alias); err != nil {
					t.Skipf("symlinks unavailable: %v", err)
				}
				fixture.compiler.Root = alias
			}
			source, name, err := fixture.compiler.License(fixture.project)
			if err != nil {
				t.Fatal(err)
			}
			wantSource, err = filepath.EvalSymlinks(wantSource)
			if err != nil {
				t.Fatal(err)
			}
			if source != wantSource || name != "BSD-3-Clause-Go-1.26.9.txt" {
				t.Fatal("wrong original license or compiler version", source, name)
			}
			actual, err := os.ReadFile(source)
			if err != nil || !bytes.Equal(actual, fixture.text) {
				t.Fatal("original license text was not preserved", err)
			}
			if strings.HasPrefix(layout, "fedora") {
				if _, err := os.Lstat(filepath.Join(fixture.compiler.Root, "LICENSE")); !os.IsNotExist(err) {
					t.Fatal("license discovery must not modify the compiler installation", err)
				}
			}
		})
	}
}

func TestCompilerLicenseNeverFallsBackFromChangedOrBrokenEvidence(t *testing.T) {
	for _, skip := range []string{"0", "1"} {
		t.Run("skip-pins="+skip, func(t *testing.T) {
			t.Setenv("BIFROEST_SKIP_TOOL_VERSION_CHECKS", skip)
			for _, test := range []struct {
				name, sdk, packaged string
				unrelated           bool
			}{
				{name: "missing"},
				{name: "changed-packaged", packaged: "changed"},
				{name: "changed-sdk", sdk: "changed", packaged: "reviewed"},
				{name: "sdk-directory", sdk: "directory", packaged: "reviewed"},
				{name: "dangling-sdk-symlink", sdk: "dangling", packaged: "reviewed"},
				{name: "packaged-directory", packaged: "directory"},
				{name: "unrelated-sdk", packaged: "reviewed", unrelated: true},
			} {
				t.Run(test.name, func(t *testing.T) {
					fixture := newCompilerLicenseFixture(t)
					if test.unrelated {
						fixture.compiler.Root = filepath.Join(filepath.Dir(fixture.compiler.Root), "other-go")
						if err := os.MkdirAll(fixture.compiler.Root, 0755); err != nil {
							t.Fatal(err)
						}
					}
					for filename, kind := range map[string]string{
						filepath.Join(fixture.compiler.Root, "LICENSE"): test.sdk,
						fixture.relocated: test.packaged,
					} {
						switch kind {
						case "reviewed":
							writeCompilerLicenseFixture(t, filename, fixture.text)
						case "changed":
							writeCompilerLicenseFixture(t, filename, append(append([]byte(nil), fixture.text...), []byte("unreviewed change\n")...))
						case "directory":
							if err := os.MkdirAll(filename, 0755); err != nil {
								t.Fatal(err)
							}
						case "dangling":
							if err := os.Symlink("missing-original-license", filename); err != nil {
								t.Skipf("symlinks unavailable: %v", err)
							}
						}
					}
					source, name, err := fixture.compiler.License(fixture.project)
					if err == nil || source != "" || name != "" {
						t.Fatal("missing, changed or unrelated license evidence was accepted", source, name, err)
					}
					if strings.HasPrefix(test.name, "changed-") && !strings.Contains(err.Error(), "license changed") {
						t.Fatal("changed original license was not checked against the reviewed text", err)
					}
				})
			}
		})
	}
}
