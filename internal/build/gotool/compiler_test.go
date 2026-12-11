package gotool

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type compilerLicenseFixture struct {
	compiler                          Compiler
	project, relocated, documentation string
	text                              []byte
}

func newCompilerLicenseFixture(t *testing.T) compilerLicenseFixture {
	t.Helper()
	text, err := os.ReadFile(filepath.Join("..", "..", "..", ReviewedLicensePath))
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	fixture := compilerLicenseFixture{
		compiler:      Compiler{Version: "go1.26.9+fedora", Root: filepath.Join(root, "usr", "lib", "golang")},
		project:       filepath.Join(root, "project"),
		relocated:     filepath.Join(root, "usr", "share", "licenses", "golang", "LICENSE"),
		documentation: filepath.Join(root, "usr", "share", "doc", "golang", "LICENSE"),
		text:          text,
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

func TestCompilerLicenseSupportsUpstreamAndDistributionLayouts(t *testing.T) {
	for _, layout := range []string{"upstream", "upstream-custom", "fedora", "fedora-symlinked-root",
		"el9", "el9-symlinked-root", "suse", "suse-symlinked-root", "suse-lib"} {
		t.Run(layout, func(t *testing.T) {
			fixture := newCompilerLicenseFixture(t)
			wantSource := fixture.relocated
			if layout == "upstream-custom" {
				fixture.compiler.Root = filepath.Join(t.TempDir(), "custom-sdk")
			}
			if strings.HasPrefix(layout, "suse") {
				prefix := filepath.Dir(filepath.Dir(fixture.compiler.Root))
				library := "lib64"
				if layout == "suse-lib" {
					library = "lib"
				}
				fixture.compiler.Root = filepath.Join(prefix, library, "go", "1.26")
				if err := os.MkdirAll(fixture.compiler.Root, 0755); err != nil {
					t.Fatal(err)
				}
				wantSource = filepath.Join(prefix, "share", "doc", "packages", "go", "1.26", "LICENSE")
			}
			switch layout {
			case "upstream", "upstream-custom":
				wantSource = filepath.Join(fixture.compiler.Root, "LICENSE")
				writeCompilerLicenseFixture(t, fixture.relocated, []byte("do not replace the selected SDK's license\n"))
			case "el9", "el9-symlinked-root":
				wantSource = fixture.documentation
			}
			writeCompilerLicenseFixture(t, wantSource, fixture.text)
			if !strings.HasPrefix(layout, "el9") {
				writeCompilerLicenseFixture(t, fixture.documentation, []byte("do not replace higher-priority license evidence\n"))
			}
			if strings.HasSuffix(layout, "-symlinked-root") {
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
			if strings.HasPrefix(layout, "fedora") || strings.HasPrefix(layout, "el9") {
				if _, err := os.Lstat(filepath.Join(fixture.compiler.Root, "LICENSE")); !os.IsNotExist(err) {
					t.Fatal("license discovery must not modify the compiler installation", err)
				}
			}
		})
	}
}

func TestSUSECompilerLicenseNeverUsesAnotherSDKOrChangedEvidence(t *testing.T) {
	for _, kind := range []string{"missing", "changed", "directory", "dangling", "changed-sdk",
		"dangling-sdk", "different-version", "unrelated-sdk"} {
		t.Run(kind, func(t *testing.T) {
			fixture := newCompilerLicenseFixture(t)
			prefix := filepath.Dir(filepath.Dir(fixture.compiler.Root))
			fixture.compiler.Root = filepath.Join(prefix, "lib64", "go", "1.27")
			fixture.compiler.Version = "go1.27.4"
			if kind == "different-version" {
				fixture.compiler.Version = "go1.26.11"
			}
			if kind == "unrelated-sdk" {
				fixture.compiler.Root = filepath.Join(prefix, "other", "go", "1.27")
			}
			if err := os.MkdirAll(fixture.compiler.Root, 0755); err != nil {
				t.Fatal(err)
			}
			documentation := filepath.Join(prefix, "share", "doc", "packages", "go", "1.27", "LICENSE")
			// Unrelated evidence must never make this selected SDK succeed.
			writeCompilerLicenseFixture(t, fixture.relocated, fixture.text)
			writeCompilerLicenseFixture(t, filepath.Join(prefix, "share", "doc", "packages", "go", "1.26", "LICENSE"), fixture.text)
			switch kind {
			case "changed":
				writeCompilerLicenseFixture(t, documentation, []byte("unreviewed license"))
			case "directory":
				if err := os.MkdirAll(documentation, 0755); err != nil {
					t.Fatal(err)
				}
			case "dangling":
				if err := os.MkdirAll(filepath.Dir(documentation), 0755); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink("missing", documentation); err != nil {
					t.Skipf("symlinks unavailable: %v", err)
				}
			case "changed-sdk", "dangling-sdk":
				writeCompilerLicenseFixture(t, documentation, fixture.text)
				source := filepath.Join(fixture.compiler.Root, "LICENSE")
				if kind == "changed-sdk" {
					writeCompilerLicenseFixture(t, source, []byte("unreviewed SDK license"))
				} else if err := os.Symlink("missing", source); err != nil {
					t.Skipf("symlinks unavailable: %v", err)
				}
			case "different-version", "unrelated-sdk":
				writeCompilerLicenseFixture(t, documentation, fixture.text)
			}
			if source, name, err := fixture.compiler.License(fixture.project); err == nil || source != "" || name != "" {
				t.Fatal("invalid SUSE evidence was accepted", source, name, err)
			}
		})
	}
}

func TestCompilerLicenseNeverFallsBackFromChangedOrBrokenEvidence(t *testing.T) {
	for _, skip := range []string{"0", "1"} {
		t.Run("skip-pins="+skip, func(t *testing.T) {
			t.Setenv("BIFROEST_SKIP_TOOL_VERSION_CHECKS", skip)
			for _, test := range []struct {
				name, sdk, packaged, documentation string
				unrelated                          bool
			}{
				{name: "missing"},
				{name: "changed-packaged", packaged: "changed", documentation: "reviewed"},
				{name: "changed-sdk", sdk: "changed", packaged: "reviewed", documentation: "reviewed"},
				{name: "sdk-directory", sdk: "directory", packaged: "reviewed", documentation: "reviewed"},
				{name: "dangling-sdk-symlink", sdk: "dangling", packaged: "reviewed", documentation: "reviewed"},
				{name: "packaged-directory", packaged: "directory", documentation: "reviewed"},
				{name: "dangling-packaged-symlink", packaged: "dangling", documentation: "reviewed"},
				{name: "changed-documentation", documentation: "changed"},
				{name: "documentation-directory", documentation: "directory"},
				{name: "dangling-documentation-symlink", documentation: "dangling"},
				{name: "unrelated-sdk", packaged: "reviewed", documentation: "reviewed", unrelated: true},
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
						fixture.relocated:     test.packaged,
						fixture.documentation: test.documentation,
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
							if err := os.MkdirAll(filepath.Dir(filename), 0755); err != nil {
								t.Fatal(err)
							}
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
