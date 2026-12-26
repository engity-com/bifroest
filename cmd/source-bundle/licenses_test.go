package main

import (
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestParseBunLockPackagesPlatformSelectors(t *testing.T) {
	lock := []byte(`{"packages":{
		"napi-windows-process-start-time": ["napi-windows-process-start-time@0.1.0", "", {"os":"win32","cpu":["x64","arm64"]}, "sha512-windows"],
		"single": ["single@1", "", {"os":"linux","cpu":"arm64"}, "sha512-single"],
		"shared": ["shared@1", "", {"os":["linux","darwin"],"cpu":"x64"}, "sha512-shared"],
		"unrestricted": ["unrestricted@1", "", {}, "sha512-unrestricted"]
	}}`)
	wantLocked := map[string]string{
		"napi-windows-process-start-time@0.1.0": "sha512-windows",
		"single@1":                              "sha512-single",
		"shared@1":                              "sha512-shared",
		"unrestricted@1":                        "sha512-unrestricted",
	}
	for platform, wantNative := range map[string]map[string]bunLockSelector{
		"linux":  {"single@1": {"arm64"}, "shared@1": {"x64"}},
		"darwin": {"shared@1": {"x64"}},
		"win32":  {"napi-windows-process-start-time@0.1.0": {"x64", "arm64"}},
	} {
		t.Run(platform, func(t *testing.T) {
			locked, native, err := parseBunLockPackages(lock, platform)
			if err != nil {
				t.Fatal(err)
			}
			if !maps.Equal(locked, wantLocked) {
				t.Fatalf("locked packages = %v, want %v", locked, wantLocked)
			}
			if !maps.EqualFunc(native, wantNative, slices.Equal) {
				t.Fatalf("native packages = %v, want %v", native, wantNative)
			}
		})
	}
}

func TestParseBunLockPackagesRejectsMalformedSelector(t *testing.T) {
	lock := []byte(`{"packages":{"bad":["bad@1","",{"os":"linux","cpu":["x64",42]},"sha512-bad"]}}`)
	_, _, err := parseBunLockPackages(lock, "linux")
	if err == nil || !strings.Contains(err.Error(), "bad@1") {
		t.Fatalf("expected a selector error identifying bad@1, got %v", err)
	}
}

func TestNestedFixtureLicenseCannotStandInForPackageLicense(t *testing.T) {
	root, pkg := t.TempDir(), t.TempDir()
	supplements := filepath.Join(root, "web", "licenses")
	if err := os.MkdirAll(supplements, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(supplements, "supplements.json"), []byte("{}"), 0644); err != nil {
		t.Fatal(err)
	}
	nested := filepath.Join(pkg, "fixtures", "other-package")
	if err := os.MkdirAll(nested, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(nested, "LICENSE"), []byte("Fixture copyright only\n"), 0644); err != nil {
		t.Fatal(err)
	}
	_, _, err := npmLicenseEvidence(root, t.TempDir(), "npm:test", pkg, "example", "1.0", "MIT")
	if err == nil || !strings.Contains(err.Error(), "no primary license text") {
		t.Fatal("a fixture license must not satisfy the parent package", err)
	}
	if err := os.WriteFile(filepath.Join(pkg, "LICENSE"), []byte("Original package copyright\n"), 0644); err != nil {
		t.Fatal(err)
	}
	files, _, err := npmLicenseEvidence(root, t.TempDir(), "npm:test", pkg, "example", "1.0", "MIT")
	if err != nil || len(files) != 2 {
		t.Fatal("both primary and bundled evidence must be retained", files, err)
	}
}

func TestInstalledPackageInventoryDoesNotPromoteBundledFixtures(t *testing.T) {
	root := t.TempDir()
	for name, contents := range map[string]string{
		"parent/package.json":                    `{"name":"parent","version":"1"}`,
		"parent/fixtures/fake/package.json":      `{"name":"not-a-dependency","version":"1"}`,
		"parent/node_modules/child/package.json": `{"name":"child","version":"2"}`,
		"@scope/real/package.json":               `{"name":"@scope/real","version":"3"}`,
	} {
		filename := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(filename), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filename, []byte(contents), 0644); err != nil {
			t.Fatal(err)
		}
	}
	packages, err := installedNpmPackages(root)
	if err != nil || len(packages) != 3 {
		t.Fatal(packages, err)
	}
	if _, found := packages["not-a-dependency@1"]; found {
		t.Fatal("a bundled fixture was promoted to a locked dependency")
	}
}

func TestOriginalGoLicenseEvidenceIsNotDiscoveredAsProjectPackages(t *testing.T) {
	module, snapshot := t.TempDir(), t.TempDir()
	originals := map[string]string{
		"LICENSE":                             "Original copyright\r\n",
		"pkg/validation/spec/license.go":      "// Original copyright\r\npackage spec\r\nvar _ = missingUpstreamSymbol\r\n",
		"pkg/validation/spec/license_test.go": "// Original copyright\r\npackage spec\r\n",
	}
	for name, content := range originals {
		target := filepath.Join(module, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(target), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(target, []byte(content), 0644); err != nil {
			t.Fatal(err)
		}
	}
	evidence, err := licenseEvidence(module)
	if err != nil || len(evidence) != len(originals) {
		t.Fatal("original Go evidence was omitted", evidence, err)
	}
	files, paths, err := storeEvidence(snapshot, "go:example.org/upstream@v1", module, evidence)
	if err != nil || len(files) != len(originals) || len(paths) != len(originals) {
		t.Fatal(files, paths, err)
	}
	for _, file := range files {
		raw, err := os.ReadFile(file.source)
		relative := strings.SplitN(file.name, "/", 4)
		if err != nil || len(relative) != 4 || !strings.HasPrefix(relative[2], "_") ||
			string(raw) != originals[relative[3]] {
			t.Fatal("original evidence names or bytes changed", file.name, err)
		}
	}
	for name, content := range map[string]string{
		"go.mod":  "module example.org/project\n",
		"main.go": "package project\n",
	} {
		if err := os.WriteFile(filepath.Join(snapshot, name), []byte(content), 0644); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := command(t.Context(), snapshot, acquisitionEnvironment(t.TempDir()), "go", "list", "./...")
	if err != nil || strings.TrimSpace(string(raw)) != "example.org/project" {
		t.Fatalf("passive license evidence became a project package: %v\n%s", err, raw)
	}
}
