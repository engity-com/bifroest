package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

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
