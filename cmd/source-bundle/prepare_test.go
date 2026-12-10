package main

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestCompleteSourceBundleDefaultFilenameDoesNotDependOnVersion(t *testing.T) {
	root := t.TempDir()
	expected := filepath.Join(root, "var", "dist", "bifroest-source-bundle.tzst")
	for _, version := range []string{"development", "v1.1.1", "v2.0.0-beta1"} {
		options := prepareOptions{version: version}
		if actual := options.archiveFilename(root); actual != expected {
			t.Fatalf("default filename for %q: got %q, want %q", version, actual, expected)
		}
	}
	custom := filepath.Join(root, "custom.tzst")
	options := prepareOptions{version: "v1.1.1", output: custom}
	if actual := options.archiveFilename(root); actual != custom {
		t.Fatalf("explicit output changed: got %q, want %q", actual, custom)
	}
}

func TestAcquisitionEnvironmentDropsProductPowerVariant(t *testing.T) {
	t.Setenv("GOPPC64", "power10")
	for _, entry := range acquisitionEnvironment(t.TempDir()) {
		if strings.HasPrefix(entry, "GOPPC64=") {
			t.Fatal("product CPU tuning leaked into source acquisition", entry)
		}
	}
}
