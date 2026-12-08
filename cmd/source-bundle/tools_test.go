package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/engity-com/bifroest/internal/build/gotool"
)

func TestActualToolSourcesHaveCompleteOriginalLicenseInventory(t *testing.T) {
	if os.Getenv("BIFROEST_TEST_GOTOOL_ACQUISITION") != "1" {
		t.Skip("opt in to upstream source acquisition; no product/frontend build")
	}
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	stage := t.TempDir()
	tool := filepath.Join(stage, "tool")
	if err := gotool.Prepare(t.Context(), root, tool, os.Environ()); err != nil {
		t.Fatal(err)
	}
	env := withEnvironment(gotool.Environment(os.Environ(), false), "GOFLAGS", "-mod=readonly")
	components, evidence, err := goComponents(t.Context(), tool, filepath.Join(tool, "vendor"), stage, env)
	if err != nil {
		t.Fatal(err)
	}
	if len(components) < 2 || len(evidence) == 0 {
		t.Fatal("licensing tool and its dependency evidence were not inventoried")
	}
	found := false
	for _, component := range components {
		found = found || component.Name == gotool.Module
		if len(component.LicenseFiles) == 0 || component.Integrity == "" {
			t.Fatal("tool module lacks original license/checksum evidence", component.Name)
		}
	}
	if !found {
		t.Fatal("tool itself is absent from the source SBOM inventory")
	}
	if _, err := writeSourceSBOM(stage, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "v1.2.3", 1234567890, components, evidence); err != nil {
		t.Fatal(err)
	}
}
