package toolcatalog

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCatalogParsingAndChanges(t *testing.T) {
	root := t.TempDir()
	name := filepath.Join(root, "mise.tools.yaml")
	for _, version := range []string{"1.4.5", "99.0.0"} {
		if err := os.WriteFile(name, []byte("# catalog\r\ntool_version_bun: \""+version+"\" # Bun\r\n"), 0644); err != nil {
			t.Fatal(err)
		}
		versions, err := Read(root)
		if err != nil || versions["bun"] != version {
			t.Fatal(versions, err)
		}
	}
}

func TestCatalogRejectsAmbiguousAndExecutableValues(t *testing.T) {
	for _, raw := range []string{"", `tool_version_bun: 1`, `tool_version_bun: "latest"`,
		`tool_version_bun: "{{ exec(command='bad') }}"`,
		"tool_version_bun: \"1.4.5\"\ntool_version_bun: \"1.4.4\"",
		`tool_version_bun: &version "1.4.5"`} {
		if _, err := Parse([]byte(raw)); err == nil {
			t.Fatalf("invalid catalog accepted: %s", raw)
		}
	}
}

func TestGoReleaseRetainsDistributionCompilerIdentitiesSeparately(t *testing.T) {
	for input, expected := range map[string]string{
		"go1.26.9":                       "1.26.9",
		"go1.26.11 (distribution build)": "1.26.11",
		"go1.26.11-distro.2":             "1.26.11",
		"go1.26.11 X:boringcrypto":       "1.26.11",
		"go1.26.11\ninjected":            "",
		"not-a-go-version":               "",
		"go1.26.11unreviewed":            "",
	} {
		if actual := GoRelease(input); actual != expected {
			t.Fatalf("%q: got %q, want %q", input, actual, expected)
		}
	}
}
