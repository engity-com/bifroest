package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/engity-com/bifroest/internal/sourcebundle"
)

func TestProjectInventoryPreservesMixedEvidenceAndExactConPTYPayloadDigest(t *testing.T) {
	root := t.TempDir()
	data := []byte("pinned interface DLL bytes")
	digest := sha256.Sum256(data)
	dll := filepath.Join(root, "internal", "conpty", "assets", "arm64", "conpty.dll")
	if err := os.MkdirAll(filepath.Dir(dll), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dll, data, 0644); err != nil {
		t.Fatal(err)
	}
	pin, _ := json.Marshal(map[string]any{
		"version": "1.2.3", "packageSHA256": strings.Repeat("a", 64),
		"payloads": []map[string]string{{"arch": "arm64", "sha256": hex.EncodeToString(digest[:])}},
	})
	if err := os.WriteFile(filepath.Join(root, "internal", "conpty", "pin.json"), pin, 0644); err != nil {
		t.Fatal(err)
	}
	components, err := projectComponents(root, strings.Repeat("b", 40), "development",
		[]sourcebundle.File{{Name: "LICENSE"}, {Name: "REUSE.toml"}, {Name: "LICENSES/MIT.txt"}})
	if err != nil || len(components) != 2 {
		t.Fatal(components, err)
	}
	if components[0].LicenseDeclared != "LicenseRef-Bifroest-Source-Tree" ||
		len(components[0].LicenseFiles) != 3 {
		t.Fatal("a mixed source tree must not be relabeled as globally Apache-2.0", components[0])
	}
	if components[1].Integrity != "sha256:"+hex.EncodeToString(digest[:]) ||
		components[1].Version != "1.2.3" {
		t.Fatal("the shipped DLL digest must not be replaced by its parent NuGet digest", components[1])
	}
	if err := os.WriteFile(dll, []byte("changed"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := projectComponents(root, strings.Repeat("b", 40), "development", nil); err == nil {
		t.Fatal("modified native source payload accepted")
	}
}
