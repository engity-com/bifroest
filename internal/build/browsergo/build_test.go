package browsergo

import (
	"context"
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

func TestUnknownBrowserComponentFailsBeforeAnyCompilerWork(t *testing.T) {
	if err := Build(context.Background(), t.TempDir(), "unknown"); err == nil {
		t.Fatal("unknown browser Go component accepted")
	}
}

func TestDistributionFinalizerVerifiesPreparedUIBeforeCompilation(t *testing.T) {
	raw, err := os.ReadFile("../browser/testdata/minimal.json")
	if err != nil {
		t.Fatal(err)
	}
	var manifest browser.Manifest
	if err := json.Unmarshal(raw, &manifest); err != nil {
		t.Fatal(err)
	}
	manifest.Schema, manifest.Go, manifest.Bun = browser.PreparedSchema, "", bifroest.ToolVersion("bun")
	var assets []browser.File
	for _, file := range manifest.Assets {
		if !browser.GoAsset(file.Name) {
			assets = append(assets, file)
		}
	}
	assets = append(assets, browser.File{Name: "frontend-licenses.txt",
		SHA256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"})
	manifest.Assets = assets
	root := t.TempDir()
	for _, file := range assets {
		name := filepath.Join(root, "pkg/webui/assets", file.Name)
		if err := os.MkdirAll(filepath.Dir(name), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, nil, 0644); err != nil {
			t.Fatal(err)
		}
	}
	name := filepath.Join(root, filepath.FromSlash(sourcebundle.WebUIManifest))
	if err := os.MkdirAll(filepath.Dir(name), 0755); err != nil {
		t.Fatal(err)
	}
	raw, err = json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(name, raw, 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "pkg/webui/assets/index.html"), []byte("changed"), 0644); err != nil {
		t.Fatal(err)
	}
	t.Chdir(root)
	if err := Finalize(t.Context(), strings.Repeat("a", 40)); err == nil || !strings.Contains(err.Error(), "changed") {
		t.Fatal("tampered UI reached the Go build", err)
	}
}

func TestArtifactDigestUsesActualBytes(t *testing.T) {
	raw := []byte("native generated WASM/runtime fixture")
	expected := sha256.Sum256(raw)
	if digest(raw) != hex.EncodeToString(expected[:]) {
		t.Fatal("incorrect generated artifact digest")
	}
}
