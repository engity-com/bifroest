package sourcebundle

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func sourceFixture(t *testing.T, dirty bool) (string, *Manifest) {
	t.Helper()
	root := t.TempDir()
	m := &Manifest{SchemaVersion: 1, Revision: strings.Repeat("a", 40), Version: "test",
		SourceDateEpoch: 1234567890, Dirty: dirty}
	for _, name := range []string{"go.mod", "offline/licenses/_upstream/LICENSE", "vendor/upstream/LICENSE", "web/script.ts"} {
		content := []byte(name + "\n")
		target := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(target), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(target, content, 0644); err != nil {
			t.Fatal(err)
		}
		m.Files = append(m.Files, File{Name: name, SHA256: fmt.Sprintf("%x", sha256.Sum256(content)), Size: int64(len(content)), Mode: 0644})
	}
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, Filename), raw, 0644); err != nil {
		t.Fatal(err)
	}
	return root, m
}

func TestSourceInfoUsesAuthoritativeBundleMetadataWithoutGit(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	for _, dirty := range []bool{false, true} {
		t.Run(fmt.Sprint(dirty), func(t *testing.T) {
			root, m := sourceFixture(t, dirty)
			info, err := Inspect(t.Context(), root, SourceOptions{Files: true, Inputs: []string{"go.mod"}})
			if err != nil || info.Kind != "bundle" || info.Revision != m.Revision ||
				info.Dirty != dirty || info.SourceDateEpoch != m.SourceDateEpoch {
				t.Fatal(info, err)
			}
			if !reflect.DeepEqual(info.Files, []string{"go.mod", "web/script.ts"}) ||
				!reflect.DeepEqual(info.Inputs, m.Files[:1]) {
				t.Fatal("project inventory or expected fingerprints differ", info)
			}
			if _, err := Inspect(t.Context(), root, SourceOptions{Revision: m.Revision}); err != nil {
				t.Fatal(err)
			}
			for _, options := range []SourceOptions{
				{Revision: strings.Repeat("b", 40)}, {Revision: "invalid"},
				{Inputs: []string{"missing.ts"}}, {Inputs: []string{"../outside"}},
			} {
				if _, err := Inspect(t.Context(), root, options); err == nil {
					t.Fatal("invalid source metadata was accepted", options)
				}
			}
		})
	}
}

func TestInvalidBundleMetadataNeverFallsBackToGit(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	for _, invalid := range []string{"unknown schema", "missing dirty", "null dirty", "malformed JSON", "unknown field"} {
		t.Run(invalid, func(t *testing.T) {
			root, m := sourceFixture(t, false)
			raw, _ := json.Marshal(m)
			var data map[string]any
			if err := json.Unmarshal(raw, &data); err != nil {
				t.Fatal(err)
			}
			switch invalid {
			case "unknown schema":
				data["schemaVersion"] = 2
			case "missing dirty":
				delete(data, "dirty")
			case "null dirty":
				data["dirty"] = nil
			case "unknown field":
				data["unexpected"] = true
			}
			raw, _ = json.Marshal(data)
			if invalid == "malformed JSON" {
				raw = []byte("{")
			}
			if err := os.WriteFile(filepath.Join(root, Filename), raw, 0644); err != nil {
				t.Fatal(err)
			}
			_, err := Inspect(t.Context(), root, SourceOptions{Revision: m.Revision})
			if err == nil || strings.Contains(err.Error(), "requires Git") {
				t.Fatal("bad bundle metadata bypassed the manifest reader", err)
			}
		})
	}
}

func TestProvidedRevisionIsAlwaysDirtyAndDoesNotNeedGit(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	revision := strings.Repeat("b", 40)
	info, err := Inspect(t.Context(), t.TempDir(), SourceOptions{Revision: revision})
	if err != nil || info.Kind != "provided" || info.Revision != revision || !info.Dirty {
		t.Fatal(info, err)
	}
}

func TestSourceInfoUsesGitOnlyForOrdinaryCheckouts(t *testing.T) {
	git, err := exec.LookPath("git")
	if err != nil {
		t.Skip("Git is required for the checkout adapter")
	}
	root := t.TempDir()
	run := func(args ...string) string {
		t.Helper()
		cmd := exec.CommandContext(context.Background(), git, args...)
		cmd.Dir = root
		raw, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("Git fixture: %v\n%s", err, raw)
		}
		return strings.TrimSpace(string(raw))
	}
	run("init", "--quiet")
	if err := os.WriteFile(filepath.Join(root, "go.mod"), []byte("module example.org/project\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "removed.mjs"), []byte("// deleted source\n"), 0644); err != nil {
		t.Fatal(err)
	}
	run("add", "go.mod", "removed.mjs")
	run("-c", "user.name=Source fixture", "-c", "user.email=source@example.invalid",
		"-c", "commit.gpgsign=false", "-c", "core.hooksPath="+t.TempDir(), "commit", "--quiet", "-m", "fixture")
	revision := run("rev-parse", "HEAD")
	if err := os.Remove(filepath.Join(root, "removed.mjs")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "unrelated.md"), []byte("not a browser input\n"), 0644); err != nil {
		t.Fatal(err)
	}
	info, err := Inspect(t.Context(), root, SourceOptions{Files: true, Inputs: []string{"go.mod"}})
	if err != nil || info.Kind != "git" || info.Revision != revision || info.Dirty ||
		info.SourceDateEpoch <= 0 || !reflect.DeepEqual(info.Files, []string{"go.mod", "unrelated.md"}) {
		t.Fatal(info, err)
	}
	if err := os.WriteFile(filepath.Join(root, "go.mod"), []byte("changed\n"), 0644); err != nil {
		t.Fatal(err)
	}
	info, err = Inspect(t.Context(), root, SourceOptions{Inputs: []string{"go.mod"}})
	if err != nil || !info.Dirty {
		t.Fatal("changed input was reported as clean", info, err)
	}
}
