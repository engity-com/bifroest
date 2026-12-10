package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/engity-com/bifroest/internal/sourcebundle"
)

func TestBundleBuildScriptsUseFrozenTemplatesAndCanonicalModes(t *testing.T) {
	_, _, files := testBundle(t)
	var templates []inputFile
	for _, file := range files {
		if strings.HasPrefix(file.name, "cmd/source-bundle/templates/") {
			templates = append(templates, file)
		}
	}
	// Deliberately invert executable intent in the templates: the root copies
	// must have canonical modes on every preparation host, including Windows.
	modes := map[string]uint32{
		"cmd/source-bundle/templates/build.sh":  0644,
		"cmd/source-bundle/templates/build.cmd": 0755,
		"cmd/source-bundle/templates/build.ps1": 0755,
	}
	entries, err := inventoryWithModes(templates, modes)
	if err != nil {
		t.Fatal(err)
	}
	frozen, err := freezeProjectInputs(t.TempDir(), templates, entries)
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range templates {
		if err := os.WriteFile(file.source, []byte("changed after source freeze"), 0644); err != nil {
			t.Fatal(err)
		}
	}
	bundled, err := addBundleBuildScripts(frozen, modes)
	if err != nil {
		t.Fatal(err)
	}
	inventory, err := inventoryWithModes(bundled, modes)
	if err != nil {
		t.Fatal(err)
	}
	manifest := sourcebundle.Manifest{Files: inventory}
	for name, mode := range map[string]uint32{"build.sh": 0755, "build.cmd": 0644, "build.ps1": 0644} {
		script, found := manifest.Find(name)
		template, templateFound := manifest.Find("cmd/source-bundle/templates/" + name)
		if !found || !templateFound || script.Mode != mode ||
			script.SHA256 != template.SHA256 || script.Size != template.Size {
			t.Fatal("bundle entry did not use the frozen template and canonical mode", script, template)
		}
		original, err := sourcebundle.DigestFile(filepath.Join(filepath.Dir(templates[0].source), name))
		if err != nil || original == script.SHA256 {
			t.Fatal("bundle entry still reads the mutable source tree", name, err)
		}
	}
}

func TestBundleBuildScriptsRejectMissingTemplatesAndRootCollisions(t *testing.T) {
	_, _, files := testBundle(t)
	var templates []inputFile
	for _, file := range files {
		if strings.HasPrefix(file.name, "cmd/source-bundle/templates/") {
			templates = append(templates, file)
		}
	}
	for _, script := range []string{"build.sh", "build.cmd", "build.ps1"} {
		t.Run("missing-"+script, func(t *testing.T) {
			var inputs []inputFile
			for _, file := range templates {
				if file.name != "cmd/source-bundle/templates/"+script {
					inputs = append(inputs, file)
				}
			}
			if _, err := addBundleBuildScripts(inputs, map[string]uint32{}); err == nil ||
				!strings.Contains(err.Error(), "missing source bundle build template") {
				t.Fatal("missing template was accepted", err)
			}
		})
		t.Run("collision-"+script, func(t *testing.T) {
			inputs := append(append([]inputFile(nil), templates...), inputFile{script, "unexpected-root-script"})
			if _, err := addBundleBuildScripts(inputs, map[string]uint32{}); err == nil ||
				!strings.Contains(err.Error(), "must not exist in the source root") {
				t.Fatal("root build script was silently replaced", err)
			}
		})
	}
}

func TestBuildTemplatesClearProductPowerVariant(t *testing.T) {
	for _, name := range []string{"build.sh", "build.ps1"} {
		raw, err := os.ReadFile(filepath.Join("templates", name))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(raw), "GOPPC64") {
			t.Fatal("build template does not clear product CPU tuning", name)
		}
	}
}
