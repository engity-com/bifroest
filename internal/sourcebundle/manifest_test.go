package sourcebundle

import (
	"strings"
	"testing"
)

func TestExtractionProfilesPreserveAllProjectFiles(t *testing.T) {
	projectFiles := []string{
		"go.mod", "vendor/example/LICENSE", "web/src/main.ts", "docs/index.md",
		"docs/hugo.yaml", "docs/layouts/_shortcodes/property.html", "docs/guides/evidence.md", "docs/setup/kubernetes.md",
		"docs/assets/favicon.svg", "docs/assets/downloads/tgz.svg", "docs/assets/example.png",
		"docs/assets/audit-format-vectors/v1/manifest.json",
		"docs/assets/audit-format-vectors/v1/baudit-v1.baudit",
		"docs/assets/recording-format-vectors/cast-v3.cast",
		"docs/assets/recording-format-vectors/native-v1/bcast-v1.bcast",
	}
	m := &Manifest{}
	for _, name := range projectFiles {
		m.Files = append(m.Files, File{Name: name})
	}
	for _, profile := range []string{"all", "backend", "frontend"} {
		for _, host := range []string{"", "linux", "darwin", "win32"} {
			t.Run(profile+"/"+host, func(t *testing.T) {
				for _, name := range projectFiles {
					if !IncludedForHost(name, profile, host) {
						t.Errorf("project input must be retained: %s", name)
					}
				}
				if excludes := m.TarExcludes(profile, host); excludes != "" {
					t.Errorf("CI must not exclude project inputs: %s", excludes)
				}
			})
		}
	}
}

func TestBootstrapExcludesAreDerivedFromExtractionProfiles(t *testing.T) {
	m := &Manifest{}
	for _, name := range []string{"go.mod", "vendor/example/LICENSE", "web/src/main.ts", "docs/index.md",
		"docs/assets/favicon.svg", "docs/assets/downloads/tgz.svg", "docs/assets/unneeded.png",
		"offline/frontend/linux.pack", "offline/frontend/darwin.pack", "offline/frontend/win32.pack"} {
		m.Files = append(m.Files, File{Name: name})
	}
	for _, profile := range []string{"all", "backend", "frontend"} {
		excludes := "\n" + m.TarExcludes(profile, "")
		for _, file := range m.Files {
			excluded := strings.Contains(excludes, "\n"+file.Name+"\n")
			if excluded == Included(file.Name, profile) {
				t.Fatalf("%s/%s: bootstrap and extractor disagree", profile, file.Name)
			}
		}
	}
	excludes := m.TarExcludes("frontend", "darwin")
	if strings.Contains(excludes, "darwin.pack") || !strings.Contains(excludes, "linux.pack") ||
		!strings.Contains(excludes, "win32.pack") || strings.Contains(excludes, "favicon.svg") ||
		strings.Contains(excludes, "downloads/tgz.svg") {
		t.Fatal("host filtering must preserve the shared favicon and only the host's pack", excludes)
	}
	for _, name := range []string{"a\nb", "a\rb"} {
		if SafeName(name) {
			t.Fatal("multiline names must not enter CI metadata", name)
		}
	}
}
