package licensefiles

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCollectOriginalTextsAndRejectSymlinks(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{"LICENSE", "LICENSES/MIT.txt", "cmd/build/third-party-licenses/Go.txt"} {
		filename := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(filename), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filename, []byte(name), 0644); err != nil {
			t.Fatal(err)
		}
	}
	files, err := Collect(root, "Go.txt")
	if err != nil || len(files) != 3 || files[1].Name != "LICENSES/Go.txt" {
		t.Fatal(files, err)
	}
	if err := os.Symlink(filepath.Join(root, "LICENSE"), filepath.Join(root, "LICENSES/link")); err != nil {
		t.Skip(err)
	}
	if _, err := Collect(root, "Go.txt"); err == nil {
		t.Fatal("symlink accepted")
	}
}

func TestCollectReportsMissingLicenseEvidence(t *testing.T) {
	for _, missing := range []string{"LICENSE", "LICENSES", "empty LICENSES", "Go.txt"} {
		t.Run(missing, func(t *testing.T) {
			root := t.TempDir()
			for _, name := range []string{"LICENSE", "LICENSES/MIT.txt", "cmd/build/third-party-licenses/Go.txt"} {
				if missing == name || missing == "LICENSES" && strings.HasPrefix(name, "LICENSES/") {
					continue
				}
				filename := filepath.Join(root, name)
				if err := os.MkdirAll(filepath.Dir(filename), 0755); err != nil {
					t.Fatal(err)
				}
				if missing == "empty LICENSES" && strings.HasPrefix(name, "LICENSES/") ||
					missing == "Go.txt" && strings.HasSuffix(name, "/Go.txt") {
					continue
				}
				if err := os.WriteFile(filename, []byte(name), 0644); err != nil {
					t.Fatal(err)
				}
			}
			_, err := Collect(root, "Go.txt")
			if err == nil {
				t.Fatal("accepted missing license evidence")
			}
			if missing == "Go.txt" && !strings.Contains(err.Error(), "Go standard library license") {
				t.Fatal(err)
			}
		})
	}
}

func TestCollectRetainsNestedOriginalBytesAndStableNames(t *testing.T) {
	root := t.TempDir()
	inputs := map[string]string{
		"LICENSE":                               "project\r\n",
		"LICENSES/Z.txt":                        "Z's original license\n",
		"LICENSES/nested/A.txt":                 "A's original license\r\n",
		"cmd/build/third-party-licenses/Go.txt": "Go's original license\n",
	}
	for name, content := range inputs {
		filename := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(filename), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filename, []byte(content), 0644); err != nil {
			t.Fatal(err)
		}
	}
	files, err := Collect(root, "Go.txt")
	if err != nil || len(files) != len(inputs) {
		t.Fatal(files, err)
	}
	previous := ""
	for _, file := range files {
		raw, err := os.ReadFile(file.Source)
		relative, relErr := filepath.Rel(root, file.Source)
		if err != nil || relErr != nil || string(raw) != inputs[filepath.ToSlash(relative)] ||
			strings.Contains(file.Name, "\\") || previous >= file.Name {
			t.Fatal(file, err, relErr)
		}
		previous = file.Name
	}
}
