package main

import (
	"context"
	"debug/buildinfo"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func fixtureMetadata() map[string]string {
	return map[string]string{
		"Version": "v1.2.3", "Revision": strings.Repeat("a", 40), "Edition": "extended",
		"Platform": runtime.GOOS + "/" + runtime.GOARCH, "Go": strings.TrimPrefix(runtime.Version(), "go"),
	}
}

func TestMetadataOutputIsBounded(t *testing.T) {
	var output metadataOutput
	if _, err := output.Write(make([]byte, metadataOutputLimit)); err != nil {
		t.Fatal(err)
	}
	if _, err := output.Write([]byte("x")); err == nil {
		t.Fatal("oversized output accepted")
	}
	if output.buffer.Len() != metadataOutputLimit {
		t.Fatal("buffer grew beyond its limit")
	}
}

func TestVersionOutputRequiresExactUniqueMetadata(t *testing.T) {
	output := "Engity's Bifröst\n\nVersion:  v1.2.3\nRevision: " + strings.Repeat("a", 40) +
		"\nEdition:  extended\nPlatform: " + runtime.GOOS + "/" + runtime.GOARCH +
		"\nGo: " + strings.TrimPrefix(runtime.Version(), "go") + "\nFeatures:\n\tpam\n"
	if err := verifyVersionOutput(output, fixtureMetadata()); err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"Version", "Revision", "Edition", "Platform", "Go"} {
		for _, kind := range []string{"missing", "wrong", "prefix", "duplicate"} {
			t.Run(field+"/"+kind, func(t *testing.T) {
				lines := strings.Split(output, "\n")
				for i, line := range lines {
					if !strings.HasPrefix(line, field+":") {
						continue
					}
					switch kind {
					case "missing":
						lines[i] = ""
					case "wrong":
						lines[i] = field + ": incorrect"
					case "prefix":
						lines[i] += "-extra"
					case "duplicate":
						lines[i] += "\n" + line
					}
				}
				if err := verifyVersionOutput(strings.Join(lines, "\n"), fixtureMetadata()); err == nil {
					t.Fatal("invalid metadata accepted")
				}
			})
		}
	}
}

func TestTrimpathExecutableMetadataUsesLinkedValues(t *testing.T) {
	root := t.TempDir()
	source := `package main
import ("fmt"; "os"; "runtime"; "strings"; "time")
var version, revision, edition string
func main() {
 if len(os.Args) != 3 || os.Args[1] != "version" || os.Args[2] != "--long=true" { os.Exit(3) }
 switch os.Getenv("BIFROEST_METADATA_FIXTURE") {
 case "fail": os.Exit(23)
 case "wait": time.Sleep(time.Minute)
 case "large": fmt.Print(strings.Repeat("x", 65537)); return
 }
 fmt.Printf("Version: %s\nRevision: %s\nEdition: %s\nPlatform: %s/%s\nGo: %s\n",
  version, revision, edition, runtime.GOOS, runtime.GOARCH, strings.TrimPrefix(runtime.Version(), "go"))
}`
	main := filepath.Join(root, "main.go")
	if err := os.WriteFile(main, []byte(source), 0600); err != nil {
		t.Fatal(err)
	}
	binary := filepath.Join(root, "version-fixture")
	if runtime.GOOS == "windows" {
		binary += ".exe"
	}
	command := exec.CommandContext(t.Context(), "go", "build", "-p=1", "-trimpath", "-buildvcs=false",
		"-ldflags=-s -w -X main.version=v1.2.3 -X main.revision="+strings.Repeat("a", 40)+" -X main.edition=extended",
		"-o", binary, main)
	if raw, err := command.CombinedOutput(); err != nil {
		t.Fatalf("build tiny metadata fixture: %v\n%s", err, raw)
	}
	info, err := buildinfo.ReadFile(binary)
	if err != nil {
		t.Fatal(err)
	}
	for _, setting := range info.Settings {
		if setting.Key == "-ldflags" {
			t.Fatal("fixture must reproduce trimpath's absent linker settings")
		}
	}
	if err := verifyNativeMetadata(t.Context(), binary, fixtureMetadata()); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"Version", "Revision", "Edition", "Platform", "Go"} {
		t.Run(key, func(t *testing.T) {
			expected := fixtureMetadata()
			expected[key] += "-wrong"
			if err := verifyNativeMetadata(t.Context(), binary, expected); err == nil {
				t.Fatal("incorrect linked metadata accepted")
			}
		})
	}
	for _, mode := range []string{"fail", "large", "wait"} {
		t.Run(mode, func(t *testing.T) {
			t.Setenv("BIFROEST_METADATA_FIXTURE", mode)
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			if err := verifyNativeMetadata(ctx, binary, fixtureMetadata()); err == nil {
				t.Fatal("failed, oversized or stalled executable accepted")
			} else if mode == "large" && !strings.Contains(err.Error(), "size limit") {
				t.Fatalf("output must be rejected at the size limit: %v", err)
			}
		})
	}
}
