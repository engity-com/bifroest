package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/engity-com/bifroest/internal/build/single"
)

func TestTargetSelectionAndArgumentValidation(t *testing.T) {
	t.Setenv("BIFROEST_TARGET_GOOS", "windows")
	t.Setenv("BIFROEST_TARGET_GOARCH", "arm64")
	if target("GOOS", "linux") != "windows" || target("GOARCH", "amd64") != "arm64" {
		t.Fatal("target metadata lost")
	}
	for _, args := range [][]string{{"--githubToken=secret"}, {"--stages=publish"}, {"--darwin.release.required"}, {"--revision=invalid"}} {
		if err := run(t.Context(), args); err == nil {
			t.Fatalf("invalid or release-only arguments accepted: %v", args)
		}
	}
}

func TestSingleBuildNeverImportsTheReleaseTree(t *testing.T) {
	cmd := exec.Command("go", "list", "-deps", ".")
	raw, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"github.com/google/go-github/", "github.com/google/go-containerregistry/", "k8s.io/", "internal/build/signing", "internal/build/windows"} {
		if strings.Contains(string(raw), name) {
			t.Fatalf("single builder imports %s", name)
		}
	}
}

func TestReleaseSecretsAreRemoved(t *testing.T) {
	for _, name := range []string{"GITHUB_TOKEN", "GH_TOKEN", "MISE_GITHUB_TOKEN", "BIFROEST_DARWIN_CERTIFICATE", "BIFROEST_AZURE_SIGNING_CLIENT_ID"} {
		t.Setenv(name, "not-for-the-build")
	}
	single.CleanEnvironment()
	for _, name := range []string{"GITHUB_TOKEN", "GH_TOKEN", "MISE_GITHUB_TOKEN", "BIFROEST_DARWIN_CERTIFICATE", "BIFROEST_AZURE_SIGNING_CLIENT_ID"} {
		if os.Getenv(name) != "" {
			t.Fatal("secret leaked: " + name)
		}
	}
}

func TestBuildToolCatalogQueriesAndRuntimeGuards(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "mise.tools.yaml"), []byte("tool_version_bun: \"1.4.5\"\n"), 0644); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"tool-versions", "--root=" + root},
		{"tool-versions", "--root=" + root, "--name=bun"},
		{"check-bun", "--root=" + root, "--version=1.4.5"},
		{"source-info", "--root=" + root, "--revision=" + strings.Repeat("a", 40)},
	} {
		if err := run(t.Context(), args); err != nil {
			t.Fatal(args, err)
		}
	}
	for _, args := range [][]string{
		{"tool-versions", "--root=" + root, "--name=missing"},
		{"check-bun", "--root=" + root, "--version=99.0.0"},
		{"tool-versions", "--root=" + root, "unexpected"},
		{"source-info", "--root=" + root, "--revision=invalid"},
		{"source-info", "--root=" + root, "--input=../outside"},
		{"source-info", "--root=" + root, "unexpected"},
	} {
		if err := run(t.Context(), args); err == nil {
			t.Fatal("invalid catalog/runtime input accepted", args)
		}
	}
}
