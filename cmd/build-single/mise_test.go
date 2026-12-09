package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/BurntSushi/toml"
)

func TestMiseSingleBuildKeepsTheHostToolEnvironmentSeparateFromTheTarget(t *testing.T) {
	mise, err := exec.LookPath("mise")
	if err != nil {
		t.Skip("MISE is required to exercise task environment rendering")
	}
	raw, err := os.ReadFile("../../mise.toml")
	if err != nil {
		t.Fatal(err)
	}
	var config struct {
		Tasks map[string]struct {
			Env map[string]any `toml:"env"`
		} `toml:"tasks"`
	}
	if _, err := toml.Decode(string(raw), &config); err != nil {
		t.Fatal(err)
	}
	directory := t.TempDir()
	var manifest bytes.Buffer
	if err := toml.NewEncoder(&manifest).Encode(map[string]any{
		"tasks": map[string]any{"probe": map[string]any{
			"env": config.Tasks["build:go:binary:single"].Env,
			"run": "go run main.go",
		}},
	}); err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string]string{
		"mise.toml": manifest.String(),
		"main.go": `package main
import ("fmt"; "os"; "runtime")
func main() {
fmt.Printf("HOST=%s/%s TARGET=%s/%s/%s COMPILER=%s/%s\n",
runtime.GOOS, runtime.GOARCH, os.Getenv("BIFROEST_TARGET_GOOS"),
os.Getenv("BIFROEST_TARGET_GOARCH"), os.Getenv("BIFROEST_TARGET_GOARM"),
os.Getenv("GOOS"), os.Getenv("GOARCH"))
}`,
	} {
		if err := os.WriteFile(filepath.Join(directory, name), []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	command := exec.CommandContext(t.Context(), mise, "run", "--skip-tools", "probe")
	command.Dir = directory
	for _, line := range os.Environ() {
		name, _, _ := strings.Cut(line, "=")
		if strings.HasPrefix(name, "MISE_") || strings.HasPrefix(name, "__MISE_") ||
			(strings.HasPrefix(name, "GO") && name != "GOMAXPROCS" && name != "GOMEMLIMIT") ||
			strings.HasPrefix(name, "BIFROEST_TARGET_") {
			continue
		}
		command.Env = append(command.Env, line)
	}
	command.Env = append(command.Env,
		"GOOS=windows", "GOARCH=arm64", "GOARM=6", "GOFLAGS=", "CGO_ENABLED=0",
		"MISE_TRUSTED_CONFIG_PATHS="+directory, "MISE_CEILING_PATHS="+filepath.Dir(directory),
		"MISE_GLOBAL_CONFIG_FILE="+filepath.Join(directory, "global.toml"),
		"MISE_SYSTEM_CONFIG_FILE="+filepath.Join(directory, "system.toml"),
		"MISE_DATA_DIR="+filepath.Join(directory, "mise-data"), "MISE_OFFLINE=true",
	)
	output, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, output)
	}
	expected := "HOST=" + runtime.GOOS + "/" + runtime.GOARCH + " TARGET=windows/arm64/6 COMPILER=/"
	if !strings.Contains(string(output), expected) {
		t.Fatalf("target or host environment lost: expected %q\n%s", expected, output)
	}
	if _, err := os.Stat(filepath.Join(directory, "mise-data", "installs")); !os.IsNotExist(err) {
		t.Fatal("the environment-rendering test must not provision any tools", err)
	}
}
