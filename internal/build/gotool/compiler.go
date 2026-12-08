package gotool

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/engity-com/bifroest/internal/toolcatalog"
)

type Compiler struct {
	Version string `json:"GOVERSION"`
	Root    string `json:"GOROOT"`
}

func ReadCompiler(ctx context.Context, root string) (Compiler, error) {
	var result Compiler
	raw, err := command(ctx, root, Environment(os.Environ(), true), "env", "-json", "GOVERSION", "GOROOT")
	if err != nil {
		return result, err
	}
	if err := json.Unmarshal(raw, &result); err != nil {
		return result, err
	}
	tools, err := toolcatalog.Read(root)
	if err != nil {
		return result, err
	}
	if result.Root == "" || toolcatalog.GoRelease(result.Version) == "" {
		return result, fmt.Errorf("selected Go compiler lacks version/GOROOT metadata")
	}
	if !toolcatalog.SkipVersionChecks() && result.Version != "go"+tools["go"] {
		return result, fmt.Errorf("selected Go compiler %s differs from the release pin go%s", result.Version, tools["go"])
	}
	return result, nil
}

// License preserves the actual compiler's original notice and its actual name.
// Relaxing an exact version pin never implicitly approves a changed license.
func (c Compiler) License(root string) (source, name string, err error) {
	tools, err := toolcatalog.Read(root)
	if err != nil {
		return "", "", err
	}
	source, err = filepath.EvalSymlinks(filepath.Join(c.Root, "LICENSE"))
	if err != nil {
		return "", "", err
	}
	actual, err := os.ReadFile(source)
	if err != nil {
		return "", "", err
	}
	reviewed, err := os.ReadFile(filepath.Join(root, "cmd", "build", "third-party-licenses", "BSD-3-Clause-Go-"+tools["go"]+".txt"))
	if err != nil {
		return "", "", err
	}
	if !bytes.Equal(actual, reviewed) {
		return "", "", fmt.Errorf("selected Go standard library license changed; review the bundled notice")
	}
	return source, "BSD-3-Clause-Go-" + toolcatalog.GoRelease(c.Version) + ".txt", nil
}
