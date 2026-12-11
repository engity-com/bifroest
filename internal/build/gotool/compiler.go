package gotool

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/engity-com/bifroest/internal/toolcatalog"
)

// ReviewedLicensePath is the checked-in license text, independent of the Go release.
const ReviewedLicensePath = "cmd/build/third-party-licenses/BSD-3-Clause-Go.txt"

// LicenseFilename labels distributed evidence with the compiler's upstream release.
func LicenseFilename(version string) string {
	if release := toolcatalog.GoRelease(version); release != "" {
		return "BSD-3-Clause-Go-" + release + ".txt"
	}
	return ""
}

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
	name = LicenseFilename(c.Version)
	if name == "" {
		return "", "", fmt.Errorf("invalid Go compiler version %q for license evidence", c.Version)
	}
	source, err = c.licenseSource()
	if err != nil {
		return "", "", err
	}
	actual, err := os.ReadFile(source)
	if err != nil {
		return "", "", err
	}
	reviewed, err := os.ReadFile(filepath.Join(root, ReviewedLicensePath))
	if err != nil {
		return "", "", err
	}
	if !bytes.Equal(actual, reviewed) {
		return "", "", fmt.Errorf("selected Go standard library license changed; review the bundled notice")
	}
	return source, name, nil
}

func (c Compiler) licenseSource() (string, error) {
	root, err := filepath.EvalSymlinks(c.Root)
	if err != nil {
		return "", err
	}
	source := filepath.Join(root, "LICENSE")
	if _, err := os.Lstat(source); err != nil {
		if !os.IsNotExist(err) {
			return "", err
		}
		var candidates []string
		if filepath.Base(root) == "golang" && filepath.Base(filepath.Dir(root)) == "lib" {
			// Fedora/AL2023 and EL9 relocate the original notice alongside
			// this exact <prefix>/lib/golang SDK.
			for _, directory := range []string{"licenses", "doc"} {
				candidates = append(candidates, filepath.Join(filepath.Dir(filepath.Dir(root)),
					"share", directory, "golang", "LICENSE"))
			}
		} else {
			// SUSE splits <prefix>/lib{,64}/go/<major.minor> and
			// <prefix>/share/doc/packages/go/<major.minor>/LICENSE.
			// Require the SDK directory to match the selected compiler.
			release := strings.Split(toolcatalog.GoRelease(c.Version), ".")
			library := filepath.Dir(filepath.Dir(root))
			if len(release) >= 2 && filepath.Base(root) == strings.Join(release[:2], ".") &&
				filepath.Base(filepath.Dir(root)) == "go" &&
				(filepath.Base(library) == "lib64" || filepath.Base(library) == "lib") {
				candidates = []string{filepath.Join(filepath.Dir(library), "share", "doc", "packages",
					"go", filepath.Base(root), "LICENSE")}
			}
		}
		if len(candidates) == 0 {
			return "", err
		}
		for _, candidate := range candidates {
			source = candidate
			if _, err := os.Lstat(source); err != nil {
				if os.IsNotExist(err) {
					continue
				}
				return "", err
			}
			break
		}
	}
	// A present but broken SDK notice must fail, not fall back to another file.
	return filepath.EvalSymlinks(source)
}
