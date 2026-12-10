// Package gotool builds repository-owned tools from isolated vendored sources.
// It never executes a tool found on PATH or installs a tool into GOPATH/GOBIN.
package gotool

import (
	"context"
	"crypto/sha256"
	"debug/buildinfo"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"

	"github.com/engity-com/bifroest/internal/sourcebundle"
	"github.com/engity-com/bifroest/internal/toolcatalog"
)

const Module = "github.com/google/go-licenses/v2"
const Directory = "offline/tools/go-licenses"

var buildLock sync.Mutex
var minimumPattern = regexp.MustCompile(`(?m)^go ([0-9]+\.[0-9]+\.[0-9]+)\s*$`)
var modulePattern = regexp.MustCompile(`(?m)^[ \t]*(?:require[ \t]+)?github\.com/google/go-licenses/v2[ \t]+(v[0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z.+-]+)?)[ \t]*(?://[^\r\n]*)?\r?$`)

// Environment always builds host tools, independently of the product target.
func Environment(base []string, offline bool) []string {
	values := map[string]string{}
	for _, entry := range base {
		key, value, _ := strings.Cut(entry, "=")
		switch strings.ToUpper(key) {
		case "GOOS", "GOARCH", "GOARM", "GOARM64", "GOAMD64", "GO386", "GORISCV64", "GOPPC64",
			"GOFLAGS", "GOENV", "GOWORK", "GOTOOLCHAIN", "CGO_ENABLED", "GOBIN":
			continue
		}
		values[key] = value
	}
	for key, value := range map[string]string{
		"GOOS": runtime.GOOS, "GOARCH": runtime.GOARCH, "CGO_ENABLED": "0",
		"GOENV": "off", "GOWORK": "off", "GOTOOLCHAIN": "local", "GOFLAGS": "",
	} {
		values[key] = value
	}
	if offline {
		for key := range values {
			if strings.EqualFold(key, "GOPROXY") || strings.EqualFold(key, "GOSUMDB") {
				delete(values, key)
			}
		}
		values["GOPROXY"], values["GOSUMDB"] = "off", "off"
	}
	result := make([]string, 0, len(values))
	for key, value := range values {
		result = append(result, key+"="+value)
	}
	slices.Sort(result)
	return result
}

func command(ctx context.Context, directory string, env []string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "go", args...)
	cmd.Dir, cmd.Env = directory, env
	raw, err := cmd.CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("%s: %w\n%s", cmd, err, raw)
	}
	return raw, nil
}

// Prepare is the only acquisition path. Source-bundle preparation records all
// resulting files, module checksums and original upstream license evidence.
// A development checkout uses the same path once in its ignored local cache.
func Prepare(ctx context.Context, root, destination string, env []string) error {
	tools, err := toolcatalog.Read(root)
	if err != nil {
		return err
	}
	raw, err := os.ReadFile(filepath.Join(root, "go.mod"))
	if err != nil {
		return err
	}
	minimum := minimumPattern.FindSubmatch(raw)
	if len(minimum) != 2 || tools["go_licenses"] == "" {
		return fmt.Errorf("missing Go minimum or go-licenses catalog version")
	}
	if _, err := os.Lstat(destination); !os.IsNotExist(err) {
		return fmt.Errorf("tool source destination must be fresh: %s", destination)
	}
	if err := os.MkdirAll(filepath.Dir(destination), 0755); err != nil {
		return err
	}
	work, err := os.MkdirTemp(filepath.Dir(destination), ".go-licenses-sources-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(work) }()
	module := fmt.Sprintf("module bifroest.tools/go-licenses\n\ngo %s\n\ntool %s\n\nrequire %s v%s\n",
		minimum[1], Module, Module, strings.TrimPrefix(tools["go_licenses"], "v"))
	if err := os.WriteFile(filepath.Join(work, "go.mod"), []byte(module), 0644); err != nil {
		return err
	}
	env = Environment(env, false)
	if _, err := command(ctx, work, env, "mod", "tidy"); err != nil {
		return err
	}
	if _, err := command(ctx, work, env, "mod", "vendor"); err != nil {
		return err
	}
	if err := os.Rename(work, destination); err != nil {
		// Another process may have prepared the same immutable cache key.
		version, versionErr := Version(destination)
		_, vendorErr := os.Stat(filepath.Join(destination, "vendor", "modules.txt"))
		if versionErr == nil && vendorErr == nil && version == "v"+strings.TrimPrefix(tools["go_licenses"], "v") {
			return nil
		}
		return err
	}
	return nil
}

func Version(directory string) (string, error) {
	raw, err := os.ReadFile(filepath.Join(directory, "go.mod"))
	if err != nil {
		return "", err
	}
	matches := modulePattern.FindAllSubmatch(raw, -1)
	if len(matches) != 1 || regexp.MustCompile(`(?m)^[ \t]*replace\b`).Match(raw) {
		return "", fmt.Errorf("licensing tool must have one unreplaced upstream module")
	}
	return string(matches[0][1]), nil
}

// Ensure compiles only vendored sources. Bundles never acquire anything, even
// when GOPROXY or an unrelated go-licenses executable is available on the host.
func Ensure(ctx context.Context, root string) (string, string, error) {
	buildLock.Lock()
	defer buildLock.Unlock()
	root, err := filepath.Abs(root)
	if err != nil {
		return "", "", err
	}
	tools, err := toolcatalog.Read(root)
	if err != nil {
		return "", "", err
	}
	directory := filepath.Join(root, filepath.FromSlash(Directory))
	snapshot, bundleErr := sourcebundle.Read(os.DirFS(root))
	if bundleErr != nil && !os.IsNotExist(bundleErr) {
		return "", "", bundleErr
	}
	if snapshot == nil {
		// Different catalog pins and minimums must never reuse stale sources.
		mod, err := os.ReadFile(filepath.Join(root, "go.mod"))
		if err != nil {
			return "", "", err
		}
		key := sha256.Sum256(append([]byte(tools["go_licenses"]+"\n"), mod...))
		directory = filepath.Join(root, ".cache", "build-tools", "sources", hex.EncodeToString(key[:]))
		if _, err := os.Stat(filepath.Join(directory, "vendor", "modules.txt")); os.IsNotExist(err) {
			if err := Prepare(ctx, root, directory, os.Environ()); err != nil {
				return "", "", err
			}
		}
	} else {
		for _, file := range snapshot.Files {
			if strings.HasPrefix(file.Name, Directory+"/") {
				if err := snapshot.VerifyFile(os.DirFS(root), file.Name); err != nil {
					return "", "", err
				}
			}
		}
	}
	version, err := Version(directory)
	if err != nil {
		return "", "", fmt.Errorf("vendored go-licenses sources unavailable: %w", err)
	}
	if !toolcatalog.SkipVersionChecks() && version != "v"+strings.TrimPrefix(tools["go_licenses"], "v") {
		return "", "", fmt.Errorf("vendored go-licenses differs from the tool catalog")
	}
	env := Environment(os.Environ(), true)
	goVersion, err := command(ctx, root, env, "env", "GOVERSION", "GOROOT")
	if err != nil {
		return "", "", err
	}
	hash := sha256.New()
	_, _ = hash.Write(goVersion)
	err = filepath.WalkDir(directory, func(name string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		info, err := entry.Info()
		if err != nil || !info.Mode().IsRegular() {
			return fmt.Errorf("tool input must be a regular file: %s", name)
		}
		relative, err := filepath.Rel(directory, name)
		if err != nil {
			return err
		}
		if snapshot != nil {
			if err := snapshot.VerifyFile(os.DirFS(root), Directory+"/"+filepath.ToSlash(relative)); err != nil {
				return err
			}
		}
		_, _ = fmt.Fprintf(hash, "%s\x00%d\x00", filepath.ToSlash(relative), info.Size())
		file, err := os.Open(name)
		if err != nil {
			return err
		}
		_, copyErr := io.Copy(hash, file)
		return errors.Join(copyErr, file.Close())
	})
	if err != nil {
		return "", "", err
	}
	key := hex.EncodeToString(hash.Sum(nil))
	output := filepath.Join(root, ".cache", "build-tools", "bin", key, "go-licenses")
	if runtime.GOOS == "windows" {
		output += ".exe"
	}
	check := func() error {
		info, err := buildinfo.ReadFile(output)
		if err != nil {
			return err
		}
		actualGo := strings.SplitN(strings.TrimSpace(string(goVersion)), "\n", 2)[0]
		if info.Main.Path != Module || info.Main.Version != version || info.Main.Replace != nil || info.GoVersion != actualGo {
			return fmt.Errorf("local licensing tool does not match its vendored sources/compiler")
		}
		return nil
	}
	if check() == nil {
		return output, version, nil
	}
	if err := os.MkdirAll(filepath.Dir(output), 0755); err != nil {
		return "", "", err
	}
	temporary, err := os.MkdirTemp(filepath.Dir(output), ".build-")
	if err != nil {
		return "", "", err
	}
	defer func() { _ = os.RemoveAll(temporary) }()
	binary := filepath.Join(temporary, filepath.Base(output))
	if _, err := command(ctx, directory, env, "build", "-mod=vendor", "-trimpath", "-buildvcs=false", "-o", binary, Module); err != nil {
		return "", "", err
	}
	if check() == nil {
		return output, version, nil
	}
	// A corrupt cache entry is ours, not a user-provided executable.
	if err := os.Remove(output); err != nil && !os.IsNotExist(err) {
		if check() == nil {
			return output, version, nil
		}
		return "", "", err
	}
	if err := os.Rename(binary, output); err != nil {
		if check() == nil {
			return output, version, nil
		}
		return "", "", err
	}
	if err := check(); err != nil {
		return "", "", err
	}
	return output, version, nil
}
