package service

import (
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
)

const packageFileInventory = "package-files.json"

func readPackageFileInventory(directory string) ([]string, error) {
	root, err := os.OpenRoot(directory)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	info, err := root.Lstat(packageFileInventory)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("package file inventory must be a regular file")
	}
	file, err := root.Open(packageFileInventory)
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	// A corrupt inventory must not allocate an unbounded amount of memory.
	const limit = 1024 * 1024
	raw, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > limit {
		return nil, fmt.Errorf("package file inventory is too large")
	}
	var files []string
	if err := json.Unmarshal(raw, &files); err != nil {
		return nil, err
	}
	if err := validatePackageFiles(root, files); err != nil {
		return nil, err
	}
	return files, nil
}

func validatePackageFiles(root *os.Root, files []string) error {
	seen := map[string]bool{}
	for _, name := range files {
		if !fs.ValidPath(name) || name == "." || strings.Contains(name, `\`) ||
			!filepath.IsLocal(filepath.FromSlash(name)) || name == packageFileInventory || seen[name] {
			return fmt.Errorf("invalid package file inventory entry: %q", name)
		}
		seen[name] = true
		for parent := path.Dir(name); parent != "."; parent = path.Dir(parent) {
			info, err := root.Lstat(filepath.FromSlash(parent))
			if os.IsNotExist(err) {
				continue
			}
			if err != nil {
				return err
			}
			if !info.IsDir() {
				return fmt.Errorf("unsafe package directory: %s", parent)
			}
		}
		info, err := root.Lstat(filepath.FromSlash(name))
		if os.IsNotExist(err) {
			continue // Files already removed by the administrator are harmless.
		}
		if err != nil {
			return err
		}
		// Remove owned leaf symlinks themselves, never their targets.
		if !info.Mode().IsRegular() && info.Mode()&os.ModeSymlink == 0 {
			return fmt.Errorf("expected package file, not directory or special file: %s", name)
		}
	}
	return nil
}

func removePackageFiles(directory string, files []string) error {
	root, err := os.OpenRoot(directory)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	// Validate the entire inventory before removing even the first file.
	if err := validatePackageFiles(root, files); err != nil {
		return err
	}
	directories := map[string]bool{}
	for _, name := range files {
		if err := root.Remove(filepath.FromSlash(name)); err != nil && !os.IsNotExist(err) {
			return err
		}
		for parent := path.Dir(name); parent != "."; parent = path.Dir(parent) {
			directories[parent] = true
		}
	}
	if err := root.Remove(packageFileInventory); err != nil && !os.IsNotExist(err) {
		return err
	}
	// Only known, empty parent directories; never walk or recursively remove a
	// mutable program tree. Root-relative operations cannot escape via symlinks.
	parents := slices.Collect(maps.Keys(directories))
	slices.SortFunc(parents, func(a, b string) int { return len(b) - len(a) })
	for _, parent := range parents {
		_ = root.Remove(filepath.FromSlash(parent))
	}
	return nil
}
