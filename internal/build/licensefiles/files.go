// Package licensefiles collects the original license texts shared by packagers.
package licensefiles

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

type File struct {
	Source string
	Name   string
}

func Collect(root, goLicense string) ([]File, error) {
	return CollectWithGoLicense(root, filepath.Join(root, "cmd", "build", "third-party-licenses", goLicense), goLicense)
}

func CollectWithGoLicense(root, goLicenseSource, goLicense string) ([]File, error) {
	var result []File
	add := func(source, name string) error {
		info, err := os.Lstat(source)
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("release license %q is not a regular file", source)
		}
		result = append(result, File{Source: source, Name: filepath.ToSlash(name)})
		return nil
	}
	if err := add(filepath.Join(root, "LICENSE"), "LICENSE"); err != nil {
		return nil, err
	}
	err := filepath.WalkDir(filepath.Join(root, "LICENSES"), func(source string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			return nil
		}
		name, err := filepath.Rel(root, source)
		if err != nil {
			return err
		}
		return add(source, name)
	})
	if err != nil {
		return nil, err
	}
	if len(result) == 1 {
		return nil, fmt.Errorf("release license directory contains no files")
	}
	if filepath.Base(goLicense) != goLicense || goLicense == "." || goLicense == "" {
		return nil, fmt.Errorf("invalid Go license filename")
	}
	if err := add(goLicenseSource,
		filepath.Join("LICENSES", goLicense)); err != nil {
		return nil, fmt.Errorf("cannot inspect Go standard library license: %w", err)
	}
	slices.SortFunc(result, func(a, b File) int { return strings.Compare(a.Name, b.Name) })
	return result, nil
}
