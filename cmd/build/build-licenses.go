package main

import (
	"fmt"
	"path"
	"strings"

	"github.com/engity-com/bifroest/internal/build/images"
	"github.com/engity-com/bifroest/internal/build/licensing"
	"github.com/engity-com/bifroest/pkg/sys"
)

type releaseLicenseFile struct {
	source string
	name   string
}

func releaseLicenseFiles(root string) ([]releaseLicenseFile, error) {
	files, err := licensing.LocalFiles(root)
	if err != nil {
		return nil, err
	}
	result := make([]releaseLicenseFile, 0, len(files))
	for _, file := range files {
		result = append(result, releaseLicenseFile{source: file.Source, name: file.Name})
	}
	return result, nil
}

func addReleaseLicensesToArchive(root string, target buildArchiveWriter) error {
	licenses, err := releaseLicenseFiles(root)
	if err != nil {
		return err
	}
	for _, license := range licenses {
		if err := target.addFile(license.name, license.source, 0644); err != nil {
			return fmt.Errorf("cannot add release license %q: %w", license.name, err)
		}
	}
	return nil
}

func releaseLicenseImageItems(root string, targetOs sys.Os) ([]images.LayerItem, error) {
	licenses, err := releaseLicenseFiles(root)
	if err != nil {
		return nil, err
	}
	result := make([]images.LayerItem, 0, len(licenses))
	for _, license := range licenses {
		target, err := releaseLicenseImageTarget(license.name, targetOs)
		if err != nil {
			return nil, err
		}
		result = append(result, images.LayerItem{
			SourceFile: license.source,
			TargetFile: target,
			Mode:       0644,
		})
	}
	return result, nil
}

func releaseLicenseImageTarget(name string, targetOs sys.Os) (string, error) {
	switch targetOs {
	case sys.OsLinux:
		return path.Join("/usr/share/licenses/bifroest", name), nil
	case sys.OsWindows:
		return `C:\Program Files\Engity\Bifroest\` + strings.ReplaceAll(name, "/", `\`), nil
	default:
		return "", fmt.Errorf("cannot resolve release license location for os %v", targetOs)
	}
}
