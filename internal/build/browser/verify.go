package browser

import (
	"fmt"
	"io/fs"
)

func ReadVerified(root fs.FS, revision string, requireClean bool) (*Manifest, []byte, error) {
	const directory = "pkg/webui/assets"
	manifest, raw, err := Read(root, directory+"/"+Filename)
	if err != nil {
		return nil, nil, fmt.Errorf("build frontend first with mise run build:web: %w", err)
	}
	if manifest.Schema != "bifroest-browser-build-v2" {
		return nil, nil, fmt.Errorf("browser Go outputs have not been rebuilt")
	}
	if manifest.Revision != revision {
		return nil, nil, fmt.Errorf("browser build revision differs from binary revision")
	}
	if requireClean && manifest.Dirty {
		return nil, nil, fmt.Errorf("CI requires clean browser source inputs")
	}
	assets, err := fs.Sub(root, directory)
	if err != nil {
		return nil, nil, err
	}
	if err := manifest.VerifyAssets(assets); err != nil {
		return nil, nil, err
	}
	if err := VerifyFiles(root, manifest.Inputs); err != nil {
		return nil, nil, err
	}
	return manifest, raw, nil
}
