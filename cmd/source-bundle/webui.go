package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/engity-com/bifroest/internal/build/browser"
	"github.com/engity-com/bifroest/internal/sourcebundle"
)

// withWebUI derives a new archive; it never mutates or recreates the complete
// source input. Only generated frontend dependency packs/build tools are omitted.
func withWebUI(ctx context.Context, root, output, parentDigest string) error {
	if len(parentDigest) != 64 {
		return fmt.Errorf("the original source bundle SHA256 is required")
	}
	if _, err := hex.DecodeString(parentDigest); err != nil {
		return fmt.Errorf("invalid original source bundle SHA256")
	}
	snapshot, err := sourcebundle.Read(os.DirFS(root))
	if err != nil {
		return err
	}
	if snapshot.Variant != "" {
		return fmt.Errorf("WebUI bundle must derive from the complete source bundle")
	}
	ui, _, err := browser.ReadVerified(os.DirFS(root), snapshot.Revision, true)
	if err != nil {
		return err
	}
	if ui.Schema != "bifroest-browser-build-v2" {
		return fmt.Errorf("build and validate the frontend before preparing its source bundle")
	}
	if output == "" {
		output = filepath.Join(root, "var", "dist", sourcebundle.WebUIArchiveFilename)
	}
	if filepath.Base(output) == sourcebundle.ArchiveFilename ||
		filepath.Base(output) == "bifroest-"+snapshot.Version+"-source-bundle.tzst" {
		return fmt.Errorf("the complete source archive must not be overwritten")
	}
	if err := os.MkdirAll(filepath.Dir(output), 0755); err != nil {
		return err
	}
	work, err := os.MkdirTemp(filepath.Dir(output), ".source-webui-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(work) }()
	ui.Schema, ui.Go = browser.PreparedSchema, ""
	ui.Assets = slices.DeleteFunc(ui.Assets, func(file browser.File) bool { return browser.GoAsset(file.Name) })
	ui.Components = slices.DeleteFunc(ui.Components, func(component browser.Component) bool {
		return component.Ecosystem != "npm" && component.Ecosystem != "vendored-svg"
	})
	if err := ui.Validate(); err != nil {
		return err
	}
	installed, err := installedNpmPackages(filepath.Join(root, "web", "node_modules"))
	if err != nil {
		return err
	}
	npm := map[string]browser.Component{}
	for _, component := range ui.Components {
		if component.Ecosystem == "npm" {
			npm[component.Name+"@"+component.Version] = component
		}
	}
	var components []sourcebundle.Component
	evidence := map[string]bool{}
	seenNpm := map[string]bool{}
	for _, component := range snapshot.Components {
		if component.Ecosystem == "npm" {
			identity := component.Name + "@" + component.Version
			selected, wanted := npm[identity]
			if !wanted || seenNpm[identity] {
				continue
			}
			if selected.Integrity != component.Integrity || selected.License != component.LicenseDeclared {
				return fmt.Errorf("browser/source dependency evidence disagrees for %s", identity)
			}
			seenNpm[identity] = true
			component.Scope = "prepared browser UI; exact npm package input sources in " + webuiSourceDirectory(identity) +
				"; not frontend build/test tools"
		}
		components = append(components, component)
		for _, name := range component.LicenseFiles {
			evidence[name] = true
		}
	}
	for identity := range npm {
		if !seenNpm[identity] {
			return fmt.Errorf("browser component is absent from the source bundle: %s", identity)
		}
	}
	var files []inputFile
	for _, file := range snapshot.Files {
		if strings.HasPrefix(file.Name, "offline/frontend/") || file.Name == "offline/source-bundle.spdx.json" ||
			strings.HasPrefix(file.Name, "offline/licenses/") && !evidence[file.Name] {
			continue
		}
		if err := snapshot.VerifyFile(os.DirFS(root), file.Name); err != nil {
			return err
		}
		files = append(files, inputFile{file.Name, filepath.Join(root, filepath.FromSlash(file.Name))})
	}
	for _, asset := range ui.Assets {
		name := "pkg/webui/assets/" + asset.Name
		if _, exists := snapshot.Find(name); exists {
			continue // The tracked embed marker was already verified.
		}
		files = append(files, inputFile{name, filepath.Join(root, filepath.FromSlash(name))})
	}
	identities := make([]string, 0, len(npm))
	for identity := range npm {
		identities = append(identities, identity)
	}
	slices.Sort(identities)
	for _, identity := range identities {
		pkg, found := installed[identity]
		if !found {
			return fmt.Errorf("missing installed frontend source input: %s", identity)
		}
		// Passive npm source copies must not become packages in root ./... scans.
		prefix := webuiSourceDirectory(identity)
		err := filepath.WalkDir(pkg.Directory, func(name string, entry fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if entry.IsDir() {
				if name != pkg.Directory && entry.Name() == "node_modules" {
					return filepath.SkipDir
				}
				return nil
			}
			relative, err := filepath.Rel(pkg.Directory, name)
			if err != nil {
				return err
			}
			target := prefix + "/" + filepath.ToSlash(relative)
			if !sourcebundle.SafeName(target) {
				return fmt.Errorf("unsafe frontend source input")
			}
			files = append(files, inputFile{target, name})
			return nil
		})
		if err != nil {
			return err
		}
	}
	uiRaw, err := json.MarshalIndent(ui, "", "  ")
	if err != nil {
		return err
	}
	uiFile := filepath.Join(work, "webui-build.json")
	if err := os.WriteFile(uiFile, append(uiRaw, '\n'), 0644); err != nil {
		return err
	}
	files = append(files, inputFile{sourcebundle.WebUIManifest, uiFile})
	// Freeze all inputs before hashing/writing, including the npm package
	// sources. This also rejects links rather than following them into the host.
	inventory, err := inventory(files)
	if err != nil {
		return err
	}
	files, err = freezeProjectInputs(filepath.Join(work, "inputs"), files, inventory)
	if err != nil {
		return err
	}
	sbom, err := writeSourceSBOM(work, snapshot.Revision, snapshot.Version, snapshot.SourceDateEpoch, components, files)
	if err != nil {
		return err
	}
	files = append(files, sbom)
	snapshot.Files, err = inventoryWithModes(files, nil)
	if err != nil {
		return err
	}
	snapshot.Components, snapshot.Variant, snapshot.ParentSHA256 = components, "with-webui", parentDigest
	if err := writeArchive(output, snapshot, files); err != nil {
		return err
	}
	digest, err := sourcebundle.DigestFile(output)
	if err != nil {
		return err
	}
	if err := os.WriteFile(output+".sha256", []byte(digest+"  "+filepath.Base(output)+"\n"), 0644); err != nil {
		return err
	}
	fmt.Printf("%s  %s\n", digest, output)
	if name := os.Getenv("GITHUB_OUTPUT"); name != "" {
		file, err := os.OpenFile(name, os.O_APPEND|os.O_WRONLY, 0600)
		if err != nil {
			return err
		}
		_, writeErr := fmt.Fprintf(file, "filename=%s\nsha256=%s\n", filepath.Base(output), digest)
		closeErr := file.Close()
		if writeErr != nil {
			return writeErr
		}
		return closeErr
	}
	return ctx.Err()
}

func webuiSourceDirectory(identity string) string {
	key := sha256.Sum256([]byte(identity))
	return "offline/webui-sources/_" + hex.EncodeToString(key[:])
}
