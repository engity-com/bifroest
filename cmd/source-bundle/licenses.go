package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/engity-com/bifroest/internal/sourcebundle"
)

const alternateLicenseName = "LICENCE" //nolint:misspell // Preserve original upstream filenames.

func licenseName(name string) bool {
	name = strings.ToUpper(name)
	for _, prefix := range []string{"LICENSE", alternateLicenseName, "COPYING", "NOTICE", "COPYRIGHT", "AUTHORS", "THIRD-PARTY", "THIRD_PARTY"} {
		if name == prefix || strings.HasPrefix(name, prefix+".") || strings.HasPrefix(name, prefix+"-") ||
			strings.HasPrefix(name, prefix+"_") {
			return true
		}
	}
	return false
}

// Keep original evidence, including bundled subcomponents and NOTICE files.
// Never infer a legal approval from package metadata or overwrite original text.
func licenseEvidence(directory string) ([]string, error) {
	var result []string
	err := filepath.WalkDir(directory, func(name string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			if name != directory && (entry.Name() == "node_modules" || entry.Name() == ".git") {
				return filepath.SkipDir
			}
			return nil
		}
		if licenseName(entry.Name()) {
			info, err := entry.Info()
			if err != nil {
				return err
			}
			if info.Mode().IsRegular() {
				result = append(result, name)
			}
		}
		return nil
	})
	slices.Sort(result)
	return result, err
}

// A bundled fixture's license is not the package's own license. Keep nested
// evidence too, but never let it hide a missing primary license text.
func primaryLicense(directory string, names []string) bool {
	for _, name := range names {
		relative, err := filepath.Rel(directory, name)
		if err != nil {
			continue
		}
		first, _, _ := strings.Cut(filepath.ToSlash(relative), "/")
		upper := strings.ToUpper(first)
		if licenseName(first) && (strings.HasPrefix(upper, "LICENSE") ||
			strings.HasPrefix(upper, alternateLicenseName) || strings.HasPrefix(upper, "COPYING")) {
			return true
		}
	}
	return false
}

func npmLicenseEvidence(root, stage, identity, directory, name, version, license string) ([]inputFile, []string, error) {
	evidence, err := licenseEvidence(directory)
	if err != nil {
		return nil, nil, err
	}
	files, paths, err := storeEvidence(stage, identity, directory, evidence)
	if err != nil || primaryLicense(directory, evidence) {
		return files, paths, err
	}
	var supplements map[string]struct {
		License, File, SHA256, Source string
	}
	raw, err := os.ReadFile(filepath.Join(root, "web", "licenses", "supplements.json"))
	if err != nil {
		return nil, nil, err
	}
	if err := json.Unmarshal(raw, &supplements); err != nil {
		return nil, nil, err
	}
	key := name + "@" + version
	supplement, found := supplements[key]
	if !found {
		for pattern, candidate := range supplements {
			match, err := path.Match(pattern, key)
			if err != nil {
				return nil, nil, err
			}
			if match {
				if found {
					return nil, nil, fmt.Errorf("ambiguous license supplements for %s", name)
				}
				supplement, found = candidate, true
			}
		}
	}
	if !found || supplement.License != license || supplement.Source == "" ||
		filepath.Base(supplement.File) != supplement.File {
		return nil, nil, fmt.Errorf("npm package %s has no primary license text; add reviewed original evidence before bundling", key)
	}
	supplementDirectory := filepath.Join(root, "web", "licenses")
	filename := filepath.Join(supplementDirectory, supplement.File)
	digest, err := sourcebundle.DigestFile(filename)
	if err != nil || digest != supplement.SHA256 {
		return nil, nil, fmt.Errorf("license supplement for %s has changed", key)
	}
	added, extraPaths, err := storeEvidence(stage, identity+":supplement", supplementDirectory, []string{filename})
	return append(files, added...), append(paths, extraPaths...), err
}

func storeEvidence(stage, identity, directory string, names []string) ([]inputFile, []string, error) {
	id := sha256.Sum256([]byte(identity))
	// Evidence can include original license.go/license_test.go files. Keep
	// their names and bytes, but exclude these passive copies from Go's ./...
	// package discovery through the standard underscore-directory convention.
	prefix := "offline/licenses/_" + hex.EncodeToString(id[:])
	var files []inputFile
	var paths []string
	for _, name := range names {
		relative, err := filepath.Rel(directory, name)
		if err != nil {
			return nil, nil, err
		}
		target := prefix + "/" + filepath.ToSlash(relative)
		if err := copyInput(name, filepath.Join(stage, filepath.FromSlash(target))); err != nil {
			return nil, nil, err
		}
		files = append(files, inputFile{target, filepath.Join(stage, filepath.FromSlash(target))})
		paths = append(paths, target)
	}
	return files, paths, nil
}

type npmPackage struct {
	Name, Version string
	License       json.RawMessage
	Directory     string `json:"-"`
}

func installedNpmPackages(directory string) (map[string]npmPackage, error) {
	result := map[string]npmPackage{}
	err := filepath.WalkDir(directory, func(name string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() || entry.Name() != "package.json" {
			return nil
		}
		relative, err := filepath.Rel(directory, name)
		if err != nil {
			return err
		}
		parts := strings.Split(filepath.ToSlash(relative), "/")
		// Accept only installed package roots, including nested node_modules,
		// not arbitrary package.json test fixtures inside a published package.
		for len(parts) > 0 {
			n := 1
			if strings.HasPrefix(parts[0], "@") {
				n = 2
			}
			if len(parts) <= n {
				return nil
			}
			parts = parts[n:]
			if len(parts) == 1 && parts[0] == "package.json" {
				break
			}
			if parts[0] != "node_modules" {
				return nil
			}
			parts = parts[1:]
		}
		raw, err := os.ReadFile(name)
		if err != nil {
			return err
		}
		var pkg npmPackage
		if err := json.Unmarshal(raw, &pkg); err != nil {
			return err
		}
		if pkg.Name != "" && pkg.Version != "" {
			pkg.Directory = filepath.Dir(name)
			result[pkg.Name+"@"+pkg.Version] = pkg
		}
		return nil
	})
	return result, err
}

func goComponents(ctx context.Context, root, vendor, stage string, env []string) ([]sourcebundle.Component, []inputFile, error) {
	raw, err := command(ctx, root, env, "go", "list", "-m", "-json", "all")
	if err != nil {
		return nil, nil, err
	}
	type module struct {
		Path, Version, Dir, Sum string
		Replace                 *json.RawMessage
	}
	modules := map[string]module{}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	for {
		var mod module
		if err := decoder.Decode(&mod); err == io.EOF {
			break
		} else if err != nil {
			return nil, nil, err
		}
		modules[mod.Path+"@"+mod.Version] = mod
	}
	raw, err = os.ReadFile(filepath.Join(vendor, "modules.txt"))
	if err != nil {
		return nil, nil, err
	}
	var components []sourcebundle.Component
	var files []inputFile
	for line := range strings.SplitSeq(string(raw), "\n") {
		if !strings.HasPrefix(line, "# ") {
			continue
		}
		fields := strings.Fields(strings.TrimPrefix(line, "# "))
		if len(fields) != 2 || strings.Contains(line, "=>") {
			return nil, nil, fmt.Errorf("source bundle requires versioned, unreplaced Go modules: %s", line)
		}
		mod, found := modules[fields[0]+"@"+fields[1]]
		if !found || mod.Replace != nil || mod.Dir == "" {
			return nil, nil, fmt.Errorf("missing original module sources for %s", line)
		}
		evidence, err := licenseEvidence(mod.Dir)
		if err != nil {
			return nil, nil, err
		}
		if len(evidence) == 0 {
			return nil, nil, fmt.Errorf("go module %s@%s has no license evidence", mod.Path, mod.Version)
		}
		added, paths, err := storeEvidence(stage, "go:"+mod.Path+"@"+mod.Version, mod.Dir, evidence)
		if err != nil {
			return nil, nil, err
		}
		files = append(files, added...)
		id := sha256.Sum256([]byte("go:" + mod.Path + "@" + mod.Version))
		components = append(components, sourcebundle.Component{
			Name: mod.Path, Version: mod.Version, Ecosystem: "go", Source: "https://" + mod.Path,
			Integrity: mod.Sum, LicenseDeclared: "LicenseRef-" + hex.EncodeToString(id[:]),
			LicenseFiles: paths, Scope: "source-bundle (including build and test dependencies)",
		})
	}
	return components, files, nil
}

// Bun writes a single platform value as a string and multiple values as an array.
type bunLockSelector []string

func (selector *bunLockSelector) UnmarshalJSON(raw []byte) error {
	if len(raw) > 0 && raw[0] == '"' {
		var value string
		if err := json.Unmarshal(raw, &value); err != nil {
			return err
		}
		*selector = nil
		if value != "" {
			*selector = bunLockSelector{value}
		}
		return nil
	}
	return json.Unmarshal(raw, (*[]string)(selector))
}

func parseBunLockPackages(lockJSON []byte, platform string) (map[string]string, map[string]bunLockSelector, error) {
	var lock struct {
		Packages map[string][]json.RawMessage `json:"packages"`
	}
	if err := json.Unmarshal(lockJSON, &lock); err != nil {
		return nil, nil, err
	}
	locked := map[string]string{}
	expectedNative := map[string]bunLockSelector{}
	for _, entry := range lock.Packages {
		if len(entry) != 4 {
			return nil, nil, fmt.Errorf("unsupported Bun lockfile package")
		}
		var identity, integrity string
		if err := json.Unmarshal(entry[0], &identity); err != nil {
			return nil, nil, err
		}
		if err := json.Unmarshal(entry[3], &integrity); err != nil {
			return nil, nil, err
		}
		locked[identity] = integrity
		var metadata struct{ OS, CPU bunLockSelector }
		if err := json.Unmarshal(entry[2], &metadata); err != nil {
			return nil, nil, fmt.Errorf("decode Bun lockfile platform selectors for %s: %w", identity, err)
		}
		if slices.Contains(metadata.OS, platform) && len(metadata.CPU) > 0 {
			expectedNative[identity] = metadata.CPU
		}
	}
	return locked, expectedNative, nil
}

func frontendComponents(ctx context.Context, root, stage, cache, platform string, env []string) ([]sourcebundle.Component, []inputFile, error) {
	work := filepath.Join(stage, "frontend-"+platform)
	for _, name := range []string{"package.json", "bun.lock", "bunfig.toml"} {
		if err := copyInput(filepath.Join(root, "web", name), filepath.Join(work, name)); err != nil {
			return nil, nil, err
		}
	}
	env = withEnvironment(env, "BUN_INSTALL_CACHE_DIR", filepath.Join(cache, "bun", platform))
	env = withEnvironment(env, "BUN_RUNTIME_TRANSPILER_CACHE_PATH", filepath.Join(cache, "bun-transpiler"))
	platformArgs := []string{"--os=" + platform, "--cpu=*", "--libc=*"}
	if _, err := command(ctx, work, env, "bun", append([]string{"pm", "fetch"}, platformArgs...)...); err != nil {
		return nil, nil, err
	}
	// Installation is into a temporary staging directory, never the developer's
	// node_modules. It also makes the complete shipped dependency set inspectable.
	args := append([]string{"install", "--offline", "--frozen-lockfile", "--ignore-scripts"}, platformArgs...)
	if _, err := command(ctx, work, env, "bun", args...); err != nil {
		return nil, nil, err
	}
	packName := "offline/frontend/" + platform + ".pack"
	pack := filepath.Join(stage, filepath.FromSlash(packName))
	if err := os.MkdirAll(filepath.Dir(pack), 0755); err != nil {
		return nil, nil, err
	}
	if _, err := command(ctx, work, env, "bun", "pm", "cache", "pack", pack); err != nil {
		return nil, nil, err
	}
	// Bun itself parses its JSONC/JSON5 lock format; the bootstrap Go tool does
	// not need jsonc-parser or an npm installation to understand package IDs.
	lockJSON, err := command(ctx, work, env, "bun", "--no-install", "-e",
		`console.log(JSON.stringify(Bun.JSON5.parse(await Bun.file("bun.lock").text())))`)
	if err != nil {
		return nil, nil, err
	}
	locked, expectedNative, err := parseBunLockPackages(lockJSON, platform)
	if err != nil {
		return nil, nil, err
	}
	var files = []inputFile{{packName, pack}}
	var components []sourcebundle.Component
	seen := map[string]bool{}
	installed, err := installedNpmPackages(filepath.Join(work, "node_modules"))
	if err != nil {
		return nil, nil, err
	}
	keys := make([]string, 0, len(installed))
	for key := range installed {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	for _, key := range keys {
		pkg := installed[key]
		integrity, lockedPackage := locked[key]
		if !lockedPackage {
			return nil, nil, fmt.Errorf("installed npm package %s is absent from the lockfile", key)
		}
		identity := "npm:" + platform + ":" + key
		seen[identity] = true
		var license string
		if err := json.Unmarshal(pkg.License, &license); err != nil || license == "" {
			return nil, nil, fmt.Errorf("npm package %s has no reviewed license expression", key)
		}
		added, paths, err := npmLicenseEvidence(root, stage, identity, pkg.Directory, pkg.Name, pkg.Version, license)
		if err != nil {
			return nil, nil, err
		}
		files = append(files, added...)
		components = append(components, sourcebundle.Component{
			Name: pkg.Name, Version: pkg.Version, Ecosystem: "npm",
			Source: "https://registry.npmjs.org/" + pkg.Name, Integrity: integrity, LicenseDeclared: license,
			LicenseFiles: paths, Scope: "source-bundle/" + platform + " (including build and test dependencies)",
		})
	}
	nativeKeys := make([]string, 0, len(expectedNative))
	for key := range expectedNative {
		nativeKeys = append(nativeKeys, key)
	}
	slices.Sort(nativeKeys)
	for _, key := range nativeKeys {
		identity := "npm:" + platform + ":" + key
		if seen[identity] {
			continue
		}
		if cpus := expectedNative[key]; slices.Contains(cpus, "x64") || slices.Contains(cpus, "arm64") {
			return nil, nil, fmt.Errorf("required native Bun host package %s is missing from the prepared install", key)
		}
		fmt.Fprintf(os.Stderr, "Retaining locked native variant omitted by Bun's CPU selector: %s\n", key)
		archive, err := acquireNpmArchive(ctx, cache, key, locked[key])
		if err != nil {
			return nil, nil, err
		}
		id := sha256.Sum256([]byte(identity))
		directory := filepath.Join(stage, "extra-npm", hex.EncodeToString(id[:]))
		if err := unpackNpmArchive(archive, directory); err != nil {
			return nil, nil, err
		}
		var pkg struct{ Name, Version, License string }
		raw, err := os.ReadFile(filepath.Join(directory, "package.json"))
		if err != nil {
			return nil, nil, err
		}
		if err := json.Unmarshal(raw, &pkg); err != nil {
			return nil, nil, err
		}
		if pkg.Name+"@"+pkg.Version != key || pkg.License == "" {
			return nil, nil, fmt.Errorf("native npm archive metadata differs from lock: %s", key)
		}
		added, paths, err := npmLicenseEvidence(root, stage, identity, directory, pkg.Name, pkg.Version, pkg.License)
		if err != nil {
			return nil, nil, err
		}
		files = append(files, added...)
		files = append(files, inputFile{"offline/frontend/" + platform + "-extra/" + hex.EncodeToString(id[:]) + ".tgz", archive})
		components = append(components, sourcebundle.Component{
			Name: pkg.Name, Version: pkg.Version, Ecosystem: "npm",
			Source: "https://registry.npmjs.org/" + pkg.Name, Integrity: locked[key],
			LicenseDeclared: pkg.License, LicenseFiles: paths,
			Scope: "source-bundle/" + platform + " (original native archive not selected by Bun's CPU wildcard)",
		})
	}
	// Verify the exported pack itself, not just the online acquisition cache.
	// This also catches silently omitted optional packages: the fresh restored
	// install must have exactly the original frozen package identities.
	check := filepath.Join(stage, "pack-check-"+platform)
	checkCache := filepath.Join(stage, "pack-check-cache-"+platform)
	for _, name := range []string{"package.json", "bun.lock", "bunfig.toml"} {
		if err := copyInput(filepath.Join(work, name), filepath.Join(check, name)); err != nil {
			return nil, nil, err
		}
	}
	checkEnv := withEnvironment(env, "BUN_INSTALL_CACHE_DIR", checkCache)
	if _, err := command(ctx, check, checkEnv, "bun", "pm", "cache", "unpack", pack); err != nil {
		return nil, nil, err
	}
	if _, err := command(ctx, check, checkEnv, "bun", args...); err != nil {
		return nil, nil, err
	}
	restored, err := installedNpmPackages(filepath.Join(check, "node_modules"))
	if err != nil {
		return nil, nil, err
	}
	if len(installed) != len(restored) {
		return nil, nil, fmt.Errorf("bun pack for %s does not restore the complete frozen dependency graph", platform)
	}
	for _, key := range keys {
		if _, found := restored[key]; !found {
			return nil, nil, fmt.Errorf("bun pack for %s omitted %s", platform, key)
		}
	}
	_ = os.RemoveAll(check)
	_ = os.RemoveAll(checkCache)
	return components, files, nil
}

func writeSourceSBOM(stage, revision, version string, epoch int64, components []sourcebundle.Component, files []inputFile) (inputFile, error) {
	var packages []map[string]any
	var relationships []map[string]string
	var extracted []map[string]any
	for i, component := range components {
		id := fmt.Sprintf("SPDXRef-Component-%d", i+1)
		packages = append(packages, map[string]any{
			"SPDXID": id, "name": component.Name, "versionInfo": component.Version,
			"downloadLocation": component.Source, "filesAnalyzed": false,
			"licenseDeclared": component.LicenseDeclared, "licenseConcluded": "NOASSERTION",
			"copyrightText": "NOASSERTION",
			"sourceInfo":    component.Scope + "; original license evidence: " + strings.Join(component.LicenseFiles, ", "),
		})
		relationships = append(relationships, map[string]string{
			"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES", "relatedSpdxElement": id,
		})
		if strings.HasPrefix(component.LicenseDeclared, "LicenseRef-") {
			var text strings.Builder
			for _, name := range component.LicenseFiles {
				for _, file := range files {
					if file.name == name {
						raw, err := os.ReadFile(file.source)
						if err != nil {
							return inputFile{}, err
						}
						fmt.Fprintf(&text, "%s\n%s\n", name, raw)
						break
					}
				}
			}
			extracted = append(extracted, map[string]any{
				"licenseId": component.LicenseDeclared, "name": component.Name + " original license evidence",
				"extractedText": text.String(),
				"comment":       "Original upstream evidence, not an inferred SPDX classification or product-policy approval.",
			})
		}
	}
	filename := "offline/source-bundle.spdx.json"
	value := map[string]any{
		"spdxVersion": "SPDX-2.3", "dataLicense": "CC0-1.0", "SPDXID": "SPDXRef-DOCUMENT",
		"name":         "Bifroest " + version + " source bundle",
		"creationInfo": map[string]any{"created": time.Unix(epoch, 0).UTC().Format(time.RFC3339), "creators": []string{"Tool: bifroest-source-bundle"}},
		"packages":     packages, "relationships": relationships, "hasExtractedLicensingInfos": extracted,
	}
	// Namespace the exact inventory, not merely a commit/time pair: dirty
	// snapshots or different version labels must not identify different SPDX
	// documents with the same URI.
	canonical, err := json.Marshal(value)
	if err != nil {
		return inputFile{}, err
	}
	digest := sha256.Sum256(canonical)
	value["documentNamespace"] = "https://bifroest.engity.org/source-bundle/" + revision + "/" + hex.EncodeToString(digest[:])
	target := filepath.Join(stage, filepath.FromSlash(filename))
	if err := writeJSON(target, value); err != nil {
		return inputFile{}, err
	}
	return inputFile{filename, target}, nil
}
