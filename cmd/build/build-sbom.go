package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	gos "os"
	osexec "os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	log "github.com/echocat/slf4g"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/layout"
	"github.com/google/uuid"

	"github.com/engity-com/bifroest"
	bib "github.com/engity-com/bifroest/internal/build"
	linuxpackage "github.com/engity-com/bifroest/internal/build/linux"
	macpackage "github.com/engity-com/bifroest/internal/build/macos"
	windowspackage "github.com/engity-com/bifroest/internal/build/windows"
	"github.com/engity-com/bifroest/pkg/common"
)

const syftConfigurationFile = ".syft.yaml"

var syftVersion = bifroest.ToolVersion("syft")

func newBuildSbom(b *build) *buildSbom {
	return &buildSbom{build: b}
}

type buildSbom struct {
	*build
}

type buildArtifactSbom struct {
	format           string
	subjectType      buildArtifactType
	subjectName      string
	subjectMediaType string
	subjectPlatform  string
	subjectDigest    string
}

func (this *buildSbom) create(ctx context.Context, artifacts buildArtifacts) (buildArtifacts, error) {
	if this.local {
		if _, err := verifiedGoTool("syft", "github.com/anchore/syft", "v"+syftVersion); err != nil {
			log.With("stage", buildStageSbom).WithError(err).Warn("SBOM generation skipped: pinned Syft unavailable")
			return artifacts, nil
		}
	}
	sources := slices.Collect(artifacts.filter(func(artifact *buildArtifact) bool {
		_, native := nativeLinuxPackage(artifact.t)
		return artifact.t == buildArtifactTypeArchive || artifact.t == buildArtifactTypeImage || artifact.t == buildArtifactTypeMSI || artifact.t == buildArtifactTypePKG || native
	}))
	created, err := createBuildArtifactsInParallel(ctx, sources, this.createForArtifact)
	if err != nil {
		return nil, err
	}
	return append(artifacts, created...), nil
}

func (this *buildSbom) createForArtifact(ctx context.Context, source *buildArtifact) (_ buildArtifacts, rErr error) {
	if source.t == buildArtifactTypePKG && this.reuseCIPackages() {
		if err := verifyPKGHandoff(source); err != nil {
			return nil, err
		}
		digest, err := sha256File(source.filepath)
		if err != nil {
			return nil, err
		}
		var result buildArtifacts
		for _, format := range []struct{ name, suffix string }{{"spdx-2.3", ".spdx.json"}, {"cyclonedx-1.6", ".cdx.json"}} {
			a, err := this.newBuildFileArtifact(ctx, source.Platform, buildArtifactTypeSbom, source.name()+format.suffix)
			if err != nil {
				return nil, err
			}
			a.sbom = &buildArtifactSbom{format: format.name, subjectType: source.t, subjectName: source.name(), subjectMediaType: source.mediaType(), subjectDigest: digest}
			result = append(result, a)
		}
		return result, nil
	}
	if source.thirdPartyLicenseInventory == nil {
		return nil, fmt.Errorf("SBOM source %v has no third-party license inventory", source)
	}
	sourceReference, sourceName, subjectDigest, cleanup, err := this.sourceFor(ctx, source)
	if err != nil {
		if this.local && (errors.Is(err, windowspackage.ErrUnavailable) || errors.Is(err, macpackage.ErrUnavailable)) {
			log.With("artifact", source).With("stage", buildStageSbom).WithError(err).Warn("SBOM generation skipped")
			return nil, nil
		}
		return nil, err
	}
	defer common.KeepError(&rErr, cleanup)
	subjectMediaType := source.mediaType()
	subjectPlatform := ""
	if source.t == buildArtifactTypeImage {
		mediaType, err := source.ociImage.MediaType()
		if err != nil {
			return nil, fmt.Errorf("cannot identify media type of SBOM source %v: %w", source, err)
		}
		subjectMediaType = string(mediaType)
		config, err := source.ociImage.ConfigFile()
		if err != nil {
			return nil, fmt.Errorf("cannot identify platform of SBOM source %v: %w", source, err)
		}
		subjectPlatform = config.OS + "/" + config.Architecture
		if config.Variant != "" {
			subjectPlatform += "/" + config.Variant
		}
	}

	outputs := []struct {
		format string
		name   string
		suffix string
	}{
		{format: "spdx-json@2.3", name: "spdx-2.3", suffix: ".spdx.json"},
		{format: "cyclonedx-json@1.6", name: "cyclonedx-1.6", suffix: ".cdx.json"},
	}
	result := make(buildArtifacts, 0, len(outputs))
	args := []string{
		"scan",
		"--config", syftConfigurationFile,
		"--source-name", sourceName,
		"--source-version", source.version.String(),
	}
	if source.t == buildArtifactTypeImage {
		args = append(args, "--platform", source.Os.String()+"/"+source.Arch.Oci())
	}
	args = append(args, sourceReference)
	for _, output := range outputs {
		artifact, err := this.newBuildFileArtifact(ctx, source.Platform, buildArtifactTypeSbom, sourceName+output.suffix)
		if err != nil {
			return nil, err
		}
		artifact.sbom = &buildArtifactSbom{
			format:           output.name,
			subjectType:      source.t,
			subjectName:      sourceName,
			subjectMediaType: subjectMediaType,
			subjectPlatform:  subjectPlatform,
			subjectDigest:    subjectDigest,
		}
		result = append(result, artifact)
		args = append(args, "-o", output.format+"="+artifact.filepath)
	}

	l := log.With("artifact", source).With("stage", buildStageSbom)
	start := time.Now()
	l.Debug("building SBOMs...")
	executable, err := verifiedGoTool("syft", "github.com/anchore/syft", "v"+syftVersion)
	if err != nil {
		return nil, err
	}
	cmd := osexec.CommandContext(ctx, executable, args...)
	cmd.Env = append(gos.Environ(), "SYFT_CHECK_FOR_APP_UPDATE=false")
	cmd.Stdout = gos.Stdout
	cmd.Stderr = gos.Stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("cannot create SBOMs for %v: %w", source, err)
	}
	for _, artifact := range result {
		if err := normalizeSbom(artifact.filepath, *source.Platform, source.t, sourceName, subjectDigest, source.time, source.thirdPartyLicenseInventory); err != nil {
			return nil, err
		}
	}
	l.With("duration", time.Since(start).Truncate(time.Millisecond)).Info("SBOMs built")
	if source.t == buildArtifactTypePKG {
		if err := savePKGHandoff(source); err != nil {
			return nil, err
		}
	}
	return result, nil
}

func (this *buildSbom) sourceFor(ctx context.Context, artifact *buildArtifact) (reference, name, digest string, cleanup func() error, rErr error) {
	cleanup = func() error { return nil }
	if _, native := nativeLinuxPackage(artifact.t); native {
		digest, err := sha256File(artifact.filepath)
		if err != nil {
			return "", "", "", cleanup, err
		}
		work, err := gos.MkdirTemp("", "bifroest-sbom-linux-")
		if err != nil {
			return "", "", "", cleanup, err
		}
		cleanup = func() error { return gos.RemoveAll(work) }
		sevenzip := "7zz"
		if runtime.GOOS == "windows" {
			sevenzip = "7z"
		}
		payload := filepath.Join(work, "payload")
		if err := linuxpackage.Extract(ctx, sevenzip, artifact.filepath, payload); err != nil {
			_ = cleanup()
			return "", "", "", func() error { return nil }, err
		}
		if err := linuxpackage.ValidateELF(filepath.Join(payload, linuxpackage.BinaryPath), artifact.Arch.String(), artifact.Edition.String()); err != nil {
			_ = cleanup()
			return "", "", "", func() error { return nil }, err
		}
		return "dir:" + payload, artifact.name(), digest, cleanup, nil
	}
	if artifact.t == buildArtifactTypePKG {
		digest, err := sha256File(artifact.filepath)
		if err != nil {
			return "", "", "", cleanup, err
		}
		directory, err := gos.MkdirTemp("", "bifroest-sbom-pkg-")
		if err != nil {
			return "", "", "", cleanup, err
		}
		cleanup = func() error { return gos.RemoveAll(directory) }
		expanded := filepath.Join(directory, "expanded")
		if err := macpackage.Extract(ctx, artifact.filepath, expanded); err != nil {
			_ = cleanup()
			return "", "", "", func() error { return nil }, err
		}
		binary := filepath.Join(expanded, "core.pkg", "Payload", filepath.FromSlash(macpackage.BinaryPath))
		if err := validateDarwinMachO(&buildArtifact{Platform: artifact.Platform, filepath: binary}); err != nil {
			_ = cleanup()
			return "", "", "", func() error { return nil }, fmt.Errorf("PKG has no matching Mach-O payload: %w", err)
		}
		// Include payload, installer scripts and distribution metadata in the scan.
		return "dir:" + expanded, artifact.name(), digest, cleanup, nil
	}
	if artifact.t == buildArtifactTypeMSI {
		digest, err := sha256File(artifact.filepath)
		if err != nil {
			return "", "", "", cleanup, err
		}
		directory, err := gos.MkdirTemp("", "bifroest-sbom-msi-*")
		if err != nil {
			return "", "", "", cleanup, err
		}
		cleanup = func() error { return gos.RemoveAll(directory) }
		payload := filepath.Join(directory, "payload")
		if err := gos.Mkdir(payload, 0700); err != nil {
			_ = cleanup()
			return "", "", "", func() error { return nil }, err
		}
		err = windowspackage.Extract(ctx, artifact.filepath, payload)
		if err != nil {
			_ = cleanup()
			return "", "", "", func() error { return nil }, fmt.Errorf("cannot extract MSI payload: %w", err)
		}
		if err := validateWindowsPE(&buildArtifact{Platform: artifact.Platform, filepath: filepath.Join(payload, "BifroestExe")}); err != nil {
			_ = cleanup()
			return "", "", "", func() error { return nil }, fmt.Errorf("MSI payload has no matching Windows executable: %w", err)
		}
		return "dir:" + payload, artifact.name(), digest, cleanup, nil
	}
	if artifact.t == buildArtifactTypeArchive {
		digest, rErr = sha256File(artifact.filepath)
		return artifact.filepath, artifact.name(), digest, cleanup, rErr
	}
	if artifact.t != buildArtifactTypeImage || artifact.ociImage == nil {
		return "", "", "", cleanup, fmt.Errorf("cannot create SBOM source for %v", artifact)
	}
	directory, err := gos.MkdirTemp("", "bifroest-sbom-image-*")
	if err != nil {
		return "", "", "", cleanup, err
	}
	success := false
	defer func() {
		if !success {
			_ = gos.RemoveAll(directory)
		}
	}()
	cleanup = func() error { return gos.RemoveAll(directory) }
	layoutPath, err := layout.Write(directory, empty.Index)
	if err != nil {
		return "", "", "", cleanup, err
	}
	configuration, err := artifact.ociImage.ConfigFile()
	if err != nil {
		return "", "", "", cleanup, err
	}
	if err := layoutPath.AppendImage(artifact.ociImage, layout.WithPlatform(*configuration.Platform())); err != nil {
		return "", "", "", cleanup, err
	}
	hash, err := artifact.ociImage.Digest()
	if err != nil {
		return "", "", "", cleanup, err
	}
	name = artifact.Platform.FilenamePrefix(this.prefix + "-image")
	success = true
	return "oci-dir:" + directory, name, hash.String(), cleanup, nil
}

func sha256File(filename string) (string, error) {
	file, err := gos.Open(filename)
	if err != nil {
		return "", err
	}
	defer file.Close()
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return "", err
	}
	return "sha256:" + hex.EncodeToString(hash.Sum(nil)), nil
}

func normalizeSbom(filename string, platform bib.Platform, artifactType buildArtifactType, subjectName, subjectDigest string, timestamp time.Time, licenseInventory ...*thirdPartyLicenseInventory) error {
	raw, err := gos.ReadFile(filename)
	if err != nil {
		return fmt.Errorf("cannot read generated SBOM %q: %w", filename, err)
	}
	var document map[string]any
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if err := decoder.Decode(&document); err != nil {
		return fmt.Errorf("cannot parse generated SBOM %q: %w", filename, err)
	}
	format := ""
	formattedTime := timestamp.UTC().Format(time.RFC3339)
	if strings.HasSuffix(filename, ".spdx.json") {
		format = "spdx-json@2.3"
		creationInfo, ok := document["creationInfo"].(map[string]any)
		if !ok {
			return fmt.Errorf("generated SPDX SBOM %q has no creationInfo", filename)
		}
		creationInfo["created"] = formattedTime
		packages, ok := document["packages"].([]any)
		if !ok {
			return fmt.Errorf("generated SPDX SBOM %q has no packages", filename)
		}
		rootFound := false
		for _, rawPackage := range packages {
			pkg, ok := rawPackage.(map[string]any)
			if !ok || pkg["name"] != subjectName {
				continue
			}
			rootFound = true
			if _, native := nativeLinuxPackage(artifactType); artifactType == buildArtifactTypeMSI || artifactType == buildArtifactTypePKG || native {
				pkg["primaryPackagePurpose"] = "FILE"
				pkg["checksums"] = []map[string]string{{
					"algorithm": "SHA256", "checksumValue": strings.TrimPrefix(subjectDigest, "sha256:"),
				}}
			}
			references, _ := pkg["externalRefs"].([]any)
			platformReference := platform.Os.String() + "/" + platform.Arch.Oci()
			platformReferenceExists := false
			for _, rawReference := range references {
				reference, ok := rawReference.(map[string]any)
				if ok && reference["referenceType"] == "bifroest-platform" && reference["referenceLocator"] == platformReference {
					platformReferenceExists = true
				}
			}
			if !platformReferenceExists {
				references = append(references, map[string]any{
					"referenceCategory": "OTHER",
					"referenceType":     "bifroest-platform",
					"referenceLocator":  platformReference,
				})
			}
			if artifactType == buildArtifactTypeImage {
				purlUpdated := false
				for _, rawReference := range references {
					reference, ok := rawReference.(map[string]any)
					if !ok || reference["referenceType"] != "purl" {
						continue
					}
					locator, _ := reference["referenceLocator"].(string)
					if strings.HasPrefix(locator, "pkg:oci/") {
						reference["referenceLocator"] = "pkg:oci/" + url.PathEscape(subjectName) + "@" + subjectDigest + "?arch=" + url.QueryEscape(platform.Arch.Oci())
						purlUpdated = true
					}
				}
				if !purlUpdated {
					return fmt.Errorf("generated SPDX image SBOM %q has no root OCI purl", filename)
				}
			}
			pkg["externalRefs"] = references
			break
		}
		if !rootFound {
			return fmt.Errorf("generated SPDX SBOM %q has no root package %q", filename, subjectName)
		}
	} else if strings.HasSuffix(filename, ".cdx.json") {
		format = "cyclonedx-json@1.6"
		metadata, ok := document["metadata"].(map[string]any)
		if !ok {
			return fmt.Errorf("generated CycloneDX SBOM %q has no metadata", filename)
		}
		metadata["timestamp"] = formattedTime
		component, ok := metadata["component"].(map[string]any)
		if !ok {
			return fmt.Errorf("generated CycloneDX SBOM %q has no metadata component", filename)
		}
		if _, native := nativeLinuxPackage(artifactType); artifactType == buildArtifactTypeMSI || artifactType == buildArtifactTypePKG || native {
			component["type"] = "file"
		}
		oldRef, _ := component["bom-ref"].(string)
		newRef := "urn:bifroest:artifact:" + strings.TrimPrefix(subjectDigest, "sha256:")
		component["bom-ref"] = newRef
		if oldRef != "" && oldRef != newRef {
			dependencies, _ := document["dependencies"].([]any)
			for _, rawDependency := range dependencies {
				dependency, ok := rawDependency.(map[string]any)
				if !ok {
					continue
				}
				if dependency["ref"] == oldRef {
					dependency["ref"] = newRef
				}
				dependsOn, _ := dependency["dependsOn"].([]any)
				for index, ref := range dependsOn {
					if ref == oldRef {
						dependsOn[index] = newRef
					}
				}
			}
		}
		component["hashes"] = []map[string]string{{
			"alg":     "SHA-256",
			"content": strings.TrimPrefix(subjectDigest, "sha256:"),
		}}
		component["properties"] = []map[string]string{
			{"name": "bifroest:target:architecture", "value": platform.Arch.Oci()},
			{"name": "bifroest:target:os", "value": platform.Os.String()},
		}
	} else {
		return fmt.Errorf("cannot normalize unknown SBOM format %q", filename)
	}
	if len(licenseInventory) > 0 && licenseInventory[0] != nil {
		if err := enrichSbomLicenses(document, format, subjectName, licenseInventory[0]); err != nil {
			return fmt.Errorf("cannot enrich generated SBOM %q with licenses: %w", filename, err)
		}
	}
	identity := fmt.Sprintf("%s|%s|%s|%s", artifactType, subjectName, subjectDigest, format)
	if format == "spdx-json@2.3" {
		hash := sha256.Sum256([]byte(identity))
		document["documentNamespace"] = "https://github.com/engity-com/bifroest/sbom/" + hex.EncodeToString(hash[:])
	} else {
		document["serialNumber"] = uuid.NewSHA1(uuid.NameSpaceURL, []byte(identity)).URN()
	}
	normalized, err := json.MarshalIndent(document, "", "  ")
	if err != nil {
		return fmt.Errorf("cannot encode normalized SBOM %q: %w", filename, err)
	}
	normalized = append(normalized, '\n')
	if err := gos.WriteFile(filename, normalized, 0644); err != nil {
		return fmt.Errorf("cannot write normalized SBOM %q: %w", filename, err)
	}
	return nil
}
