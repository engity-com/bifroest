package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	bib "github.com/engity-com/bifroest/internal/build"
	"github.com/engity-com/bifroest/pkg/sys"
)

func TestLinuxPackagesBindEachFormatToItsOwnFinalSBOMs(t *testing.T) {
	b, bc := testReleaseManifestBuild(t)
	p := &bib.Platform{Os: sys.OsLinux, Arch: sys.ArchAmd64, Edition: sys.EditionGeneric}
	var artifacts buildArtifacts
	for _, entry := range linuxPackageFormats {
		kind := entry.kind
		name := p.FilenamePrefix(b.prefix) + linuxPackageExtension(entry.format)
		pkg := testReleaseManifestFile(t, bc, p, kind, name, "final "+kind.String()+" bytes", nil)
		digest, err := sha256File(pkg.filepath)
		require.NoError(t, err)
		artifacts = append(artifacts, pkg)
		for _, format := range []struct{ name, suffix string }{{"spdx-2.3", ".spdx.json"}, {"cyclonedx-1.6", ".cdx.json"}} {
			artifacts = append(artifacts, testReleaseManifestFile(t, bc, p, buildArtifactTypeSbom,
				name+format.suffix, "fixture SBOM", &buildArtifactSbom{format: format.name, subjectType: kind,
					subjectName: name, subjectMediaType: pkg.mediaType(), subjectDigest: digest}))
		}
	}
	created, err := b.releaseManifest.create(t.Context(), artifacts, false)
	require.NoError(t, err)
	raw, err := os.ReadFile(created[len(created)-1].filepath)
	require.NoError(t, err)
	var manifest releaseManifest
	require.NoError(t, json.Unmarshal(raw, &manifest))
	require.Len(t, manifest.Variants, 1)
	variant := manifest.Variants[0]
	require.Equal(t, "bifroest-linux-amd64-generic.deb", variant.Deb)
	require.Equal(t, "bifroest-linux-amd64-generic.rpm", variant.RPM)
	require.Equal(t, "bifroest-linux-amd64-generic.pkg.tar.zst", variant.ArchLinux)
	require.Equal(t, "bifroest-linux-amd64-generic.apk", variant.APK)
	require.Equal(t, variant.Deb+".spdx.json", variant.Sboms.Deb.Spdx)
	require.Equal(t, variant.RPM+".cdx.json", variant.Sboms.RPM.CycloneDx)
	require.Equal(t, variant.ArchLinux+".spdx.json", variant.Sboms.ArchLinux.Spdx)
	require.Equal(t, variant.APK+".cdx.json", variant.Sboms.APK.CycloneDx)
	require.Equal(t, []string{variant.Deb, variant.RPM, variant.ArchLinux, variant.APK}, releaseDescriptionPackageNames(variant))
	artifacts[1].sbom.subjectName = variant.RPM
	_, err = b.releaseManifest.create(t.Context(), artifacts, false)
	require.Error(t, err)
}

func TestLinuxPackageSBOMsIdentifyFinalPackageBytes(t *testing.T) {
	digest := strings.Repeat("a", 64)
	for _, entry := range linuxPackageFormats {
		for _, suffix := range []string{".spdx.json", ".cdx.json"} {
			name := "fixture" + linuxPackageExtension(entry.format)
			filename := filepath.Join(t.TempDir(), name+suffix)
			raw := `{"creationInfo":{},"packages":[{"name":"` + name + `"}]}`
			if suffix == ".cdx.json" {
				raw = `{"metadata":{"component":{"type":"application","name":"` + name + `"}}}`
			}
			require.NoError(t, os.WriteFile(filename, []byte(raw), 0644))
			require.NoError(t, normalizeSbom(filename, testSbomPlatform, entry.kind, name, "sha256:"+digest, time.Unix(1234567890, 0)))
			rawBytes, err := os.ReadFile(filename)
			require.NoError(t, err)
			var document map[string]any
			require.NoError(t, json.Unmarshal(rawBytes, &document))
			if suffix == ".spdx.json" {
				root := document["packages"].([]any)[0].(map[string]any)
				require.Equal(t, "FILE", root["primaryPackagePurpose"])
				require.Equal(t, digest, root["checksums"].([]any)[0].(map[string]any)["checksumValue"])
			} else {
				root := document["metadata"].(map[string]any)["component"].(map[string]any)
				require.Equal(t, "file", root["type"])
				require.Equal(t, digest, root["hashes"].([]any)[0].(map[string]any)["content"])
			}
		}
	}
}

func TestLinuxPackageStagesAreRequiredInPreparedHandoff(t *testing.T) {
	b, _ := testReleaseManifestBuild(t)
	b.oses, b.archs, b.editions = sys.Oses{sys.OsLinux}, sys.Archs{sys.ArchAmd64}, sys.Editions{sys.EditionGeneric}
	for _, entry := range linuxPackageFormats {
		err := b.validatePreparedPackageArtifacts(preparedPackages{Stages: buildStages{entry.stage}})
		require.ErrorContains(t, err, "missing or invalid prepared Linux package")
	}
}

func TestLinuxPackagePlatformsAndMediaTypes(t *testing.T) {
	for _, arch := range []sys.Arch{sys.Arch386, sys.ArchAmd64, sys.ArchArmV6, sys.ArchArmV7, sys.ArchArm64, sys.ArchRiscV64} {
		p := &bib.Platform{Os: sys.OsLinux, Arch: arch, Edition: sys.EditionGeneric}
		require.True(t, supportsLinuxPackage(p))
		p.Testing = true
		require.False(t, supportsLinuxPackage(p))
	}
	p := &bib.Platform{Os: sys.OsLinux, Arch: sys.ArchAmd64, Edition: sys.EditionExtended}
	require.True(t, supportsLinuxPackageFormat(p, "archlinux"))
	require.False(t, supportsLinuxPackageFormat(p, "apk"))
	b, bc := testReleaseManifestBuild(t)
	apk := testReleaseManifestFile(t, bc, p, buildArtifactTypeAPK, "bifroest-linux-amd64-extended.apk", "must never publish", nil)
	_, err := b.releaseManifest.create(t.Context(), buildArtifacts{apk}, false)
	require.Error(t, err)
	err = b.validatePreparedPackageArtifacts(preparedPackages{Artifacts: []preparedPackageArtifact{
		{Type: buildArtifactTypeAPK, Platform: preparedPackagePlatform(*p), Filename: apk.name()},
	}})
	require.Error(t, err)
	for _, entry := range []struct {
		kind  buildArtifactType
		media string
	}{
		{buildArtifactTypeDEB, "application/vnd.debian.binary-package"},
		{buildArtifactTypeRPM, "application/x-rpm"},
		{buildArtifactTypeArchLinux, "application/tar+zstd"},
		{buildArtifactTypeAPK, "application/vnd.alpine.apk"},
	} {
		require.True(t, entry.kind.canBePublished())
		require.Equal(t, entry.media, (&buildArtifact{t: entry.kind}).mediaType())
	}
}

func TestLinuxPackageLifecycleCIUsesSnapshotAndGatesPublication(t *testing.T) {
	job := readGoJobsWorkflow(t)["test-linux-packages"]
	var needs []string
	require.NoError(t, job.Needs.Decode(&needs))
	require.Equal(t, []string{"source-bundle"}, needs)
	require.Equal(t, map[string]string{"contents": "read"}, job.Permissions)
	require.Empty(t, job.If)
	require.False(t, job.ContinueOnError)
	testStep := job.Steps[goJobsStepContaining(t, job, "mise run test:packages:linux:lifecycle")]
	require.Empty(t, testStep.If)
	require.False(t, testStep.ContinueOnError)
	for _, step := range job.Steps {
		require.NotContains(t, step.Uses, "actions/checkout")
		require.NotContains(t, step.Run, "build:web")
		require.NotContains(t, step.Run, "build:go:binary")
	}
}
