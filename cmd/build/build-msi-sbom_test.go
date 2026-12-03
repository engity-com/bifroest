// SPDX-License-Identifier: Apache-2.0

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

func testMSISbomArtifacts(t *testing.T) (*build, buildArtifacts) {
	t.Helper()
	b, bc := testReleaseManifestBuild(t)
	p := &bib.Platform{Os: sys.OsWindows, Arch: sys.ArchAmd64, Edition: sys.EditionGeneric}
	msi := testReleaseManifestFile(t, bc, p, buildArtifactTypeMSI, "bifroest-windows-amd64-generic.msi", "final signed MSI", nil)
	digest, err := sha256File(msi.filepath)
	require.NoError(t, err)
	artifacts := buildArtifacts{msi}
	for _, format := range []struct{ name, suffix string }{{"spdx-2.3", ".spdx.json"}, {"cyclonedx-1.6", ".cdx.json"}} {
		artifacts = append(artifacts, testReleaseManifestFile(t, bc, p, buildArtifactTypeSbom, msi.name()+format.suffix, format.name, &buildArtifactSbom{
			format: format.name, subjectType: buildArtifactTypeMSI, subjectName: msi.name(),
			subjectMediaType: msi.mediaType(), subjectDigest: digest,
		}))
	}
	return b, artifacts
}

func TestMSISbomStageIncludesInstallerArtifacts(t *testing.T) {
	b, artifacts := testMSISbomArtifacts(t)
	// No inventory must fail before extraction/scanning, rather than silently
	// dropping MSI sources from the normal SBOM stage.
	result, err := b.sbom.create(t.Context(), artifacts[:1])
	require.ErrorContains(t, err, "has no third-party license inventory")
	require.Nil(t, result)
}

func TestMSISbomsHaveTheirOwnManifestSubjectAndFinalDigest(t *testing.T) {
	b, artifacts := testMSISbomArtifacts(t)
	created, err := b.releaseManifest.create(t.Context(), artifacts, false)
	require.NoError(t, err)
	raw, err := os.ReadFile(created[len(created)-1].filepath)
	require.NoError(t, err)
	var manifest releaseManifest
	require.NoError(t, json.Unmarshal(raw, &manifest))
	require.Len(t, manifest.Assets, 3)
	variant := manifest.Variants[0]
	require.Equal(t, artifacts[0].name(), variant.Installer)
	require.Equal(t, artifacts[1].name(), variant.Sboms.Installer.Spdx)
	require.Equal(t, artifacts[2].name(), variant.Sboms.Installer.CycloneDx)
	require.Nil(t, variant.Sboms.Archive)
	require.NoError(t, os.WriteFile(artifacts[0].filepath, []byte("different signature"), 0600))
	_, err = b.releaseManifest.create(t.Context(), artifacts, false)
	require.ErrorContains(t, err, "installer digest and SBOM subject digest differ")
}

func TestMSISbomsAreRequiredForPreparedPackages(t *testing.T) {
	b, artifacts := testMSISbomArtifacts(t)
	b.oses, b.archs, b.editions = sys.Oses{sys.OsWindows}, sys.Archs{sys.ArchAmd64}, sys.Editions{sys.EditionGeneric}
	plan := preparedPackages{Stages: buildStages{buildStageMSI, buildStageSbom}}
	for _, artifact := range artifacts {
		plan.Artifacts = append(plan.Artifacts, preparedPackageArtifact{
			Type: artifact.t, Platform: preparedPackagePlatform(*artifact.Platform), Filename: artifact.name(),
		})
	}
	require.NoError(t, b.validatePreparedPackageArtifacts(plan))
	for _, index := range []int{1, 2} {
		missing := plan
		missing.Artifacts = append(append([]preparedPackageArtifact{}, plan.Artifacts[:index]...), plan.Artifacts[index+1:]...)
		require.ErrorContains(t, b.validatePreparedPackageArtifacts(missing), "prepared MSI SBOM")
	}
}

func TestMSIReleaseRequiresSbomsEvenWhenBothFormatsAreMissing(t *testing.T) {
	b, artifacts := testMSISbomArtifacts(t)
	msi := artifacts[0]
	archive := testReleaseManifestFile(t, msi.buildContext, msi.Platform, buildArtifactTypeArchive, "bifroest-windows-amd64-generic.zip", "archive", nil)
	digest, err := sha256File(archive.filepath)
	require.NoError(t, err)
	notice := testReleaseManifestFile(t, msi.buildContext, msi.Platform, buildArtifactTypeNotice, "notice.txt", "notice", nil)
	artifacts = buildArtifacts{msi, archive, notice}
	for _, format := range []struct{ name, suffix string }{{"spdx-2.3", ".spdx.json"}, {"cyclonedx-1.6", ".cdx.json"}} {
		artifacts = append(artifacts, testReleaseManifestFile(t, msi.buildContext, msi.Platform, buildArtifactTypeSbom, archive.name()+format.suffix, format.name, &buildArtifactSbom{
			format: format.name, subjectType: buildArtifactTypeArchive, subjectName: archive.name(),
			subjectMediaType: archive.mediaType(), subjectDigest: digest,
		}))
	}
	_, err = b.releaseManifest.create(t.Context(), artifacts, true)
	require.ErrorContains(t, err, "installer for windows/amd64/generic has incomplete SBOM formats")
}

func TestMSISbomsRejectIncompleteAndMismatchedSubjects(t *testing.T) {
	for _, test := range []struct {
		name     string
		change   func(buildArtifacts) buildArtifacts
		expected string
	}{
		{"missing format", func(a buildArtifacts) buildArtifacts { return a[:2] }, "incomplete SBOM formats"},
		{"orphan SBOM", func(a buildArtifacts) buildArtifacts { return a[1:] }, "subject name differ"},
		{"wrong package", func(a buildArtifacts) buildArtifacts {
			for _, sbom := range a[1:] {
				sbom.sbom.subjectName = "another.msi"
			}
			return a
		}, "subject name differ"},
		{"ZIP media type", func(a buildArtifacts) buildArtifacts {
			for _, sbom := range a[1:] {
				sbom.sbom.subjectMediaType = "application/zip"
			}
			return a
		}, "subject media type differ"},
		{"different formats' hashes", func(a buildArtifacts) buildArtifacts {
			a[1].sbom.subjectDigest = "sha256:" + strings.Repeat("0", 64)
			return a
		}, "different subject digests"},
	} {
		t.Run(test.name, func(t *testing.T) {
			b, artifacts := testMSISbomArtifacts(t)
			_, err := b.releaseManifest.create(t.Context(), test.change(artifacts), false)
			require.ErrorContains(t, err, test.expected)
		})
	}
}

func TestMSISbomNormalizationBindsExtractedPayloadToInstaller(t *testing.T) {
	platform := bib.Platform{Os: sys.OsWindows, Arch: sys.ArchArm64, Edition: sys.EditionGeneric}
	timestamp := time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)
	digest := strings.Repeat("a", 64)
	for _, test := range []struct{ suffix, document string }{
		{".spdx.json", `{"creationInfo":{},"packages":[{"name":"installer.msi","primaryPackagePurpose":"SOURCE"}]}`},
		{".cdx.json", `{"metadata":{"component":{"name":"installer.msi","type":"application","bom-ref":"directory"}}}`},
	} {
		t.Run(test.suffix, func(t *testing.T) {
			file := filepath.Join(t.TempDir(), "installer.msi"+test.suffix)
			require.NoError(t, os.WriteFile(file, []byte(test.document), 0600))
			require.NoError(t, normalizeSbom(file, platform, buildArtifactTypeMSI, "installer.msi", "sha256:"+digest, timestamp))
			first, err := os.ReadFile(file)
			require.NoError(t, err)
			require.NoError(t, normalizeSbom(file, platform, buildArtifactTypeMSI, "installer.msi", "sha256:"+digest, timestamp))
			second, err := os.ReadFile(file)
			require.NoError(t, err)
			require.Equal(t, first, second)
			var document map[string]any
			require.NoError(t, json.Unmarshal(first, &document))
			if test.suffix == ".spdx.json" {
				root := document["packages"].([]any)[0].(map[string]any)
				require.Equal(t, "FILE", root["primaryPackagePurpose"])
				require.Equal(t, digest, root["checksums"].([]any)[0].(map[string]any)["checksumValue"])
			} else {
				root := document["metadata"].(map[string]any)["component"].(map[string]any)
				require.Equal(t, "file", root["type"])
				require.Equal(t, "urn:bifroest:artifact:"+digest, root["bom-ref"])
				require.Equal(t, digest, root["hashes"].([]any)[0].(map[string]any)["content"])
			}
		})
	}
}
