// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	bib "github.com/engity-com/bifroest/internal/build"
	"github.com/engity-com/bifroest/pkg/sys"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/stretchr/testify/require"
)

func TestLocalDefaultBuildSelectsEverythingExceptPublication(t *testing.T) {
	for _, packageOnly := range []bool{false, true} {
		stages := localBuildStages(packageOnly)
		require.False(t, stages.contains(buildStagePublish))
		require.Equal(t, !packageOnly, stages.contains(buildStageBinary))
		for _, stage := range []buildStage{buildStageArchive, buildStageMSI, buildStageImage, buildStageChart, buildStageSbom, buildStageDigest} {
			require.True(t, stages.contains(stage))
		}
	}
}

func TestLocalPackagingReusesBinaryForZIPAndMSIWithoutBuildTools(t *testing.T) {
	t.Setenv("SOURCE_DATE_EPOCH", "")
	b, original := testReleaseManifestBuild(t)
	b.local, b.binaryMode, b.msi.useExisting = true, binaryUseExisting, true
	b.rawStages = buildStages{buildStageArchive, buildStageMSI}
	b.oses, b.archs, b.editions = sys.Oses{sys.OsWindows}, sys.Archs{sys.ArchAmd64}, sys.Editions{sys.EditionGeneric}
	b.archive.includedResources = nil
	p := &bib.Platform{Os: sys.OsWindows, Arch: sys.ArchAmd64, Edition: sys.EditionGeneric}
	prefix := p.FilenamePrefix(b.prefix)
	binary := testReleaseManifestFile(t, original, p, buildArtifactTypeBinary, prefix+".exe", "already-built Windows binary", nil)
	notice := testReleaseManifestFile(t, original, p, buildArtifactTypeNotice, prefix+".third-party-notices.txt", "notices", nil)
	binary.thirdPartyNoticesFilepath, binary.thirdPartyLicenseInventory = notice.filepath, testThirdPartyLicenseInventory()
	testBrowserManifest(t, binary)
	require.NoError(t, b.binary.save(binary, notice))
	testReleaseManifestFile(t, original, p, buildArtifactTypeMSI, prefix+".msi", "already-built MSI handoff", nil)
	now := *original
	now.time = original.time.Add(time.Hour)
	b.buildContextP.Store(&now)
	before, err := os.ReadFile(binary.filepath)
	require.NoError(t, err)
	t.Setenv("PATH", t.TempDir()) // no Go, Bun, MISE, WiX, PowerShell or signing tool
	t.Chdir(filepath.Join("..", ".."))
	artifacts, err := b.buildAll(t.Context(), false)
	require.NoError(t, err)
	defer func() { require.NoError(t, artifacts.Close()) }()
	require.Len(t, slices.Collect(artifacts.onlyOfType(buildArtifactTypeArchive)), 1)
	require.Len(t, slices.Collect(artifacts.onlyOfType(buildArtifactTypeMSI)), 1)
	restored := slices.Collect(artifacts.onlyOfType(buildArtifactTypeBinary))[0]
	require.Equal(t, original.time, restored.time)
	after, err := os.ReadFile(binary.filepath)
	require.NoError(t, err)
	require.Equal(t, before, after, "packaging must not compile or rewrite an unsigned binary")
	require.NoError(t, os.WriteFile(binary.filepath, []byte("tampered"), 0600))
	_, err = b.buildAll(t.Context(), false)
	require.ErrorContains(t, err, "has digest", "corruption is a failure, not an unavailable-capability warning")
}

func TestLocalImageAnnotationsDoNotInitializeGitHub(t *testing.T) {
	b, bc := testReleaseManifestBuild(t)
	b.local = true
	b.versionP.Store(&bc.version)
	b.commitP.Store(&bc.revision)
	annotations, err := b.image.createAnnotations(t.Context(), sys.EditionGeneric, nil)
	require.NoError(t, err)
	require.Equal(t, "https://github.com/"+b.repo.String(), annotations["org.opencontainers.image.source"])
	require.Empty(t, b.repo.githubToken)
}

func TestLocalImagesArePersistedAsOCIWithoutPublishing(t *testing.T) {
	b, bc := testReleaseManifestBuild(t)
	b.local = true
	b.versionP.Store(&bc.version)
	b.commitP.Store(&bc.revision)
	image, err := mutate.ConfigFile(empty.Image, &v1.ConfigFile{Architecture: "amd64", OS: "linux"})
	require.NoError(t, err)
	artifacts, err := b.image.merge(t.Context(), buildArtifacts{{
		Platform:     &bib.Platform{Os: sys.OsLinux, Arch: sys.ArchAmd64, Edition: sys.EditionGeneric},
		buildContext: bc, t: buildArtifactTypeImage, ociImage: image,
	}})
	require.NoError(t, err)
	defer func() { require.NoError(t, artifacts.Close()) }()
	require.FileExists(t, bc.filepath("bifroest-generic-oci/index.json"))
	require.FileExists(t, bc.filepath("bifroest-generic-oci/oci-layout"))
}
