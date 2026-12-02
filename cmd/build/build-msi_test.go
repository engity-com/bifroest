// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/alecthomas/kingpin/v2"
	bib "github.com/engity-com/bifroest/internal/build"
	"github.com/engity-com/bifroest/pkg/sys"
	"github.com/stretchr/testify/require"
)

func TestMSIReleaseArtifactIsRelatedAndHasFinalDigest(t *testing.T) {
	b, bc := testReleaseManifestBuild(t)
	p := &bib.Platform{Os: sys.OsWindows, Arch: sys.ArchAmd64, Edition: sys.EditionGeneric}
	archive := testReleaseManifestFile(t, bc, p, buildArtifactTypeArchive, "bifroest-windows-amd64-generic.zip", "signed executable archive", nil)
	notice := testReleaseManifestFile(t, bc, p, buildArtifactTypeNotice, "notice.txt", "licenses", nil)
	msi := testReleaseManifestFile(t, bc, p, buildArtifactTypeMSI, "bifroest-windows-amd64-generic.msi", "final signed MSI", nil)
	artifacts, err := b.releaseManifest.create(t.Context(), buildArtifacts{archive, notice, msi}, false)
	require.NoError(t, err)
	var manifest releaseManifest
	raw, err := os.ReadFile(artifacts[len(artifacts)-1].filepath)
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(raw, &manifest))
	require.Equal(t, msi.name(), manifest.Variants[0].Installer)
	require.True(t, buildArtifactTypeMSI.canBePublished())
	require.Equal(t, "application/x-msi", msi.mediaType())
	digest, err := sha256File(msi.filepath)
	require.NoError(t, err)
	require.Contains(t, manifest.Assets, releaseManifestAsset{Name: msi.name(), MediaType: "application/x-msi", Digest: digest})
	p.Os = sys.OsLinux
	_, err = b.releaseManifest.create(t.Context(), buildArtifacts{msi}, false)
	require.ErrorContains(t, err, "invalid or duplicate MSI")
}

func TestMSIUsesNormalPackagingAndPreparedArtifactHandoff(t *testing.T) {
	b, bc := testReleaseManifestBuild(t)
	b.buildContextP.Store(bc)
	b.binaryMode, b.preparePackages = binaryUseExisting, true
	b.msi.useExisting = true
	b.rawStages = buildStages{buildStageArchive, buildStageMSI, buildStageDigest}
	b.oses, b.archs, b.editions = sys.Oses{sys.OsWindows}, sys.Archs{sys.ArchAmd64}, sys.Editions{sys.EditionGeneric}
	b.archive.includedResources = nil
	p := &bib.Platform{Os: sys.OsWindows, Arch: sys.ArchAmd64, Edition: sys.EditionGeneric}
	prefix := p.FilenamePrefix(b.prefix)
	binary := testReleaseManifestFile(t, bc, p, buildArtifactTypeBinary, prefix+".exe", "signed Windows executable", nil)
	notice := testReleaseManifestFile(t, bc, p, buildArtifactTypeNotice, prefix+".third-party-notices.txt", "notices", nil)
	binary.thirdPartyNoticesFilepath, binary.thirdPartyLicenseInventory = notice.filepath, testThirdPartyLicenseInventory()
	testBrowserManifest(t, binary)
	require.NoError(t, b.binary.save(binary, notice))
	msi := testReleaseManifestFile(t, bc, p, buildArtifactTypeMSI, prefix+".msi", "signed MSI handoff", nil)
	t.Chdir(filepath.Join("..", ".."))
	artifacts, err := b.buildAll(t.Context(), false)
	require.NoError(t, err)
	defer func() { require.NoError(t, artifacts.Close()) }()
	require.Len(t, slices.Collect(artifacts.onlyOfType(buildArtifactTypeMSI)), 1)
	require.Equal(t, binary.thirdPartyLicenseInventory, slices.Collect(artifacts.onlyOfType(buildArtifactTypeMSI))[0].thirdPartyLicenseInventory)
	require.Len(t, slices.Collect(artifacts.onlyOfType(buildArtifactTypeArchive)), 1)
	restored, err := b.loadPreparedPackages(t.Context())
	require.NoError(t, err)
	defer func() { require.NoError(t, restored.Close()) }()
	require.Len(t, slices.Collect(restored.onlyOfType(buildArtifactTypeMSI)), 1)
	require.NoError(t, os.WriteFile(msi.filepath, []byte("modified installer"), 0600))
	_, err = b.loadPreparedPackages(t.Context())
	require.ErrorContains(t, err, "changed digests")
}

func TestMSIStageIsOptInAndExplicitStageSelectionWorks(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		b, bc := testReleaseManifestBuild(t)
		b.versionP.Store(&bc.version)
		b.msi.enabled = enabled
		stages, err := b.resolveStages(t.Context())
		require.NoError(t, err)
		require.Equal(t, enabled, stages.contains(buildStageMSI))
		b.rawStages = buildStages{buildStageMSI}
		stages, err = b.resolveStages(t.Context())
		require.NoError(t, err)
		require.Equal(t, buildStages{buildStageMSI}, stages)
	}
}

func TestMSILocalPipelineNeverInitializesGitHubOrPermitsPublishing(t *testing.T) {
	b := newBase().build
	app := kingpin.New("build", "test")
	b.initLocal(t.Context(), app)
	_, err := app.Parse([]string{"build", "--os=windows", "--stages=publish", "--windows.msi"})
	require.ErrorContains(t, err, "build never publishes")
	require.Empty(t, b.repo.githubToken)
	require.Equal(t, defaultOwner+"/"+defaultRepo, b.repo.String())
	require.Equal(t, sys.Oses{sys.OsWindows}, b.oses)
}

func TestMSILocalPipelineUsesProjectIdentityInManifest(t *testing.T) {
	b := newBase().build
	app := kingpin.New("build", "test")
	b.initLocal(t.Context(), app)
	output := t.TempDir()
	t.Chdir(filepath.Join("..", ".."))
	_, err := app.Parse([]string{"build", "--os=windows", "--arch=amd64", "--stages=chart,digest", "--version=v0.0.0-alpha1", "--dest=" + output})
	require.NoError(t, err)
	raw, err := os.ReadFile(filepath.Join(output, "v0.0.0-alpha1", releaseManifestFilename))
	require.NoError(t, err)
	var manifest releaseManifest
	require.NoError(t, json.Unmarshal(raw, &manifest))
	require.Equal(t, defaultOwner+"/"+defaultRepo, manifest.Project)
	require.Equal(t, "ghcr.io/"+defaultOwner+"/"+defaultRepo, manifest.Registry)
}

func TestMSISigningIsNeverInferredFromCredentialsOrCI(t *testing.T) {
	b, _ := testReleaseManifestBuild(t)
	t.Setenv("GITHUB_ACTIONS", "true")
	t.Setenv("GITHUB_EVENT_PATH", filepath.Join(t.TempDir(), "must-not-be-read"))
	t.Setenv("BIFROEST_AZURE_SIGNING_ENDPOINT", "https://must-not-be-contacted.invalid")
	file := filepath.Join(t.TempDir(), "unsigned.exe")
	require.NoError(t, os.WriteFile(file, []byte("unchanged"), 0600))
	require.NoError(t, b.binary.signWindowsFile(t.Context(), file))
	raw, err := os.ReadFile(file)
	require.NoError(t, err)
	require.Equal(t, "unchanged", string(raw))
}
