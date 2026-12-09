package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	bib "github.com/engity-com/bifroest/internal/build"
	"github.com/engity-com/bifroest/internal/sourcebundle"
)

func TestSourceBundleStagingPreservesTheExactInputAndManifestDigest(t *testing.T) {
	b, bc := testReleaseManifestBuild(t)
	bc.revision = strings.Repeat("a", 40)
	b.buildContextP.Store(bc)
	root := t.TempDir()
	t.Chdir(root)
	payload := []byte("the immutable input archive, never recreated")
	digest := sha256.Sum256(payload)
	snapshot := sourcebundle.Manifest{SchemaVersion: 1, Revision: bc.revision,
		Version: bc.version.String(), SourceDateEpoch: bc.time.Unix(),
		Files: []sourcebundle.File{{Name: "go.mod", SHA256: hex.EncodeToString(digest[:]), Size: int64(len(payload)), Mode: 0644}}}
	raw, err := json.Marshal(snapshot)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(sourcebundle.Filename, raw, 0644))
	filename := filepath.Join(root, "bifroest-"+bc.version.String()+"-source-bundle.tzst")
	require.NoError(t, os.WriteFile(filename, payload, 0644))
	t.Setenv("BIFROEST_SOURCE_BUNDLE_ARCHIVE", filename)
	t.Setenv("BIFROEST_SOURCE_BUNDLE_SHA256", hex.EncodeToString(digest[:]))
	artifact, err := b.stageSourceBundle(t.Context())
	require.NoError(t, err)
	require.Equal(t, buildArtifactTypeSourceBundle, artifact.t)
	require.Equal(t, "application/tar+zstd", artifact.mediaType())
	actual, err := os.ReadFile(artifact.filepath)
	require.NoError(t, err)
	require.Equal(t, payload, actual)
	artifacts, err := b.releaseManifest.create(t.Context(), buildArtifacts{artifact}, false)
	require.NoError(t, err)
	manifestRaw, err := os.ReadFile(artifacts[len(artifacts)-1].filepath)
	require.NoError(t, err)
	var manifest releaseManifest
	require.NoError(t, json.Unmarshal(manifestRaw, &manifest))
	require.Equal(t, filepath.Base(filename), manifest.SourceBundle)
	require.Equal(t, "sha256:"+hex.EncodeToString(digest[:]), manifest.Assets[0].Digest)
	require.Empty(t, manifest.Variants, "source archives are not a synthetic product platform")

	webuiPayload := []byte("the browser job's exact prepared UI source archive")
	webuiDigest := sha256.Sum256(webuiPayload)
	webuiFile := filepath.Join(root, "bifroest-"+bc.version.String()+"-source-with-webui-bundle.tzst")
	require.NoError(t, os.WriteFile(webuiFile, webuiPayload, 0644))
	t.Setenv("BIFROEST_SOURCE_WITH_WEBUI_BUNDLE_ARCHIVE", webuiFile)
	t.Setenv("BIFROEST_SOURCE_WITH_WEBUI_BUNDLE_SHA256", hex.EncodeToString(webuiDigest[:]))
	webui, err := b.stageSourceBundleVariant(t.Context(), true)
	require.NoError(t, err)
	withWebUI, err := b.releaseManifest.create(t.Context(), buildArtifacts{artifact, webui}, false)
	require.NoError(t, err)
	webuiManifest, err := os.ReadFile(withWebUI[len(withWebUI)-1].filepath)
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(webuiManifest, &manifest))
	require.Equal(t, filepath.Base(filename), manifest.SourceBundle)
	require.Equal(t, filepath.Base(webuiFile), manifest.SourceWithWebUIBundle)
	require.Len(t, manifest.Assets, 2)
	t.Setenv("BIFROEST_SOURCE_WITH_WEBUI_BUNDLE_SHA256", strings.Repeat("0", 64))
	_, err = b.stageSourceBundleVariant(t.Context(), true)
	require.ErrorContains(t, err, "changed before packaging")

	t.Setenv("BIFROEST_SOURCE_BUNDLE_SHA256", strings.Repeat("0", 64))
	_, err = b.stageSourceBundle(t.Context())
	require.ErrorContains(t, err, "changed before packaging")
	t.Setenv("BIFROEST_SOURCE_BUNDLE_ARCHIVE", "")
	_, err = b.stageSourceBundle(t.Context())
	require.ErrorContains(t, err, "requires the exact source bundle")
}

func TestSourceBundleArtifactIsPublishable(t *testing.T) {
	require.True(t, buildArtifactTypeSourceBundle.canBePublished())
	artifact := &buildArtifact{Platform: &bib.Platform{}, t: buildArtifactTypeSourceBundle}
	require.Equal(t, "sourceBundle", artifact.t.String())
}
