package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"

	bib "github.com/engity-com/bifroest/internal/build"
	"github.com/engity-com/bifroest/internal/sourcebundle"
)

// Stage the exact input archive, never recreate it from a consumer's filtered
// working tree. The normal artifact pipeline then hashes and publishes it.
func (this *build) stageSourceBundle(ctx context.Context) (*buildArtifact, error) {
	return this.stageSourceBundleVariant(ctx, false)
}

func (this *build) stageSourceBundleVariant(ctx context.Context, withWebUI bool) (*buildArtifact, error) {
	prefix, suffix := "BIFROEST_SOURCE_BUNDLE", "-source-bundle.tzst"
	if withWebUI {
		prefix, suffix = "BIFROEST_SOURCE_WITH_WEBUI_BUNDLE", "-source-with-webui-bundle.tzst"
	}
	filename := os.Getenv(prefix + "_ARCHIVE")
	if filename == "" {
		if withWebUI && os.Getenv(prefix+"_SHA256") == "" {
			return nil, nil
		}
		if _, err := os.Stat(sourcebundle.Filename); err == nil {
			return nil, fmt.Errorf("packaging a source snapshot requires the exact source bundle archive")
		}
		return nil, nil
	}
	expected := os.Getenv(prefix + "_SHA256")
	if len(expected) != 64 {
		return nil, fmt.Errorf("source bundle SHA256 is required for packaging")
	}
	snapshot, err := sourcebundle.Read(os.DirFS("."))
	if err != nil {
		return nil, err
	}
	bc, err := this.getBuildContext(ctx)
	if err != nil {
		return nil, err
	}
	if snapshot.Revision != bc.revision || snapshot.Version != bc.version.String() ||
		snapshot.SourceDateEpoch != bc.time.Unix() || snapshot.Dirty {
		return nil, fmt.Errorf("source bundle metadata does not match the release")
	}
	name := "bifroest-" + snapshot.Version + suffix
	if filepath.Base(filename) != name {
		return nil, fmt.Errorf("unexpected source bundle filename")
	}
	artifact, err := this.newBuildFileArtifact(ctx, &bib.Platform{}, buildArtifactTypeSourceBundle, name)
	if err != nil {
		return nil, err
	}
	input, err := os.Open(filename)
	if err != nil {
		return nil, err
	}
	defer func() { _ = input.Close() }()
	tmp, err := os.CreateTemp(filepath.Dir(artifact.filepath), ".source-bundle-*")
	if err != nil {
		return nil, err
	}
	defer func() { _ = tmp.Close(); _ = os.Remove(tmp.Name()) }()
	hash := sha256.New()
	if _, err := io.Copy(io.MultiWriter(tmp, hash), input); err != nil {
		return nil, err
	}
	if hex.EncodeToString(hash.Sum(nil)) != expected {
		return nil, fmt.Errorf("source bundle archive changed before packaging")
	}
	if err := tmp.Close(); err != nil {
		return nil, err
	}
	if err := replaceFileAtomically(tmp.Name(), artifact.filepath); err != nil {
		return nil, err
	}
	return artifact, nil
}
