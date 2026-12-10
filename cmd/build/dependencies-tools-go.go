// SPDX-License-Identifier: Apache-2.0

package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/engity-com/bifroest/internal/build/gotool"
	"golang.org/x/mod/semver"
)

const (
	dependencyGoDownloads        = "https://go.dev/dl/"
	dependencyGoReleaseIndex     = dependencyGoDownloads + "?mode=json&include=all"
	dependencyGoIndexMaxBytes    = 16 << 20
	dependencyGoArchiveMaxBytes  = 128 << 20
	dependencyGoUnpackedMaxBytes = 512 << 20
	dependencyGoLicenseMaxBytes  = 64 << 10
)

type dependencyGoSourceFile struct {
	Filename string `json:"filename"`
	Version  string `json:"version"`
	Kind     string `json:"kind"`
	Size     int64  `json:"size"`
	SHA256   string `json:"sha256"`
}

// Verify the proposed release without installing or running it. Only a
// byte-for-byte match can reuse the checked-in license approval.
func (d *dependencies) verifyGoUpdate(ctx context.Context, reviewed []byte, check *dependencyCheck) error {
	proposed := check.current
	version := "v" + proposed
	if semver.Canonical(version) != version || semver.Prerelease(version) != "" ||
		semver.Compare(version, "v"+check.previous) <= 0 {
		return fmt.Errorf("invalid Go release update %q -> %q", check.previous, proposed)
	}
	if len(reviewed) == 0 || len(reviewed) > dependencyGoLicenseMaxBytes {
		return fmt.Errorf("invalid reviewed Go license at %s", gotool.ReviewedLicensePath)
	}
	upstream, source, err := d.downloadGoLicense(ctx, "go"+proposed)
	if err != nil {
		return fmt.Errorf("cannot verify Go %s license: %w", proposed, err)
	}
	check.files = append(check.files, gotool.ReviewedLicensePath)
	check.details = append(check.details,
		fmt.Sprintf("Go source archive: `%s` (SHA-256 `%s`)", dependencyGoDownloads+source.Filename, source.SHA256),
		fmt.Sprintf("Upstream `go/LICENSE` SHA-256: `%x`", sha256.Sum256(upstream)))
	if !bytes.Equal(upstream, reviewed) {
		check.current = check.previous
		check.changed = false
		check.reviewRequired = fmt.Sprintf("Go %s has a changed license text; review the upstream license before updating the Go pin.", proposed)
	} else {
		check.details = append(check.details, "Upstream license matches the reviewed text byte for byte.")
	}
	return nil
}

func (d *dependencies) downloadGoLicense(ctx context.Context, release string) ([]byte, dependencyGoSourceFile, error) {
	client := http.Client{Timeout: time.Minute}
	if d.toolHTTPClient != nil {
		client = *d.toolHTTPClient
	}
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) >= 10 || req.URL.Scheme != "https" ||
			(req.URL.Host != "go.dev" && req.URL.Host != "dl.google.com") {
			return fmt.Errorf("unexpected Go download redirect to %s", req.URL)
		}
		return nil
	}
	index, err := readGoDownload(ctx, &client, dependencyGoReleaseIndex, dependencyGoIndexMaxBytes)
	if err != nil {
		return nil, dependencyGoSourceFile{}, err
	}
	source, err := goSourceFromReleaseIndex(index, release)
	if err != nil {
		return nil, source, err
	}
	raw, err := readGoDownload(ctx, &client, dependencyGoDownloads+source.Filename, source.Size)
	if err != nil {
		return nil, source, err
	}
	if int64(len(raw)) != source.Size {
		return nil, source, fmt.Errorf("source archive size mismatch: got %d bytes, want %d", len(raw), source.Size)
	}
	if actual := sha256.Sum256(raw); hex.EncodeToString(actual[:]) != source.SHA256 {
		return nil, source, fmt.Errorf("source archive SHA-256 mismatch")
	}
	license, err := goLicenseFromSourceArchive(raw)
	return license, source, err
}

func readGoDownload(ctx context.Context, client *http.Client, url string, maxBytes int64) ([]byte, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	request.Header.Set("Accept-Encoding", "identity") // Hash the original archive bytes.
	response, err := client.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("download %s: HTTP %d", url, response.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > maxBytes {
		return nil, fmt.Errorf("download %s exceeds %d bytes", url, maxBytes)
	}
	return raw, nil
}

func goSourceFromReleaseIndex(raw []byte, version string) (dependencyGoSourceFile, error) {
	var releases []struct {
		Version string                   `json:"version"`
		Stable  bool                     `json:"stable"`
		Files   []dependencyGoSourceFile `json:"files"`
	}
	var result dependencyGoSourceFile
	if err := json.Unmarshal(raw, &releases); err != nil {
		return result, fmt.Errorf("decode Go download index: %w", err)
	}
	for _, release := range releases {
		if !release.Stable || release.Version != version {
			continue
		}
		for _, file := range release.Files {
			if file.Kind != "source" || file.Filename != version+".src.tar.gz" {
				continue
			}
			digest, err := hex.DecodeString(file.SHA256)
			if result.Filename != "" || file.Version != version || file.Size <= 0 ||
				file.Size > dependencyGoArchiveMaxBytes || err != nil || len(digest) != sha256.Size {
				return result, fmt.Errorf("invalid or duplicate source archive metadata for %s", version)
			}
			file.SHA256 = hex.EncodeToString(digest)
			result = file
		}
	}
	if result.Filename == "" {
		return result, fmt.Errorf("official source archive for %s not found", version)
	}
	return result, nil
}

func goLicenseFromSourceArchive(raw []byte) ([]byte, error) {
	compressed, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	defer compressed.Close()
	limited := &io.LimitedReader{R: compressed, N: dependencyGoUnpackedMaxBytes}
	archive := tar.NewReader(limited)
	var license []byte
	for {
		entry, err := archive.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		if entry.Name != "go/LICENSE" {
			continue
		}
		if license != nil || entry.Typeflag != tar.TypeReg ||
			entry.Size <= 0 || entry.Size > dependencyGoLicenseMaxBytes {
			return nil, fmt.Errorf("invalid or duplicate go/LICENSE in Go source archive")
		}
		license, err = io.ReadAll(archive)
		if err != nil {
			return nil, err
		}
	}
	if limited.N == 0 {
		return nil, fmt.Errorf("unpacked source archive exceeds %d bytes", dependencyGoUnpackedMaxBytes)
	}
	if license == nil {
		return nil, fmt.Errorf("source archive lacks go/LICENSE")
	}
	return license, nil
}
