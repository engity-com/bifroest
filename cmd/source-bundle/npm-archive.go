package main

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/engity-com/bifroest/internal/sourcebundle"
)

// Bun's wildcard CPU selector does not cover every CPU in the npm lockfile.
// Retain such locked native distributions as original, integrity-checked npm
// archives. They are inventory inputs, not executable substitutes for a missing
// package on a supported Bun host.
func acquireNpmArchive(ctx context.Context, cache, identity, integrity string) (string, error) {
	expected, ok := strings.CutPrefix(integrity, "sha512-")
	if !ok {
		return "", fmt.Errorf("npm archive %s requires a locked SHA512 integrity", identity)
	}
	if raw, err := base64.StdEncoding.DecodeString(expected); err != nil || len(raw) != sha512.Size {
		return "", fmt.Errorf("invalid npm archive integrity for %s", identity)
	}
	at := strings.LastIndexByte(identity, '@')
	if at < 1 {
		return "", fmt.Errorf("invalid npm identity %q", identity)
	}
	name, version := identity[:at], identity[at+1:]
	key := sha256.Sum256([]byte(identity))
	filename := filepath.Join(cache, "npm-archives", hex.EncodeToString(key[:])+".tgz")
	verify := func() error {
		file, err := os.Open(filename)
		if err != nil {
			return err
		}
		defer func() { _ = file.Close() }()
		hash := sha512.New()
		if _, err := io.Copy(hash, file); err != nil {
			return err
		}
		if base64.StdEncoding.EncodeToString(hash.Sum(nil)) != expected {
			return fmt.Errorf("npm archive integrity mismatch for %s", identity)
		}
		return nil
	}
	if _, err := os.Stat(filename); err == nil {
		return filename, verify()
	} else if !os.IsNotExist(err) {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(filename), 0755); err != nil {
		return "", err
	}
	url := "https://registry.npmjs.org/" + name + "/-/" + path.Base(name) + "-" + version + ".tgz"
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", err
	}
	client := &http.Client{Timeout: 5 * time.Minute}
	response, err := client.Do(request)
	if err != nil {
		return "", err
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return "", fmt.Errorf("fetch npm archive %s: %s", identity, response.Status)
	}
	tmp, err := os.CreateTemp(filepath.Dir(filename), ".npm-archive-*")
	if err != nil {
		return "", err
	}
	defer func() { _ = tmp.Close(); _ = os.Remove(tmp.Name()) }()
	const limit = 512 << 20
	hash := sha512.New()
	size, err := io.Copy(io.MultiWriter(tmp, hash), io.LimitReader(response.Body, limit+1))
	if err != nil {
		return "", err
	}
	if size > limit || base64.StdEncoding.EncodeToString(hash.Sum(nil)) != expected {
		return "", fmt.Errorf("npm archive integrity or size mismatch for %s", identity)
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}
	if err := os.Rename(tmp.Name(), filename); err != nil {
		return "", err
	}
	return filename, nil
}

func unpackNpmArchive(filename, directory string) error {
	if err := os.MkdirAll(directory, 0755); err != nil {
		return err
	}
	root, err := os.OpenRoot(directory)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	file, err := os.Open(filename)
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	gz, err := gzip.NewReader(file)
	if err != nil {
		return err
	}
	defer func() { _ = gz.Close() }()
	tr := tar.NewReader(gz)
	const maxExpanded = 1 << 30
	var expanded int64
	for {
		entry, err := tr.Next()
		if err == io.EOF {
			_, err = io.Copy(io.Discard, gz)
			return err
		} else if err != nil {
			return err
		}
		if entry.Typeflag == tar.TypeDir && (entry.Name == "package" || entry.Name == "package/") {
			continue
		}
		name, ok := strings.CutPrefix(entry.Name, "package/")
		if !ok || !sourcebundle.SafeName(name) {
			return fmt.Errorf("unsafe npm archive path %q", entry.Name)
		}
		if entry.Typeflag == tar.TypeDir {
			continue
		}
		expanded += entry.Size
		if entry.Typeflag != tar.TypeReg || entry.Size < 0 || expanded > maxExpanded {
			return fmt.Errorf("unsupported or oversized npm archive entry %q", entry.Name)
		}
		if err := root.MkdirAll(filepath.Dir(filepath.FromSlash(name)), 0755); err != nil {
			return err
		}
		target, err := root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0644)
		if err != nil {
			return err
		}
		_, copyErr := io.Copy(target, tr)
		closeErr := target.Close()
		if copyErr != nil {
			return copyErr
		}
		if closeErr != nil {
			return closeErr
		}
	}
}
