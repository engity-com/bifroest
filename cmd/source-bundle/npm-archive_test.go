package main

import (
	"archive/tar"
	"compress/gzip"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNativeNpmArchivesAreExtractedWithoutLinksOrTraversal(t *testing.T) {
	for _, name := range []string{"package/LICENSE", "package/../outside", "other/LICENSE", "package/link"} {
		t.Run(name, func(t *testing.T) {
			archive := filepath.Join(t.TempDir(), "input.tgz")
			file, err := os.Create(archive)
			if err != nil {
				t.Fatal(err)
			}
			gz := gzip.NewWriter(file)
			tw := tar.NewWriter(gz)
			entry := &tar.Header{Name: name, Mode: 0644, Size: 8, Typeflag: tar.TypeReg}
			if name == "package/link" {
				entry.Typeflag, entry.Linkname, entry.Size = tar.TypeSymlink, "../outside", 0
			}
			if err := tw.WriteHeader(entry); err != nil {
				t.Fatal(err)
			}
			if entry.Size != 0 {
				if _, err := tw.Write([]byte("original")); err != nil {
					t.Fatal(err)
				}
			}
			for _, close := range []func() error{tw.Close, gz.Close, file.Close} {
				if err := close(); err != nil {
					t.Fatal(err)
				}
			}
			err = unpackNpmArchive(archive, t.TempDir())
			if (err == nil) != (name == "package/LICENSE") {
				t.Fatal("unexpected npm extraction result", name, err)
			}
		})
	}
}

func TestNativeNpmAcquisitionRejectsChangedCachedArchives(t *testing.T) {
	identity := "@example/native@1.2.3"
	content := []byte("the original archive bytes")
	digest := sha512.Sum512(content)
	integrity := "sha512-" + base64.StdEncoding.EncodeToString(digest[:])
	key := sha256.Sum256([]byte(identity))
	cache := t.TempDir()
	filename := filepath.Join(cache, "npm-archives", hex.EncodeToString(key[:])+".tgz")
	if err := os.MkdirAll(filepath.Dir(filename), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filename, content, 0644); err != nil {
		t.Fatal(err)
	}
	if got, err := acquireNpmArchive(t.Context(), cache, identity, integrity); err != nil || got != filename {
		t.Fatal(got, err)
	}
	if err := os.WriteFile(filename, []byte("changed"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := acquireNpmArchive(t.Context(), cache, identity, integrity); err == nil ||
		!strings.Contains(err.Error(), "integrity mismatch") {
		t.Fatal("changed cache entry accepted", err)
	}
}
