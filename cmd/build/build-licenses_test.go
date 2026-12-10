package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"io"
	gos "os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/engity-com/bifroest"
	bib "github.com/engity-com/bifroest/internal/build"
	"github.com/engity-com/bifroest/internal/build/browser"
	"github.com/engity-com/bifroest/internal/build/gotool"
	"github.com/engity-com/bifroest/internal/build/images"
	"github.com/engity-com/bifroest/pkg/common"
	"github.com/engity-com/bifroest/pkg/sys"
)

var testReleaseGoLicenseName = "LICENSES/BSD-3-Clause-Go-" + bifroest.ToolVersion("go") + ".txt"

func TestReleaseLicenseFiles(t *testing.T) {
	root, expected := testReleaseLicenseRoot(t)

	actual, err := releaseLicenseFiles(root)

	require.NoError(t, err)
	require.Len(t, actual, len(expected))
	for _, license := range actual {
		content, err := gos.ReadFile(license.source)
		require.NoError(t, err)
		require.Equal(t, expected[license.name], string(content))
		require.NotContains(t, license.name, `\`)
	}
}

func TestReleaseLicenseFilesRequiresLicenseDirectory(t *testing.T) {
	root := t.TempDir()
	require.NoError(t, gos.WriteFile(filepath.Join(root, "LICENSE"), []byte("project license"), 0644))

	_, err := releaseLicenseFiles(root)

	require.ErrorContains(t, err, "LICENSES")
}

func TestReleaseLicenseFilesRequiresLicenseFiles(t *testing.T) {
	root := t.TempDir()
	require.NoError(t, gos.WriteFile(filepath.Join(root, "LICENSE"), []byte("project license"), 0644))
	require.NoError(t, gos.Mkdir(filepath.Join(root, "LICENSES"), 0755))

	_, err := releaseLicenseFiles(root)

	require.ErrorContains(t, err, "contains no files")
}

func TestReleaseLicenseFilesRequiresGoStandardLibraryLicense(t *testing.T) {
	root := t.TempDir()
	require.NoError(t, gos.WriteFile(filepath.Join(root, "LICENSE"), []byte("project license"), 0644))
	require.NoError(t, gos.Mkdir(filepath.Join(root, "LICENSES"), 0755))
	require.NoError(t, gos.WriteFile(filepath.Join(root, "LICENSES", "MIT.txt"), []byte("MIT license"), 0644))

	_, err := releaseLicenseFiles(root)

	require.ErrorContains(t, err, "Go standard library license")
}

func TestAddReleaseLicensesToArchives(t *testing.T) {
	root, expected := testReleaseLicenseRoot(t)
	timestamp := time.Date(2026, time.September, 12, 12, 0, 0, 0, time.UTC)

	t.Run("tgz", func(t *testing.T) {
		var target bytes.Buffer
		writer, err := (&buildArchive{}).newTgzWriter(timestamp, &target)
		require.NoError(t, err)
		require.NoError(t, addReleaseLicensesToArchive(root, writer))
		require.NoError(t, writer.Close())

		compressed, err := gzip.NewReader(bytes.NewReader(target.Bytes()))
		require.NoError(t, err)
		defer compressed.Close()
		require.Equal(t, expected, readTarFileContents(t, compressed))
	})

	t.Run("zip", func(t *testing.T) {
		var target bytes.Buffer
		writer, err := (&buildArchive{}).newZipWriter(timestamp, &target)
		require.NoError(t, err)
		require.NoError(t, addReleaseLicensesToArchive(root, writer))
		require.NoError(t, writer.Close())

		archive, err := zip.NewReader(bytes.NewReader(target.Bytes()), int64(target.Len()))
		require.NoError(t, err)
		actual := make(map[string]string, len(archive.File))
		for _, file := range archive.File {
			content, err := file.Open()
			require.NoError(t, err)
			raw, err := io.ReadAll(content)
			require.NoError(t, err)
			require.NoError(t, content.Close())
			actual[file.Name] = string(raw)
		}
		require.Equal(t, expected, actual)
	})
}

func TestReleaseLicenseImageItems(t *testing.T) {
	root, licenses := testReleaseLicenseRoot(t)
	tests := map[string]struct {
		os     sys.Os
		prefix string
	}{
		"linux": {
			os:     sys.OsLinux,
			prefix: "usr/share/licenses/bifroest/",
		},
		"windows": {
			os:     sys.OsWindows,
			prefix: "Files/Program Files/Engity/Bifroest/",
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			items, err := releaseLicenseImageItems(root, tt.os)
			require.NoError(t, err)
			layer, err := images.NewTarLayer(common.Seq2ErrOf(items...), images.LayerOpts{
				Os:   tt.os,
				Id:   "release-licenses-" + name,
				Time: time.Date(2026, time.September, 12, 12, 0, 0, 0, time.UTC),
			})
			require.NoError(t, err)
			defer layer.Close()
			content, err := layer.Layer.Uncompressed()
			require.NoError(t, err)
			defer content.Close()

			expected := make(map[string]string, len(licenses))
			for license, value := range licenses {
				expected[tt.prefix+license] = value
			}
			require.Equal(t, expected, readTarFileContents(t, content))
		})
	}
}

func TestDefaultReleaseArchivesKeepLicensesAndNoticesWithoutContrib(t *testing.T) {
	for _, targetOs := range []sys.Os{sys.OsLinux, sys.OsDarwin, sys.OsWindows} {
		t.Run(targetOs.String(), func(t *testing.T) {
			build, bc := testReleaseManifestBuild(t)
			build.buildContextP.Store(bc)
			platform := &bib.Platform{Os: targetOs, Arch: sys.ArchAmd64, Edition: sys.EditionGeneric}
			binary := testReleaseManifestFile(t, bc, platform, buildArtifactTypeBinary, "binary", "binary", nil)
			notice := testReleaseManifestFile(t, bc, platform, buildArtifactTypeNotice, "notice.txt", "third-party notices", nil)
			binary.thirdPartyNoticesFilepath = notice.filepath
			binary.thirdPartyLicenseInventory = testThirdPartyLicenseInventory()
			testBrowserManifest(t, binary)
			t.Chdir(filepath.Join("..", ".."))
			require.DirExists(t, "contrib", "exercise default packaging with contrib present")

			archive, err := build.archive.create(t.Context(), binary)
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, archive.Close()) })
			var contents map[string]string
			if targetOs == sys.OsWindows {
				reader, err := zip.OpenReader(archive.filepath)
				require.NoError(t, err)
				defer reader.Close()
				contents = make(map[string]string)
				for _, file := range reader.File {
					source, err := file.Open()
					require.NoError(t, err)
					raw, err := io.ReadAll(source)
					require.NoError(t, err)
					require.NoError(t, source.Close())
					contents[file.Name] = string(raw)
				}
			} else {
				source, err := gos.Open(archive.filepath)
				require.NoError(t, err)
				defer source.Close()
				compressed, err := gzip.NewReader(source)
				require.NoError(t, err)
				defer compressed.Close()
				contents = readTarFileContents(t, compressed)
			}
			require.Equal(t, "third-party notices", contents[thirdPartyNoticesFilename])
			require.Equal(t, "binary", contents[targetOs.AppendExtToFilename(build.prefix)])
			require.NotEmpty(t, contents["README.md"])
			require.NotEmpty(t, contents["SECURITY.md"])
			require.NotEmpty(t, contents[browser.ArchiveFilename])
			require.NotEmpty(t, contents["LICENSE"])
			require.NotEmpty(t, contents["LICENSES/Apache-2.0.txt"])
			reviewed, err := gos.ReadFile(gotool.ReviewedLicensePath)
			require.NoError(t, err)
			require.Equal(t, string(reviewed), contents[testReleaseGoLicenseName])
			for name := range contents {
				require.NotContains(t, strings.Split(filepath.ToSlash(name), "/"), "contrib", name)
			}
			require.False(t, notice.t.canBePublished())
		})
	}
}

func testReleaseLicenseRoot(t *testing.T) (string, map[string]string) {
	t.Helper()
	root := t.TempDir()
	expected := map[string]string{
		"LICENSE":                          "project license",
		testReleaseGoLicenseName:           "Go standard library license",
		"LICENSES/MIT.txt":                 "MIT license",
		"LICENSES/vendor/BSD-3-Clause.txt": "BSD license",
	}
	for name, content := range expected {
		if name == testReleaseGoLicenseName {
			continue
		}
		filename := filepath.Join(root, filepath.FromSlash(name))
		require.NoError(t, gos.MkdirAll(filepath.Dir(filename), 0755))
		require.NoError(t, gos.WriteFile(filename, []byte(content), 0644))
	}
	goLicense := filepath.Join(root, gotool.ReviewedLicensePath)
	require.NoError(t, gos.MkdirAll(filepath.Dir(goLicense), 0755))
	require.NoError(t, gos.WriteFile(goLicense, []byte(expected[testReleaseGoLicenseName]), 0644))
	return root, expected
}

func readTarFileContents(t *testing.T, source io.Reader) map[string]string {
	t.Helper()
	result := make(map[string]string)
	reader := tar.NewReader(source)
	for {
		header, err := reader.Next()
		if err == io.EOF {
			return result
		}
		require.NoError(t, err)
		if header.Typeflag != tar.TypeReg {
			continue
		}
		content, err := io.ReadAll(reader)
		require.NoError(t, err)
		result[header.Name] = string(content)
	}
}
