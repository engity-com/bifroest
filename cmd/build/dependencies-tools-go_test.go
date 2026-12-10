// SPDX-License-Identifier: Apache-2.0

package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/engity-com/bifroest/internal/build/gotool"
)

func TestGoUpdatesVerifyLicenseAndKeepOfflineGuideInSync(t *testing.T) {
	const previous, proposed, reviewed = "1.27.5", "1.28.1", "reviewed Go license\n"
	for _, mode := range []string{"match", "changed", "bad checksum", "unavailable"} {
		t.Run(mode, func(t *testing.T) {
			license := reviewed
			if mode == "changed" {
				license = "different Go license\n"
			}
			archive := testGoSourceArchive(t, []tar.Header{{Name: "go/LICENSE", Typeflag: tar.TypeReg}}, license)
			source := dependencyGoSourceFile{
				Filename: "go" + proposed + ".src.tar.gz", Version: "go" + proposed, Kind: "source",
				Size: int64(len(archive)), SHA256: fmt.Sprintf("%x", sha256.Sum256(archive)),
			}
			if mode == "bad checksum" {
				source.SHA256 = strings.Repeat("0", 64)
			}
			requests := 0
			d := &dependencies{
				miseCommand: func(context.Context, string, ...string) ([]byte, error) {
					return []byte(`{"go":{"name":"go","requested":"` + previous + `","bump":"` + proposed + `","latest":"` + proposed + `"},
						"bun":{"name":"bun","requested":"1.0.0","bump":"1.0.1","latest":"1.0.1"}}`), nil
				},
				toolHTTPClient: testDependencyHTTPClient(t, "go.dev", func(request *http.Request) ([]byte, int) {
					requests++
					switch request.URL.String() {
					case dependencyGoReleaseIndex:
						if mode == "unavailable" {
							return nil, http.StatusServiceUnavailable
						}
						return testGoReleaseIndex(t, "go"+proposed, true, source), http.StatusOK
					case dependencyGoDownloads + source.Filename:
						return archive, http.StatusOK
					default:
						t.Fatalf("unexpected request: %s", request.URL)
						return nil, http.StatusNotFound
					}
				}),
			}
			files := map[string][]byte{
				dependencyToolsPath:        []byte("tool_version_go: \"" + previous + "\"\ntool_version_bun: \"1.0.0\"\n"),
				dependencyMisePath:         {},
				dependencySourceGuidePath:  []byte(testSourceGuide(previous, "1.0.0")),
				gotool.ReviewedLicensePath: []byte(reviewed),
				"web/package.json":         []byte(`{"packageManager":"bun@1.0.0"}`),
			}
			before := cloneDependencyToolFiles(files)
			checks, err := d.applyToolUpdates(t.Context(), files)
			switch mode {
			case "unavailable":
				require.Equal(t, 1, requests)
				require.ErrorContains(t, err, "HTTP 503")
				require.Equal(t, before, files)
			case "bad checksum":
				require.Equal(t, 2, requests)
				require.ErrorContains(t, err, "SHA-256 mismatch")
				require.Equal(t, before, files)
			default:
				require.Equal(t, 2, requests)
				require.NoError(t, err)
				require.Len(t, checks, 2)
				goCheck := checks[1]
				require.Equal(t, "MISE go", goCheck.name)
				require.Equal(t, []string{dependencyToolsPath, gotool.ReviewedLicensePath, dependencySourceGuidePath}, goCheck.files)
				require.Contains(t, strings.Join(goCheck.details, "\n"), source.SHA256)
				wantGo := proposed
				if mode == "changed" {
					wantGo = previous
					require.False(t, goCheck.changed, "a Bun-only guide edit must not count as a Go change")
					require.Contains(t, goCheck.reviewRequired, "changed license")
					body := (&dependencyUpdatePlan{checks: checks}).pullRequestBody()
					require.Contains(t, body, "| MISE go | Review required | `"+previous+"` | `"+previous+"` |")
					require.Contains(t, body, "Go "+proposed+" has a changed license text")
				} else {
					require.Empty(t, goCheck.reviewRequired)
					require.True(t, goCheck.changed)
				}
				require.Equal(t, wantGo, goCheck.current)
				require.Contains(t, string(files[dependencyToolsPath]), `tool_version_go: "`+wantGo+`"`)
				require.Contains(t, string(files[dependencyToolsPath]), `tool_version_bun: "1.0.1"`)
				require.Equal(t, testSourceGuide(wantGo, "1.0.1"), string(files[dependencySourceGuidePath]))
				require.Equal(t, []byte(reviewed), files[gotool.ReviewedLicensePath])
			}
		})
	}
}

func TestGoUpdateRejectsMissingOrAmbiguousSourceMetadata(t *testing.T) {
	const version = "go1.28.1"
	valid := dependencyGoSourceFile{
		Filename: version + ".src.tar.gz", Version: version, Kind: "source", Size: 100, SHA256: strings.Repeat("f", 64),
	}
	for _, test := range []struct {
		name   string
		stable bool
		files  []dependencyGoSourceFile
	}{
		{name: "missing", stable: true},
		{name: "not stable", files: []dependencyGoSourceFile{valid}},
		{name: "duplicate", stable: true, files: []dependencyGoSourceFile{valid, valid}},
		{name: "bad digest", stable: true, files: []dependencyGoSourceFile{{Filename: valid.Filename, Version: version, Kind: "source", Size: 100, SHA256: "invalid"}}},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, err := goSourceFromReleaseIndex(testGoReleaseIndex(t, version, test.stable, test.files...), version)
			require.Error(t, err)
		})
	}
}

func TestGoUpdateRequiresOneOriginalRegularLicenseInSourceArchive(t *testing.T) {
	license := tar.Header{Name: "go/LICENSE", Typeflag: tar.TypeReg}
	for _, test := range []struct {
		name    string
		headers []tar.Header
	}{
		{name: "missing", headers: []tar.Header{{Name: "go/src/example/LICENSE", Typeflag: tar.TypeReg}}},
		{name: "duplicate", headers: []tar.Header{license, license}},
		{name: "symlink", headers: []tar.Header{{Name: "go/LICENSE", Typeflag: tar.TypeSymlink, Linkname: "other"}}},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, err := goLicenseFromSourceArchive(testGoSourceArchive(t, test.headers, "text"))
			require.Error(t, err)
		})
	}
}

func testGoReleaseIndex(t *testing.T, version string, stable bool, files ...dependencyGoSourceFile) []byte {
	t.Helper()
	raw, err := json.Marshal([]any{map[string]any{"version": version, "stable": stable, "files": files}})
	require.NoError(t, err)
	return raw
}

func testGoSourceArchive(t *testing.T, headers []tar.Header, text string) []byte {
	t.Helper()
	var buffer bytes.Buffer
	compressed := gzip.NewWriter(&buffer)
	archive := tar.NewWriter(compressed)
	for _, header := range headers {
		if header.Typeflag == tar.TypeReg {
			header.Size = int64(len(text))
		}
		require.NoError(t, archive.WriteHeader(&header))
		if header.Typeflag == tar.TypeReg {
			_, err := archive.Write([]byte(text))
			require.NoError(t, err)
		}
	}
	require.NoError(t, archive.Close())
	require.NoError(t, compressed.Close())
	return buffer.Bytes()
}
