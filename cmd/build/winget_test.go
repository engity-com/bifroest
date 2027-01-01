// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-github/v65/github"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

func testWinGetInputs(t *testing.T) (wingetRenderOptions, releaseManifest, map[string]wingetMSI) {
	t.Helper()
	dir := t.TempDir()
	o := wingetRenderOptions{
		Tag: "v1.2.3", Revision: strings.Repeat("a", 40), ReleaseDate: "2026-12-11",
		ReleaseDir: dir, SchemaDir: dir,
	}
	manifest := releaseManifest{
		SchemaVersion: 2, Project: wingetRepository, Version: o.Tag, Revision: o.Revision, ManifestAsset: releaseManifestFilename,
	}
	for _, kind := range []string{"installer", "version", "defaultLocale"} {
		schema := fmt.Sprintf(`{"type":"object","required":["PackageVersion","ManifestType"],"properties":{"PackageVersion":{"const":"1.2.3"},"ManifestType":{"const":%q}}}`, kind)
		require.NoError(t, os.WriteFile(filepath.Join(dir, "manifest."+kind+".1.28.0.json"), []byte(schema), 0o600))
	}
	const amd64 = "bifroest-windows-amd64-generic.msi"
	const arm64 = "bifroest-windows-arm64-generic.msi"
	metadata := make(map[string]wingetMSI)
	for _, x := range []struct{ file, arch, manifestArch, productCode, upgradeCode string }{
		{amd64, "amd64", "x64", "{94BBF102-620C-4D06-BB49-223E1CA264B6}", "{97B6B544-F748-4DC4-ACB3-78BB75F81B95}"},
		{arm64, "arm64", "arm64", "{8344057C-594E-4691-B696-8EBE36549E86}", "{5E43BA8D-64DE-4544-BC0D-B4F65FEC1BB5}"},
	} {
		path := filepath.Join(dir, x.file)
		require.NoError(t, os.WriteFile(path, []byte(x.file), 0o600))
		hash, err := wingetFileSHA256(path)
		require.NoError(t, err)
		manifest.Assets = append(manifest.Assets, releaseManifestAsset{Name: x.file, MediaType: "application/x-msi", Digest: "sha256:" + hash})
		manifest.Variants = append(manifest.Variants, releaseManifestVariant{Os: "windows", Architecture: x.arch, Edition: "generic", Installer: x.file})
		var msi wingetMSI
		require.NoError(t, yaml.Unmarshal(fmt.Appendf(nil, `Architecture: %s
InstallerType: wix
InstallerLocale: en-US
InstallerSha256: %s
ProductCode: '%s'
AppsAndFeaturesEntries:
- DisplayName: Engity's Bifröst
  Publisher: Engity GmbH
  DisplayVersion: 1.2.1023
  ProductCode: '%s'
  UpgradeCode: '%s'
`, x.manifestArch, strings.ToUpper(hash), x.productCode, x.productCode, x.upgradeCode), &msi))
		metadata[x.file] = msi
	}
	return o, manifest, metadata
}

func writeWinGetTestReleaseManifest(t *testing.T, dir string, m releaseManifest) {
	t.Helper()
	raw, err := json.Marshal(m)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(dir, releaseManifestFilename), raw, 0o600))
}

func TestWinGetRender(t *testing.T) {
	o, manifest, metadata := testWinGetInputs(t)
	t.Run("renders both scopes for each published MSI", func(t *testing.T) {
		writeWinGetTestReleaseManifest(t, o.ReleaseDir, manifest)
		o.Output = filepath.Join(t.TempDir(), "output")
		require.NoError(t, o.render(t.Context(), func(_ context.Context, path string) (wingetMSI, error) {
			return metadata[filepath.Base(path)], nil
		}))
		files, err := os.ReadDir(o.Output)
		require.NoError(t, err)
		require.Len(t, files, 3)
		raw, err := os.ReadFile(filepath.Join(o.Output, "Engity.Bifroest.installer.yaml"))
		require.NoError(t, err)
		var result struct {
			Installers []struct {
				Arch    string `yaml:"Architecture"`
				Scope   string `yaml:"Scope"`
				URL     string `yaml:"InstallerUrl"`
				Hash    string `yaml:"InstallerSha256"`
				Product string `yaml:"ProductCode"`
				Admin   string `yaml:"ElevationRequirement"`
				Switch  struct {
					Custom string `yaml:"Custom"`
				} `yaml:"InstallerSwitches"`
			} `yaml:"Installers"`
		}
		require.NoError(t, yaml.Unmarshal(raw, &result))
		require.Len(t, result.Installers, 4)
		for i, file := range []string{wingetMSIName("amd64"), wingetMSIName("arm64")} {
			machine, user := result.Installers[i*2], result.Installers[i*2+1]
			msi := metadata[file]
			for _, entry := range []int{i * 2, i*2 + 1} {
				installer := result.Installers[entry]
				require.Equal(t, msi.Architecture, installer.Arch)
				require.Equal(t, msi.InstallerSHA, installer.Hash)
				require.Equal(t, msi.ProductCode, installer.Product)
				require.Equal(t, "https://github.com/engity-com/bifroest/releases/download/v1.2.3/"+file, installer.URL)
			}
			require.Equal(t, "machine", machine.Scope)
			require.Equal(t, "elevationRequired", machine.Admin)
			require.Empty(t, machine.Switch.Custom)
			require.Equal(t, "user", user.Scope)
			require.Empty(t, user.Admin)
			require.Equal(t, "ALLUSERS=2 MSIINSTALLPERUSER=1", user.Switch.Custom)
		}
		require.Contains(t, string(raw), "DisplayVersion: 1.2.1023")
		for _, path := range []string{"Engity.Bifroest.yaml", "Engity.Bifroest.installer.yaml", "Engity.Bifroest.locale.en-US.yaml"} {
			content, err := os.ReadFile(filepath.Join(o.Output, path))
			require.NoError(t, err)
			require.Contains(t, string(content), "PackageVersion: 1.2.3")
		}
	})
	t.Run("does not inspect an MSI with mismatched digest", func(t *testing.T) {
		bad := manifest
		bad.Assets = append([]releaseManifestAsset(nil), manifest.Assets...)
		bad.Assets[0].Digest = "sha256:" + strings.Repeat("0", 64)
		writeWinGetTestReleaseManifest(t, o.ReleaseDir, bad)
		o.Output = filepath.Join(t.TempDir(), "output")
		err := o.render(t.Context(), func(context.Context, string) (wingetMSI, error) {
			t.Fatal("must not inspect unverified MSI bytes")
			return wingetMSI{}, nil
		})
		require.ErrorContains(t, err, "release manifest SHA-256")
		require.NoDirExists(t, o.Output)
	})
	t.Run("rejects unexpected Windows metadata", func(t *testing.T) {
		writeWinGetTestReleaseManifest(t, o.ReleaseDir, manifest)
		o.Output = filepath.Join(t.TempDir(), "output")
		err := o.render(t.Context(), func(_ context.Context, path string) (wingetMSI, error) {
			msi := metadata[filepath.Base(path)]
			msi.Apps[0].UpgradeCode = "{11111111-1111-1111-1111-111111111111}"
			return msi, nil
		})
		require.ErrorContains(t, err, "upgrade metadata")
		require.NoDirExists(t, o.Output)
	})
	t.Run("rejects an invalid manifest", func(t *testing.T) {
		require.Error(t, validateWingetManifest(o.SchemaDir, "version", []byte("PackageVersion: 9.9.9\nManifestType: version\n")))
	})
	t.Run("does not render a prerelease", func(t *testing.T) {
		o.Tag = "v1.2.3-beta1"
		require.ErrorContains(t, o.render(t.Context(), nil), "stable release")
	})
}

type wingetTestTransport func(*http.Request) (*http.Response, error)

func (transport wingetTestTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return transport(req)
}

func testWinGetHTTP(f func(*httptest.ResponseRecorder, *http.Request)) *http.Client {
	return &http.Client{Transport: wingetTestTransport(func(req *http.Request) (*http.Response, error) {
		w := httptest.NewRecorder()
		w.Header().Set("Content-Type", "application/json")
		f(w, req)
		resp := w.Result()
		resp.Request = req
		return resp, nil
	})}
}

func TestWinGetPrepare(t *testing.T) {
	render, releaseManifest, metadata := testWinGetInputs(t)
	writeWinGetTestReleaseManifest(t, render.ReleaseDir, releaseManifest)
	for _, test := range []struct {
		name, expected string
		draft          bool
		errorText      string
	}{
		{name: "published", expected: render.Revision},
		{name: "local preview resolves the revision"},
		{name: "draft", draft: true, errorText: "published stable release"},
		{name: "wrong revision", expected: strings.Repeat("b", 40), errorText: "expected revision"},
	} {
		t.Run(test.name, func(t *testing.T) {
			prepare := wingetPrepareOptions{Tag: render.Tag, Revision: test.expected, Output: filepath.Join(t.TempDir(), "output")}
			api := github.NewClient(testWinGetHTTP(func(w *httptest.ResponseRecorder, r *http.Request) {
				require.Equal(t, "Bearer read-token", r.Header.Get("Authorization"))
				switch r.URL.Path {
				case "/repos/engity-com/bifroest/releases/tags/v1.2.3":
					_, err := fmt.Fprintf(w, `{"tag_name":"v1.2.3","draft":%t,"published_at":"2026-12-11T12:34:56Z"}`, test.draft)
					require.NoError(t, err)
				case "/repos/engity-com/bifroest/commits/v1.2.3":
					_, err := fmt.Fprint(w, render.Revision)
					require.NoError(t, err)
				default:
					t.Fatalf("unexpected API request %s", r.URL)
				}
			})).WithAuthToken("read-token")
			calls := make(map[string]int)
			downloads := testWinGetHTTP(func(w *httptest.ResponseRecorder, r *http.Request) {
				require.Empty(t, r.Header.Get("Authorization"))
				name := filepath.Base(r.URL.Path)
				calls[name]++
				switch r.URL.Hostname() {
				case "github.com":
					require.Equal(t, wingetReleaseURL(render.Tag, name), r.URL.String())
				case "raw.githubusercontent.com":
					require.Equal(t, wingetSchemaSource+"/"+name, r.URL.String())
				default:
					t.Fatalf("unexpected download %s", r.URL)
				}
				raw, err := os.ReadFile(filepath.Join(render.ReleaseDir, name))
				require.NoError(t, err)
				_, err = w.Write(raw)
				require.NoError(t, err)
			})
			err := prepare.prepare(t.Context(), api, downloads, func(_ context.Context, path string) (wingetMSI, error) {
				require.NotEmpty(t, metadata[filepath.Base(path)])
				return metadata[filepath.Base(path)], nil
			})
			if test.errorText != "" {
				require.ErrorContains(t, err, test.errorText)
				require.Empty(t, calls)
				require.NoDirExists(t, prepare.Output)
				return
			}
			require.NoError(t, err)
			require.Equal(t, map[string]int{
				releaseManifestFilename: 1, wingetMSIName("amd64"): 1, wingetMSIName("arm64"): 1,
				wingetSchemaFile("installer"): 1, wingetSchemaFile("defaultLocale"): 1, wingetSchemaFile("version"): 1,
			}, calls)
			body, err := os.ReadFile(filepath.Join(prepare.Output, wingetPackage+".installer.yaml"))
			require.NoError(t, err)
			require.Contains(t, string(body), "ReleaseDate: 2026-12-11")
		})
	}
}

func TestWinGetSubmit(t *testing.T) {
	base, baseTree := strings.Repeat("a", 40), strings.Repeat("b", 40)
	newTree, commit := strings.Repeat("c", 40), strings.Repeat("d", 40)
	oldBase, advancedBase := strings.Repeat("e", 40), strings.Repeat("f", 40)
	const upstream = "/repos/microsoft/winget-pkgs"
	const fork = "/repos/engity-com/winget-pkgs"
	const path = wingetPath + "/1.2.3/"
	const head = "engity-com:engity-bot/bifroest-1.2.3"
	const syncPath = fork + "/merge-upstream"
	const submitted = "WinGet PR: https://example.invalid/new"
	newWrites := map[string]int{fork + "/git/trees": 1, fork + "/git/commits": 1, fork + "/git/refs": 1, upstream + "/pulls": 1}
	syncedWrites := maps.Clone(newWrites)
	syncedWrites[syncPath] = 1
	syncOnly := map[string]int{syncPath: 1}
	for _, test := range []struct {
		mode, message string
		fail          bool
		writes        map[string]int
	}{
		{"new", submitted, false, newWrites},
		{"stale-fork", submitted, false, syncedWrites},
		{"upstream-advanced", submitted, false, syncedWrites},
		{"concurrent-sync", submitted, false, syncedWrites},
		{"published-during-sync", "already present in the WinGet catalog", false, syncOnly},
		{"fork-diverged", "not a clean upstream ancestor", true, nil},
		{"sync-conflict", "sync WinGet fork", true, syncOnly},
		{"sync-did-not-advance", "did not advance after sync", true, syncOnly},
		{"wrong-user", "must belong to engity-bot", true, nil},
		{"initial-pending", "initial package PR must be merged", true, nil},
		{"open", "WinGet PR already submitted", false, nil},
		{"other-open", "WinGet PR already submitted", false, nil},
		{"catalog", "already present in the WinGet catalog", false, nil},
		{"closed", "closed without merging", true, nil},
		{"retry", submitted, false, map[string]int{upstream + "/pulls": 1}},
		{"collision", "contains different manifests", true, nil},
		{"wrong-manifests", "does not match the requested package version", true, nil},
	} {
		t.Run(test.mode, func(t *testing.T) {
			forkBase, syncedBase := base, base
			switch test.mode {
			case "stale-fork", "fork-diverged", "sync-conflict", "concurrent-sync":
				forkBase = oldBase
			case "upstream-advanced", "published-during-sync":
				forkBase, syncedBase = oldBase, advancedBase
			case "sync-did-not-advance":
				forkBase, syncedBase = oldBase, oldBase
			}
			dir := t.TempDir()
			contents := make(map[string]string)
			for _, file := range wingetManifests {
				version := "1.2.3"
				if test.mode == "wrong-manifests" {
					version = "9.9.9"
				}
				content := fmt.Sprintf("PackageIdentifier: Engity.Bifroest\nPackageVersion: %s\nManifestType: %s\nManifestVersion: 1.28.0\n", version, file.kind)
				contents[path+file.name] = content
				require.NoError(t, os.WriteFile(filepath.Join(dir, file.name), []byte(content), 0o600))
			}
			writes := make(map[string]int)
			catalogReads := 0
			client := github.NewClient(testWinGetHTTP(func(w *httptest.ResponseRecorder, r *http.Request) {
				require.Equal(t, "Bearer write-token", r.Header.Get("Authorization"))
				if r.Method == http.MethodPost {
					writes[r.URL.Path]++
				}
				send := func(body any) { require.NoError(t, json.NewEncoder(w).Encode(body)) }
				decode := func(body any) { require.NoError(t, json.NewDecoder(r.Body).Decode(body)) }
				switch r.Method + " " + r.URL.Path {
				case "GET /user":
					login := wingetBot
					if test.mode == "wrong-user" {
						login = "somebody-else"
					}
					send(github.User{Login: github.String(login)})
				case "GET " + upstream + "/pulls":
					require.Equal(t, head, r.URL.Query().Get("head"))
					require.Equal(t, "all", r.URL.Query().Get("state"))
					pulls := []github.PullRequest{}
					switch test.mode {
					case "open", "closed":
						pulls = append(pulls, github.PullRequest{State: github.String(test.mode), HTMLURL: github.String("https://example.invalid/previous")})
					}
					send(pulls)
				case "GET " + upstream + "/git/ref/heads/master":
					send(github.Reference{Object: &github.GitObject{SHA: github.String(base)}})
				case "GET " + upstream + "/contents/" + wingetPath:
					catalogReads++
					catalogBase := base
					if catalogReads == 2 {
						require.NotEqual(t, base, syncedBase)
						catalogBase = syncedBase
					}
					require.Equal(t, catalogBase, r.URL.Query().Get("ref"))
					if test.mode == "initial-pending" {
						w.WriteHeader(http.StatusNotFound)
						return
					}
					version := "1.2.2"
					if test.mode == "catalog" || (test.mode == "published-during-sync" && catalogReads == 2) {
						version = "1.2.3"
					}
					send([]github.RepositoryContent{{Type: github.String("dir"), Name: github.String(version)}})
				case "GET /search/issues":
					issues := []*github.Issue{}
					if test.mode == "other-open" {
						issues = append(issues, &github.Issue{Title: github.String("Update: Engity.Bifroest to 1.2.3"), HTMLURL: github.String("https://example.invalid/other")})
					}
					send(github.IssuesSearchResult{Issues: issues})
				case "GET " + fork + "/git/ref/heads/engity-bot/bifroest-1.2.3":
					if test.mode == "retry" || test.mode == "collision" {
						send(github.Reference{Object: &github.GitObject{SHA: github.String(commit)}})
					} else {
						w.WriteHeader(http.StatusNotFound)
					}
				case "GET " + fork + "/git/ref/heads/master":
					sha := forkBase
					if writes[syncPath] != 0 {
						sha = syncedBase
					}
					send(github.Reference{Object: &github.GitObject{SHA: github.String(sha)}})
				case "GET " + upstream + "/compare/master..." + oldBase:
					require.Equal(t, "1", r.URL.Query().Get("per_page"))
					require.Zero(t, writes[syncPath])
					status := "behind"
					if test.mode == "fork-diverged" {
						status = "diverged"
					}
					send(github.CommitsComparison{Status: github.String(status)})
				case "GET " + upstream + "/compare/master..." + advancedBase:
					require.Equal(t, 1, writes[syncPath])
					send(github.CommitsComparison{Status: github.String("identical")})
				case "POST " + syncPath:
					var body github.RepoMergeUpstreamRequest
					decode(&body)
					require.Equal(t, wingetBase, body.GetBranch())
					if test.mode == "sync-conflict" {
						w.WriteHeader(http.StatusConflict)
						return
					}
					mergeType := "fast-forward"
					if test.mode == "concurrent-sync" {
						mergeType = "none"
					}
					send(github.RepoMergeUpstreamResult{MergeType: github.String(mergeType)})
				case "GET " + upstream + "/compare/" + base + "..." + head:
					diff := github.CommitsComparison{AheadBy: github.Int(1)}
					for filename := range contents {
						diff.Files = append(diff.Files, &github.CommitFile{Filename: github.String(filename), Status: github.String("added")})
					}
					send(diff)
				case "GET " + fork + "/git/commits/" + syncedBase:
					send(github.Commit{Tree: &github.Tree{SHA: github.String(baseTree)}})
				case "POST " + fork + "/git/trees":
					var body struct {
						Base string             `json:"base_tree"`
						Tree []github.TreeEntry `json:"tree"`
					}
					decode(&body)
					require.Equal(t, baseTree, body.Base)
					actual := make(map[string]string)
					for _, file := range body.Tree {
						require.Equal(t, "100644", file.GetMode())
						require.Equal(t, "blob", file.GetType())
						actual[file.GetPath()] = file.GetContent()
					}
					require.Equal(t, contents, actual)
					send(github.Tree{SHA: github.String(newTree)})
				case "POST " + fork + "/git/commits":
					var body struct {
						Tree    string
						Parents []string
						Author  github.CommitAuthor
					}
					decode(&body)
					require.Equal(t, newTree, body.Tree)
					require.Equal(t, []string{syncedBase}, body.Parents)
					require.Equal(t, wingetBotEmail, body.Author.GetEmail())
					send(github.Commit{SHA: github.String(commit)})
				case "POST " + fork + "/git/refs":
					var body struct{ Ref, SHA string }
					decode(&body)
					require.Equal(t, "refs/heads/engity-bot/bifroest-1.2.3", body.Ref)
					require.Equal(t, commit, body.SHA)
					send(github.Reference{})
				case "POST " + upstream + "/pulls":
					var body github.NewPullRequest
					decode(&body)
					require.Equal(t, head, *body.Head)
					require.Equal(t, "master", *body.Base)
					require.Equal(t, "Update: Engity.Bifroest to 1.2.3", *body.Title)
					require.Contains(t, *body.Body, "> [!TIP]\n"+
						"> Post-install smoke test: run `bifroest.exe version` (exit code `0`). Running `bifroest.exe` without a subcommand intentionally exits with code `1`.")
					send(github.PullRequest{HTMLURL: github.String("https://example.invalid/new")})
				default:
					if filename, ok := strings.CutPrefix(r.URL.Path, fork+"/contents/"); ok && r.Method == http.MethodGet {
						require.Equal(t, commit, r.URL.Query().Get("ref"))
						content, ok := contents[filename]
						require.True(t, ok)
						if test.mode == "collision" {
							content = "other content"
						}
						send(github.RepositoryContent{Content: github.String(base64.StdEncoding.EncodeToString([]byte(content))), Encoding: github.String("base64")})
						return
					}
					t.Fatalf("unexpected API request: %s %s", r.Method, r.URL)
				}
			})).WithAuthToken("write-token")
			o := wingetSubmitOptions{Tag: "v1.2.3", Manifests: dir}
			message, err := o.submit(t.Context(), client)
			if test.fail {
				require.ErrorContains(t, err, test.message)
			} else {
				require.NoError(t, err)
				require.Contains(t, message, test.message)
			}
			require.True(t, maps.Equal(test.writes, writes), "expected writes %v, got %v", test.writes, writes)
			if test.mode == "upstream-advanced" || test.mode == "published-during-sync" {
				require.Equal(t, 2, catalogReads)
			}
		})
	}
}
