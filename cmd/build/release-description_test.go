package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/google/go-github/v65/github"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/html"
)

func testReleaseDescriptionSource() releaseDescriptionSource {
	manifest := releaseManifest{
		SchemaVersion: 2, Project: "owner/repository", Version: "v1.2.3-beta1", Registry: "ghcr.io/owner/repository",
		ManifestAsset: releaseManifestFilename, ChecksumAsset: "bifroest-checksums.txt",
	}
	for _, platform := range []string{"linux/amd64/generic", "linux/amd64/extended", "linux/arm64/generic", "darwin/arm64/generic", "windows/amd64/generic", "darwin/amd64/generic"} {
		parts := strings.Split(platform, "/")
		name := "bifroest-" + strings.ReplaceAll(platform, "/", "-")
		archive := name + ".tgz"
		if parts[0] == "windows" {
			archive = name + ".zip"
		}
		variant := releaseManifestVariant{Os: parts[0], Architecture: parts[1], Edition: parts[2], Archive: archive,
			Sboms: releaseManifestVariantSboms{Archive: &releaseManifestSbomFiles{Spdx: archive + ".spdx.json", CycloneDx: archive + ".cdx.json"}},
		}
		names := []string{archive, variant.Sboms.Archive.Spdx, variant.Sboms.Archive.CycloneDx}
		if parts[0] == "windows" || parts[0] == "darwin" {
			extension := ".msi"
			if parts[0] == "darwin" {
				extension = ".pkg"
			}
			variant.Installer = name + extension
			variant.Sboms.Installer = &releaseManifestSbomFiles{Spdx: variant.Installer + ".spdx.json", CycloneDx: variant.Installer + ".cdx.json"}
			names = append(names, variant.Installer, variant.Sboms.Installer.Spdx, variant.Sboms.Installer.CycloneDx)
		}
		if parts[0] != "darwin" {
			variant.Image = &releaseManifestVariantImage{Tag: manifest.Registry + ":" + parts[2] + "-1.2.3-beta1"}
			variant.Sboms.Image = &releaseManifestSbomFiles{Spdx: name + "-image.spdx.json", CycloneDx: name + "-image.cdx.json"}
			names = append(names, variant.Sboms.Image.Spdx, variant.Sboms.Image.CycloneDx)
		}
		for _, name := range names {
			manifest.Assets = append(manifest.Assets, releaseManifestAsset{Name: name, Digest: "sha256:" + strings.Repeat("a", 64)})
		}
		manifest.Variants = append(manifest.Variants, variant)
	}
	source := releaseDescriptionSource{Manifest: manifest, Release: &github.RepositoryRelease{
		ID: github.Int64(100), TagName: github.String(manifest.Version), Prerelease: github.Bool(true),
		Body: github.String("Manual notes\n\n" + releaseArtifactsPlaceholder + "\n\nMore notes"),
	}}
	source.Release.Assets = append(source.Release.Assets,
		&github.ReleaseAsset{ID: github.Int64(1), Name: github.String(manifest.ManifestAsset)},
		&github.ReleaseAsset{ID: github.Int64(2), Name: github.String(manifest.ChecksumAsset)})
	for index, asset := range manifest.Assets {
		source.Release.Assets = append(source.Release.Assets, &github.ReleaseAsset{ID: github.Int64(int64(index + 3)), Name: github.String(asset.Name)})
	}
	return source
}

func TestReleaseDescriptionRendersOnePackageMatrixWithoutSBOMLinks(t *testing.T) {
	source := testReleaseDescriptionSource()
	require.NoError(t, validateReleaseDescriptionSource(source, "owner/repository", "v1.2.3-beta1"))
	view, err := newReleaseDescriptionView(source)
	require.NoError(t, err)
	fragment := renderReleaseDescription(view)
	require.Contains(t, fragment, "## Downloads")
	require.Contains(t, fragment, "## Docker/OCI images")
	require.NotContains(t, fragment, "## Windows MSI installers")
	require.NotContains(t, fragment, "## Helm chart")
	require.NotContains(t, fragment, "Reference</th>")
	require.NotContains(t, fragment, "onclick")
	require.NotContains(t, fragment, "<svg")
	require.NotContains(t, fragment, "style=")
	require.Contains(t, fragment, "<th align=\"center\">Linux</th><th align=\"center\">macOS</th><th align=\"center\">Windows</th>")
	require.Equal(t, 1, strings.Count(fragment, "<table>"))
	require.NotContains(t, fragment, "colspan")
	require.Contains(t, fragment, "Generic | Extended")
	require.Contains(t, fragment, `title="Download Bifröst Generic MSI installer for Windows amd64"`)
	for _, arch := range []string{"amd64", "arm64"} {
		require.Contains(t, fragment, `title="Download Bifröst Generic PKG installer for macOS `+arch+`"`)
		require.Contains(t, fragment, `title="Download Bifröst Generic TGZ package for macOS `+arch+`"`)
	}
	require.Contains(t, fragment, `title="Download Bifröst Generic ZIP package for Windows amd64"`)
	require.Contains(t, fragment, `title="Download Bifröst Extended TGZ package for Linux amd64"`)
	require.Contains(t, fragment, `title="Bifröst is not available as Extended edition on Windows amd64"`)
	require.NotContains(t, fragment, "Unversioned tags")
	require.NotContains(t, fragment, "current stable release")
	require.Equal(t, []string{"docker pull ghcr.io/owner/repository:generic-1.2.3-beta1", "docker pull ghcr.io/owner/repository:extended-1.2.3-beta1"}, view.PullCommands)
	require.Equal(t, 2, strings.Count(fragment, "docker pull "))
	for _, variant := range source.Manifest.Variants {
		for _, name := range releaseDescriptionPackageNames(variant) {
			require.Contains(t, fragment, "/releases/download/v1.2.3-beta1/"+name)
		}
	}
	require.NotContains(t, fragment, ".spdx.json")
	require.NotContains(t, fragment, ".cdx.json")
	require.NotContains(t, fragment, "SPDX")
	require.NotContains(t, fragment, "CycloneDX")
	require.Contains(t, fragment, "https://bifroest.engity.org/v1.2.3-beta1/setup/docker/")
	var preview bytes.Buffer
	require.NoError(t, renderReleaseDescriptionPreview(&preview, view))
	require.Contains(t, preview.String(), "No GitHub release was changed")
	require.Contains(t, preview.String(), strings.ReplaceAll(string(view.DownloadTable), releaseDescriptionIconBaseURL, ""))
	require.Contains(t, preview.String(), "img-src 'self'")
	require.NotContains(t, preview.String(), releaseDescriptionIconBaseURL)
	require.NotContains(t, preview.String(), "data:")
	require.NotContains(t, preview.String(), "Unversioned tags")
	require.Equal(t, 2, strings.Count(preview.String(), "docker pull "))
	require.NotContains(t, fragment, "data:")
	_, err = html.Parse(strings.NewReader(preview.String()))
	require.NoError(t, err)
}

func TestReleaseDescriptionTablesUseGitHubCompatibleIconsAndAlignment(t *testing.T) {
	view, err := newReleaseDescriptionView(testReleaseDescriptionSource())
	require.NoError(t, err)
	document, err := html.Parse(strings.NewReader(string(view.DownloadTable)))
	require.NoError(t, err)
	var actual [][][]string
	for node := range document.Descendants() {
		if node.Type != html.ElementNode || node.Data != "tr" || node.Parent.Data != "tbody" {
			continue
		}
		var row [][]string
		for cell := range node.ChildNodes() {
			if cell.Type != html.ElementNode {
				continue
			}
			attributes := releaseDescriptionTestAttributes(cell)
			if cell == node.FirstChild {
				require.Equal(t, "left", attributes["align"])
				continue
			}
			require.Equal(t, "center", attributes["align"])
			var icons []string
			var halves [2][]*html.Node
			side := 0
			for child := range cell.ChildNodes() {
				if child.Type == html.TextNode {
					require.Empty(t, strings.TrimSpace(child.Data), "spacing must use fixed-size images, not text glyphs")
				}
			}
			for image := range cell.Descendants() {
				if image.Type == html.ElementNode && image.Data == "img" {
					filename := strings.TrimPrefix(releaseDescriptionTestAttributes(image)["src"], releaseDescriptionIconBaseURL)
					icons = append(icons, filename)
					if filename == releaseDescriptionSeparatorIconFilename {
						side++
						continue
					}
					require.Less(t, side, len(halves))
					halves[side] = append(halves[side], image)
				}
			}
			require.Equal(t, 1, side)
			require.Equal(t, releaseDescriptionTestCenteredHalfWidth(t, halves[0]), releaseDescriptionTestCenteredHalfWidth(t, halves[1]))
			row = append(row, icons)
		}
		actual = append(actual, row)
	}
	require.Equal(t, [][][]string{
		{
			{"tgz.github.svg", "separator.svg", "tgz.github.svg"},
			{"pkg.github.svg", "tgz.github.svg", "separator.svg", "empty.svg", "unavailable.svg", "empty.svg"},
			{"msi.github.svg", "zip.github.svg", "separator.svg", "empty.svg", "unavailable.svg", "empty.svg"},
		},
		{
			{"tgz.github.svg", "separator.svg", "unavailable.svg"},
			{"pkg.github.svg", "tgz.github.svg", "separator.svg", "empty.svg", "unavailable.svg", "empty.svg"},
			{"empty.svg", "unavailable.svg", "empty.svg", "separator.svg", "empty.svg", "unavailable.svg", "empty.svg"},
		},
	}, actual)

	// This includes the legend, not just the table: every unlinked image needs
	// a picture wrapper to stop GitHub from linking to the image itself.
	document, err = html.Parse(strings.NewReader(renderReleaseDescription(view)))
	require.NoError(t, err)
	for node := range document.Descendants() {
		if node.Type != html.ElementNode || node.Data != "img" {
			continue
		}
		attributes := releaseDescriptionTestAttributes(node)
		if attributes["src"] == releaseDescriptionEmptyIconURL {
			require.Equal(t, "8", attributes["width"], "a spare 16 px slot is split into two 8 px spacers")
		} else {
			require.Equal(t, "16", attributes["width"])
		}
		require.Equal(t, "16", attributes["height"])
		require.NotContains(t, attributes, "align")
		require.Contains(t, attributes, "alt")
		filename := strings.TrimPrefix(attributes["src"], releaseDescriptionIconBaseURL)
		switch filename {
		case releaseDescriptionUnavailableIconFilename:
			require.Equal(t, "picture", node.Parent.Data)
			if attributes["title"] != "" {
				require.Regexp(t, `^Bifröst is not available as (Generic|Extended) edition on (Linux|macOS|Windows) (amd64|arm64)$`, attributes["title"])
				require.Equal(t, attributes["title"], attributes["aria-label"])
			}
		case releaseDescriptionEmptyIconFilename, releaseDescriptionSeparatorIconFilename:
			require.Equal(t, "picture", node.Parent.Data)
			require.Equal(t, "true", attributes["aria-hidden"])
		default:
			require.Contains(t, []string{"msi.github.svg", "pkg.github.svg", "zip.github.svg", "tgz.github.svg"}, filename)
			require.Equal(t, "a", node.Parent.Data)
			link := releaseDescriptionTestAttributes(node.Parent)
			require.Regexp(t, `^Download Bifröst (Generic|Extended) (MSI installer|PKG installer|ZIP package|TGZ package) for (Linux|macOS|Windows) (amd64|arm64)$`, link["title"])
			require.Equal(t, link["title"], link["aria-label"])
			require.Equal(t, link["title"], attributes["title"])
			require.NotEmpty(t, attributes["alt"])
		}
	}
}

func releaseDescriptionTestCenteredHalfWidth(t *testing.T, images []*html.Node) int {
	t.Helper()
	require.NotEmpty(t, images)
	totalWidth := 0
	for _, image := range images {
		width, err := strconv.Atoi(releaseDescriptionTestAttributes(image)["width"])
		require.NoError(t, err)
		totalWidth += width
	}
	paddingWidth := func(image *html.Node) int {
		attributes := releaseDescriptionTestAttributes(image)
		if attributes["src"] != releaseDescriptionEmptyIconURL {
			return 0
		}
		width, err := strconv.Atoi(attributes["width"])
		require.NoError(t, err)
		return width
	}
	require.Equal(t, paddingWidth(images[0]), paddingWidth(images[len(images)-1]), "visible icons must have equal padding on both sides")
	return totalWidth
}

func releaseDescriptionTestAttributes(node *html.Node) map[string]string {
	attributes := make(map[string]string)
	for _, attribute := range node.Attr {
		attributes[attribute.Key] = attribute.Val
	}
	return attributes
}

func TestReleaseDescriptionPackageFormats(t *testing.T) {
	for _, name := range []string{"a.tgz", "a.tar.gz", "a.zip", "a.msi", "a.pkg", "a.deb", "a.rpm", "a.pkg.tar.zst", "a.apk"} {
		t.Run(name, func(t *testing.T) {
			filename, format, err := releaseDescriptionPackageIcon(name)
			require.NoError(t, err)
			expected := strings.ToLower(format) + ".github.svg"
			if format == "Arch" {
				expected = "archlinux.github.svg"
			}
			require.Equal(t, expected, filename)
			raw, err := readReleaseDescriptionIcon(filename)
			require.NoError(t, err)
			require.Contains(t, string(raw), `width="16" height="16"`)
		})
	}
	_, _, err := releaseDescriptionPackageIcon("a.unknown")
	require.ErrorContains(t, err, "unsupported release package format")
}

func TestReleaseDescriptionUsesOnlyTheRequiredSlotsAndIsOrderIndependent(t *testing.T) {
	source := testReleaseDescriptionSource()
	for i := range source.Manifest.Variants {
		source.Manifest.Variants[i].Installer = ""
		source.Manifest.Variants[i].Sboms.Installer = nil
	}
	first, err := newReleaseDescriptionView(source)
	require.NoError(t, err)
	require.NotContains(t, string(first.DownloadTable), "empty.svg")
	require.NotContains(t, string(first.DownloadTable), "msi.github.svg")
	require.NotContains(t, string(first.DownloadTable), "pkg.github.svg")

	for left, right := 0, len(source.Manifest.Variants)-1; left < right; left, right = left+1, right-1 {
		source.Manifest.Variants[left], source.Manifest.Variants[right] = source.Manifest.Variants[right], source.Manifest.Variants[left]
	}
	second, err := newReleaseDescriptionView(source)
	require.NoError(t, err)
	require.Equal(t, first, second)
}

func TestReleaseDescriptionDoesNotInventPKGsForHistoricalManifests(t *testing.T) {
	for _, schema := range []int{1, 2} {
		t.Run(strconv.Itoa(schema), func(t *testing.T) {
			source := testReleaseDescriptionSource()
			source.Manifest.SchemaVersion = schema
			removed := map[string]bool{}
			for i := range source.Manifest.Variants {
				v := &source.Manifest.Variants[i]
				if v.Os != "darwin" {
					continue
				}
				for _, name := range []string{v.Installer, v.Sboms.Installer.Spdx, v.Sboms.Installer.CycloneDx} {
					removed[name] = true
				}
				v.Installer, v.Sboms.Installer = "", nil
			}
			source.Manifest.Assets = slices.DeleteFunc(source.Manifest.Assets, func(a releaseManifestAsset) bool { return removed[a.Name] })
			source.Release.Assets = slices.DeleteFunc(source.Release.Assets, func(a *github.ReleaseAsset) bool { return removed[a.GetName()] })
			require.NoError(t, validateReleaseDescriptionSource(source, "owner/repository", source.Manifest.Version))
			view, err := newReleaseDescriptionView(source)
			require.NoError(t, err)
			fragment := renderReleaseDescription(view)
			require.NotContains(t, fragment, ".pkg")
			require.NotContains(t, fragment, "pkg.github.svg")
			require.Contains(t, fragment, "MSI installer for Windows amd64")
			for _, arch := range []string{"amd64", "arm64"} {
				require.Contains(t, fragment, "bifroest-darwin-"+arch+"-generic.tgz")
			}
		})
	}
}

func TestReleaseDescriptionDoesNotInventDownloadsForMissingArchitectures(t *testing.T) {
	source := testReleaseDescriptionSource()
	variant := source.Manifest.Variants[0]
	variant.Architecture = "386"
	variant.Archive = "bifroest-linux-386-generic.tgz"
	source.Manifest.Variants = append(source.Manifest.Variants, variant)
	view, err := newReleaseDescriptionView(source)
	require.NoError(t, err)
	document, err := html.Parse(strings.NewReader(string(view.DownloadTable)))
	require.NoError(t, err)
	for node := range document.Descendants() {
		if node.Type != html.ElementNode || node.Data != "tr" || node.Parent.Data != "tbody" {
			continue
		}
		code := node.FirstChild.FirstChild
		require.Equal(t, "386", code.FirstChild.Data)
		require.Equal(t, 1, strings.Count(string(view.DownloadTable), "/"+variant.Archive+`"`))
		lastCell := node.LastChild
		var icons []string
		for child := range lastCell.Descendants() {
			if child.Type == html.ElementNode && child.Data == "a" {
				t.Fatal("missing Windows 386 variants must not contain download links")
			}
			if child.Type == html.ElementNode && child.Data == "img" {
				icons = append(icons, strings.TrimPrefix(releaseDescriptionTestAttributes(child)["src"], releaseDescriptionIconBaseURL))
			}
		}
		require.Equal(t, []string{"empty.svg", "unavailable.svg", "empty.svg", "separator.svg", "empty.svg", "unavailable.svg", "empty.svg"}, icons)
		return
	}
	t.Fatal("no architecture rows rendered")
}

func TestReleaseDescriptionIncludesHelmOnlyForPublishedMatchingChart(t *testing.T) {
	source := testReleaseDescriptionSource()
	source.Manifest.Chart = &releaseManifestChart{Version: "1.2.3-beta1", Asset: "bifroest-1.2.3-beta1.tgz"}
	source.Manifest.Assets = append(source.Manifest.Assets, releaseManifestAsset{Name: source.Manifest.Chart.Asset, Digest: "sha256:" + strings.Repeat("a", 64)})
	source.Release.Assets = append(source.Release.Assets, &github.ReleaseAsset{Name: github.String(source.Manifest.Chart.Asset)})
	require.NoError(t, validateReleaseDescriptionSource(source, "owner/repository", source.Manifest.Version))
	view, err := newReleaseDescriptionView(source)
	require.NoError(t, err)
	fragment := renderReleaseDescription(view)
	require.Contains(t, fragment, "## Helm chart")
	require.Contains(t, fragment, "helm pull oci://ghcr.io/owner/repository --version 1.2.3-beta1")
	require.NotContains(t, fragment, "--version latest")
	source.Manifest.Chart.Version = "1.2.4"
	require.ErrorContains(t, validateReleaseDescriptionSource(source, "owner/repository", source.Manifest.Version), "chart version")
}

func TestReleaseDescriptionManifestValidation(t *testing.T) {
	for _, test := range []struct {
		name   string
		modify func(*releaseDescriptionSource)
	}{
		{"schema", func(s *releaseDescriptionSource) { s.Manifest.SchemaVersion = 99 }},
		{"project", func(s *releaseDescriptionSource) { s.Manifest.Project = "another/project" }},
		{"version", func(s *releaseDescriptionSource) { s.Manifest.Version = "v1.2.4" }},
		{"draft", func(s *releaseDescriptionSource) { s.Release.Draft = github.Bool(true) }},
		{"prerelease", func(s *releaseDescriptionSource) { s.Release.Prerelease = github.Bool(false) }},
		{"registry", func(s *releaseDescriptionSource) { s.Manifest.Registry = "evil.example/image" }},
		{"missing asset", func(s *releaseDescriptionSource) { s.Release.Assets = s.Release.Assets[1:] }},
		{"duplicate asset", func(s *releaseDescriptionSource) { s.Release.Assets = append(s.Release.Assets, s.Release.Assets[0]) }},
		{"unexpected asset", func(s *releaseDescriptionSource) {
			s.Release.Assets = append(s.Release.Assets, &github.ReleaseAsset{Name: github.String("unexpected.txt")})
		}},
		{"unknown archive", func(s *releaseDescriptionSource) { s.Manifest.Variants[0].Archive = "missing.tgz" }},
		{"unknown SBOM", func(s *releaseDescriptionSource) { s.Manifest.Variants[0].Sboms.Archive.Spdx = "missing.json" }},
		{"missing SBOM", func(s *releaseDescriptionSource) { s.Manifest.Variants[0].Sboms.Archive = nil }},
		{"image without SBOM", func(s *releaseDescriptionSource) { s.Manifest.Variants[0].Sboms.Image = nil }},
		{"SBOM without image", func(s *releaseDescriptionSource) { s.Manifest.Variants[0].Image = nil }},
		{"installer without SBOM", func(s *releaseDescriptionSource) { s.Manifest.Variants[4].Sboms.Installer = nil }},
		{"SBOM without installer", func(s *releaseDescriptionSource) { s.Manifest.Variants[4].Installer = "" }},
		{"unknown installer", func(s *releaseDescriptionSource) { s.Manifest.Variants[4].Installer = "missing.msi" }},
		{"PKG without SBOM", func(s *releaseDescriptionSource) { s.Manifest.Variants[3].Sboms.Installer = nil }},
		{"PKG with wrong format", func(s *releaseDescriptionSource) { s.Manifest.Variants[3].Installer = s.Manifest.Variants[4].Installer }},
		{"invalid installer platform", func(s *releaseDescriptionSource) { s.Manifest.Variants[4].Os = "darwin" }},
		{"duplicate variant", func(s *releaseDescriptionSource) {
			s.Manifest.Variants = append(s.Manifest.Variants, s.Manifest.Variants[0])
		}},
		{"no variants", func(s *releaseDescriptionSource) { s.Manifest.Variants = nil }},
		{"platform", func(s *releaseDescriptionSource) { s.Manifest.Variants[0].Os = "<script>" }},
		{"architecture", func(s *releaseDescriptionSource) { s.Manifest.Variants[0].Architecture = "unknown" }},
		{"edition", func(s *releaseDescriptionSource) { s.Manifest.Variants[0].Edition = "unknown" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			source := testReleaseDescriptionSource()
			test.modify(&source)
			require.Error(t, validateReleaseDescriptionSource(source, "owner/repository", "v1.2.3-beta1"))
		})
	}
	source := testReleaseDescriptionSource()
	source.Manifest.SchemaVersion = 1
	require.NoError(t, validateReleaseDescriptionSource(source, "owner/repository", source.Manifest.Version))
}

type releaseDescriptionTestAPI struct {
	sync.Mutex
	source        releaseDescriptionSource
	requests      []string
	patches       []map[string]json.RawMessage
	getCount      int
	currentBody   string
	currentBroken bool
}

func (api *releaseDescriptionTestAPI) serve(response http.ResponseWriter, request *http.Request) {
	api.Lock()
	defer api.Unlock()
	api.requests = append(api.requests, request.Method+" "+request.URL.RequestURI())
	response.Header().Set("Content-Type", "application/json")
	switch request.Method + " " + request.URL.Path {
	case "GET /repos/owner/repository/releases/tags/v1.2.3-beta1":
		release := *api.source.Release
		api.getCount++
		if api.getCount > 1 && api.currentBody != "" {
			release.Body = github.String(api.currentBody)
		}
		if api.currentBroken && api.getCount > 1 {
			release.Draft = github.Bool(true)
		}
		release.Assets = nil // Require the caller to use the paginated inventory.
		_ = json.NewEncoder(response).Encode(&release)
	case "GET /repos/owner/repository/releases/100/assets":
		page, _ := strconv.Atoi(request.URL.Query().Get("page"))
		if page < 1 {
			page = 1
		}
		start := (page - 1) * 100
		end := min(start+100, len(api.source.Release.Assets))
		if end < len(api.source.Release.Assets) {
			response.Header().Set("Link", fmt.Sprintf(`<http://%s%s?page=%d&per_page=100>; rel="next"`, request.Host, request.URL.Path, page+1))
		}
		_ = json.NewEncoder(response).Encode(api.source.Release.Assets[start:end])
	case "GET /repos/owner/repository/releases/assets/1":
		_ = json.NewEncoder(response).Encode(api.source.Manifest)
	case "PATCH /repos/owner/repository/releases/100":
		var body map[string]json.RawMessage
		if err := json.NewDecoder(request.Body).Decode(&body); err != nil {
			http.Error(response, err.Error(), http.StatusBadRequest)
			return
		}
		api.patches = append(api.patches, body)
		var description string
		_ = json.Unmarshal(body["body"], &description)
		api.source.Release.Body = github.String(description)
		api.currentBody = description
		_ = json.NewEncoder(response).Encode(api.source.Release)
	default:
		http.Error(response, "unexpected API request", http.StatusNotFound)
	}
}

func TestReleaseDescriptionPreviewIsReadOnlyAndPaginatesAssets(t *testing.T) {
	source := testReleaseDescriptionSource()
	for index := 0; index < 105; index++ {
		name := fmt.Sprintf("extra-notice-%03d.txt", index)
		source.Manifest.Assets = append(source.Manifest.Assets, releaseManifestAsset{Name: name, Digest: "sha256:" + strings.Repeat("a", 64)})
		source.Release.Assets = append(source.Release.Assets, &github.ReleaseAsset{Name: github.String(name)})
	}
	api := &releaseDescriptionTestAPI{source: source}
	client := newDependencyTestGitHubClient(t, api.serve)
	repository := newDependencyTestRepo(client)
	options := &releaseDescriptionOptions{repository: repository, tag: "1.2.3-beta1", output: t.TempDir()}
	require.NoError(t, options.run(t.Context(), false))
	api.Lock()
	defer api.Unlock()
	require.Empty(t, api.patches)
	require.Contains(t, strings.Join(api.requests, "\n"), "page=2")
	for _, request := range api.requests {
		require.True(t, strings.HasPrefix(request, "GET "), request)
	}
	for _, name := range append([]string{"preview.html", "artifacts.md", "release-notes.md", "release.json", releaseManifestFilename}, releaseDescriptionIconFilenames...) {
		require.FileExists(t, filepath.Join(options.output, name))
	}
	for _, filename := range releaseDescriptionIconFilenames {
		expected, err := os.ReadFile(filepath.Join("../../docs/assets/downloads", filename))
		require.NoError(t, err)
		actual, err := os.ReadFile(filepath.Join(options.output, filename))
		require.NoError(t, err)
		require.Equal(t, expected, actual)
	}
	body, err := os.ReadFile(filepath.Join(options.output, "release-notes.md"))
	require.NoError(t, err)
	require.True(t, strings.HasPrefix(string(body), "Manual notes\n\n"))
	require.True(t, strings.HasSuffix(string(body), "\n\nMore notes"))
	require.Contains(t, string(body), "pkg.github.svg")
	for _, arch := range []string{"amd64", "arm64"} {
		require.Contains(t, string(body), "/releases/download/v1.2.3-beta1/bifroest-darwin-"+arch+"-generic.pkg")
	}
}

func TestReleaseDescriptionUpdateReReadsManualNotesAndOnlyPatchesBody(t *testing.T) {
	api := &releaseDescriptionTestAPI{source: testReleaseDescriptionSource(), currentBody: "New manual notes\n" + releaseArtifactsPlaceholder + "\nKeep this footer"}
	client := newDependencyTestGitHubClient(t, api.serve)
	repository := newDependencyTestRepo(client)
	repository.githubToken = "test-token"
	options := &releaseDescriptionOptions{repository: repository, tag: "v1.2.3-beta1"}
	require.NoError(t, options.run(t.Context(), true))
	api.Lock()
	require.Len(t, api.patches, 1)
	require.Len(t, api.patches[0], 1)
	body := api.source.Release.GetBody()
	require.True(t, strings.HasPrefix(body, "New manual notes\n"))
	require.True(t, strings.HasSuffix(body, "\nKeep this footer"))
	require.NotContains(t, body, "Manual notes\n\n")
	for _, arch := range []string{"amd64", "arm64"} {
		require.Contains(t, body, "PKG installer for macOS "+arch)
	}
	api.Unlock()
	require.NoError(t, options.run(t.Context(), true))
	api.Lock()
	defer api.Unlock()
	require.Len(t, api.patches, 1, "unchanged descriptions must not cause another PATCH")
}

func TestReleaseDescriptionUpdatePrependsWhenCurrentBodyHasNoMarker(t *testing.T) {
	manualNotes := "Latest manual notes\n\nPreserve this footer\n"
	api := &releaseDescriptionTestAPI{source: testReleaseDescriptionSource(), currentBody: manualNotes}
	repository := newDependencyTestRepo(newDependencyTestGitHubClient(t, api.serve))
	repository.githubToken = "test-token"
	options := &releaseDescriptionOptions{repository: repository, tag: "v1.2.3-beta1"}
	require.NoError(t, options.run(t.Context(), true))
	api.Lock()
	defer api.Unlock()
	require.Len(t, api.patches, 1)
	require.True(t, strings.HasPrefix(api.source.Release.GetBody(), releaseArtifactsBegin+"\n\n## Downloads"))
	require.True(t, strings.HasSuffix(api.source.Release.GetBody(), "\n\n"+manualNotes))
}

func TestReleaseDescriptionUpdateFailsWithoutWritingForInvalidCurrentBodyOrStatus(t *testing.T) {
	for _, statusChanged := range []bool{false, true} {
		t.Run(strconv.FormatBool(statusChanged), func(t *testing.T) {
			api := &releaseDescriptionTestAPI{source: testReleaseDescriptionSource(), currentBody: releaseArtifactsBegin, currentBroken: statusChanged}
			repository := newDependencyTestRepo(newDependencyTestGitHubClient(t, api.serve))
			repository.githubToken = "test-token"
			options := &releaseDescriptionOptions{repository: repository, tag: "v1.2.3-beta1"}
			require.Error(t, options.run(t.Context(), true))
			api.Lock()
			defer api.Unlock()
			require.Empty(t, api.patches)
		})
	}
}

func TestReleaseDescriptionSnapshotAndCLIWorkWithoutCredentialsOrNetwork(t *testing.T) {
	t.Setenv("GITHUB_TOKEN", "")
	t.Setenv("GH_TOKEN", "")
	source := testReleaseDescriptionSource()
	view, err := newReleaseDescriptionView(source)
	require.NoError(t, err)
	snapshot := t.TempDir()
	require.NoError(t, writeReleaseDescriptionPreview(snapshot, source, view, renderReleaseDescription(view), "body"))
	bodyFile := filepath.Join(t.TempDir(), "description.md")
	require.NoError(t, os.WriteFile(bodyFile, []byte("My own notes\n"+releaseArtifactsPlaceholder), 0644))
	output := t.TempDir()
	t.Chdir(t.TempDir()) // Embedded canonical icons must not depend on the checkout.
	b := newBase()
	repository := b.repo
	err = runBuildCLI(context.Background(), b, []string{"release-description", "--owner", "owner", "--repo", "repository", "preview", "v1.2.3-beta1", "--snapshot", snapshot, "--body-file", bodyFile, "--output", output})
	require.NoError(t, err)
	body, err := os.ReadFile(filepath.Join(output, "release-notes.md"))
	require.NoError(t, err)
	require.True(t, strings.HasPrefix(string(body), "My own notes\n"))
	require.Contains(t, string(body), "pkg.github.svg")
	loaded, err := readReleaseDescriptionSnapshot(output)
	require.NoError(t, err)
	require.NoError(t, validateReleaseDescriptionSource(loaded, "owner/repository", source.Manifest.Version))
	require.Nil(t, repository.clientP.Load(), "offline previews must never initialize the GitHub client")
	_, err = readReleaseDescriptionInput(strings.NewReader(strings.Repeat("x", releaseDescriptionMaxInput+1)))
	require.ErrorContains(t, err, "exceeds")
	options := &releaseDescriptionOptions{repository: repository, tag: source.Manifest.Version}
	require.ErrorContains(t, options.run(t.Context(), true), "require GITHUB_TOKEN")
}
