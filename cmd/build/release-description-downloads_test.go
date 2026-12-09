package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/google/go-github/v65/github"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/html"

	"github.com/engity-com/bifroest/pkg/sys"
)

func addReleaseDescriptionDownloadAsset(source *releaseDescriptionSource, name string) {
	source.Manifest.Assets = append(source.Manifest.Assets, releaseManifestAsset{
		Name: name, Digest: "sha256:" + strings.Repeat("a", 64),
	})
	source.Release.Assets = append(source.Release.Assets, &github.ReleaseAsset{Name: github.String(name)})
}

func TestReleaseDescriptionRendersNativeLinuxPackagesFromManifest(t *testing.T) {
	source := testReleaseDescriptionSource()
	historical, err := newReleaseDescriptionView(source)
	require.NoError(t, err)
	for _, extension := range []string{".deb", ".rpm", ".pkg.tar.zst", ".apk"} {
		require.NotContains(t, string(historical.DownloadTable), extension)
	}
	for i := range source.Manifest.Variants {
		variant := &source.Manifest.Variants[i]
		if variant.Os != "linux" {
			continue
		}
		var architecture sys.Arch
		var edition sys.Edition
		require.NoError(t, architecture.Set(variant.Architecture))
		require.NoError(t, edition.Set(variant.Edition))
		name := strings.TrimSuffix(variant.Archive, ".tgz")
		for _, native := range []struct {
			format string
			name   *string
			sboms  **releaseManifestSbomFiles
		}{
			{"deb", &variant.Deb, &variant.Sboms.Deb},
			{"rpm", &variant.RPM, &variant.Sboms.RPM},
			{"archlinux", &variant.ArchLinux, &variant.Sboms.ArchLinux},
			{"apk", &variant.APK, &variant.Sboms.APK},
		} {
			if native.format == "apk" && edition != sys.EditionGeneric {
				continue
			}
			*native.name = name + linuxPackageExtension(native.format)
			*native.sboms = &releaseManifestSbomFiles{
				Spdx: *native.name + ".spdx.json", CycloneDx: *native.name + ".cdx.json",
			}
			for _, asset := range []string{*native.name, (*native.sboms).Spdx, (*native.sboms).CycloneDx} {
				addReleaseDescriptionDownloadAsset(&source, asset)
			}
		}
	}
	require.NoError(t, validateReleaseDescriptionSource(source, "owner/repository", source.Manifest.Version))
	view, err := newReleaseDescriptionView(source)
	require.NoError(t, err)
	fragment := renderReleaseDescription(view)
	var preview bytes.Buffer
	require.NoError(t, renderReleaseDescriptionPreview(&preview, view))
	for _, text := range []string{fragment, preview.String()} {
		for _, format := range []string{"DEB", "RPM", "Arch", "APK"} {
			require.Contains(t, text, "Generic "+format+" package for Linux amd64")
		}
		for _, format := range []string{"DEB", "RPM", "Arch"} {
			require.Contains(t, text, "Extended "+format+" package for Linux amd64")
		}
		require.NotContains(t, text, "Extended APK")
		require.NotContains(t, text, "extended.apk")
		require.NotContains(t, text, ".spdx.json")
		require.NotContains(t, text, ".cdx.json")
	}
}

func TestReleaseDescriptionSourceBundleChoicesMatchMarkdownAndHTML(t *testing.T) {
	for _, bundles := range [][]string{nil, {"source-bundle"}, {"source-with-webui-bundle"}, {"source-bundle", "source-with-webui-bundle"}} {
		t.Run(strings.Join(bundles, "+"), func(t *testing.T) {
			source := testReleaseDescriptionSource()
			for _, bundle := range bundles {
				name := "bifroest-" + bundle + ".tzst"
				if bundle == "source-bundle" {
					source.Manifest.SourceBundle = name
				} else {
					source.Manifest.SourceWithWebUIBundle = name
				}
				addReleaseDescriptionDownloadAsset(&source, name)
			}
			require.NoError(t, validateReleaseDescriptionSource(source, "owner/repository", source.Manifest.Version))
			view, err := newReleaseDescriptionView(source)
			require.NoError(t, err)
			var preview bytes.Buffer
			require.NoError(t, renderReleaseDescriptionPreview(&preview, view))
			for _, text := range []string{renderReleaseDescription(view), preview.String()} {
				require.Equal(t, len(bundles), strings.Count(text, "/releases/download/"+source.Manifest.Version+"/bifroest-source"))
				require.NotContains(t, text, "Source build instructions")
				document, err := html.Parse(strings.NewReader(text))
				require.NoError(t, err)
				var sourceRow *html.Node
				for node := range document.Descendants() {
					if node.Type == html.ElementNode && releaseDescriptionTestAttributes(node)["data-kind"] == "source-bundle" {
						require.Nil(t, sourceRow, "only one source row is allowed")
						sourceRow = node
					}
				}
				if len(bundles) == 0 {
					require.Nil(t, sourceRow)
					continue
				}
				require.NotNil(t, sourceRow)
				require.Equal(t, "tbody", sourceRow.Parent.Data)
				for sibling := sourceRow.NextSibling; sibling != nil; sibling = sibling.NextSibling {
					require.Equal(t, html.TextNode, sibling.Type, "Source must be the final table row")
					require.Empty(t, strings.TrimSpace(sibling.Data))
				}
				require.Equal(t, "th", sourceRow.FirstChild.Data)
				require.Equal(t, "Source", sourceRow.FirstChild.FirstChild.Data)
				cell := sourceRow.LastChild
				require.Equal(t, "td", cell.Data)
				require.Equal(t, "3", releaseDescriptionTestAttributes(cell)["colspan"])
				var icons []string
				var titles []string
				for node := range cell.Descendants() {
					if node.Type == html.TextNode {
						require.Empty(t, strings.TrimSpace(node.Data), "source downloads use icons, not prose")
					}
					if node.Type == html.ElementNode && node.Data == "img" {
						attributes := releaseDescriptionTestAttributes(node)
						icons = append(icons, attributes["alt"])
						titles = append(titles, attributes["title"])
						require.Equal(t, "16", attributes["width"])
						require.Equal(t, "a", node.Parent.Data)
						link := releaseDescriptionTestAttributes(node.Parent)
						require.Equal(t, attributes["title"], link["title"])
						require.Equal(t, link["title"], link["aria-label"])
					}
				}
				var expected []string
				if source.Manifest.SourceBundle != "" {
					expected = append(expected, "SRC")
					require.Contains(t, strings.Join(titles, "\n"), "Go + Bun; all platforms")
				}
				if source.Manifest.SourceWithWebUIBundle != "" {
					expected = append(expected, "WEB")
					require.Contains(t, strings.Join(titles, "\n"), "no Bun; all platforms")
					require.Contains(t, text, "/releases/download/"+source.Manifest.Version+"/"+source.Manifest.SourceWithWebUIBundle)
				}
				require.Equal(t, expected, icons)
			}
		})
	}
}

func TestReleaseDescriptionRetainsPublishedVersionedSourceBundleLinks(t *testing.T) {
	source := testReleaseDescriptionSource()
	source.Manifest.SourceBundle = "bifroest-" + source.Manifest.Version + "-source-bundle.tzst"
	source.Manifest.SourceWithWebUIBundle = "bifroest-" + source.Manifest.Version + "-source-with-webui-bundle.tzst"
	for _, name := range []string{source.Manifest.SourceBundle, source.Manifest.SourceWithWebUIBundle} {
		addReleaseDescriptionDownloadAsset(&source, name)
	}
	require.NoError(t, validateReleaseDescriptionSource(source, "owner/repository", source.Manifest.Version))
	view, err := newReleaseDescriptionView(source)
	require.NoError(t, err)
	var preview bytes.Buffer
	require.NoError(t, renderReleaseDescriptionPreview(&preview, view))
	for _, text := range []string{renderReleaseDescription(view), preview.String()} {
		for _, name := range []string{source.Manifest.SourceBundle, source.Manifest.SourceWithWebUIBundle} {
			require.Contains(t, text, "/releases/download/"+source.Manifest.Version+"/"+name)
		}
		require.NotContains(t, text, "/releases/download/"+source.Manifest.Version+"/bifroest-source-")
	}
}
