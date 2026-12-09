package main

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/google/go-github/v65/github"

	"github.com/engity-com/bifroest"
	bib "github.com/engity-com/bifroest/internal/build"
	"github.com/engity-com/bifroest/internal/sourcebundle"
	"github.com/engity-com/bifroest/pkg/sys"
)

//go:embed release-description-table.gohtml
var releaseDescriptionTableTemplate string

//go:embed release-description-preview.gohtml
var releaseDescriptionPreviewTemplate string

const (
	releaseDescriptionIconSize                = 16
	releaseDescriptionUnavailableIconFilename = "unavailable.svg"
	releaseDescriptionSeparatorIconFilename   = "separator.svg"
	releaseDescriptionEmptyIconFilename       = "empty.svg"
	releaseDescriptionIconBaseURL             = "https://raw.githubusercontent.com/engity-com/bifroest/main/docs/assets/downloads/"
	releaseDescriptionUnavailableIconURL      = releaseDescriptionIconBaseURL + releaseDescriptionUnavailableIconFilename
	releaseDescriptionSeparatorIconURL        = releaseDescriptionIconBaseURL + releaseDescriptionSeparatorIconFilename
	releaseDescriptionEmptyIconURL            = releaseDescriptionIconBaseURL + releaseDescriptionEmptyIconFilename
)

var releaseDescriptionIconFilenames = []string{
	"tgz.github.svg", "zip.github.svg", "msi.github.svg", "pkg.github.svg", "deb.github.svg", "rpm.github.svg",
	"archlinux.github.svg", "apk.github.svg", "source.github.svg", "source-webui.github.svg",
	releaseDescriptionUnavailableIconFilename, releaseDescriptionSeparatorIconFilename, releaseDescriptionEmptyIconFilename,
}

var releaseDescriptionDigestPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

type releaseDescriptionSource struct {
	Release  *github.RepositoryRelease
	Manifest releaseManifest
}

type releaseDescriptionLink struct {
	URL     string
	Title   string
	IconURL string
	Alt     string
	Width   int
}

type releaseDescriptionCell struct {
	Editions [][]releaseDescriptionLink
}

type releaseDescriptionRow struct {
	Architecture string
	Cells        []releaseDescriptionCell
}

type releaseDescriptionTable struct {
	OperatingSystems []string
	Rows             []releaseDescriptionRow
	SourceBundles    []releaseDescriptionLink
	SeparatorIconURL string
}

type releaseDescriptionView struct {
	Tag                string
	DocsURL            string
	ChecksumsURL       string
	ManifestURL        string
	DownloadTable      template.HTML
	UnavailableIconURL string
	PullCommands       []string
	ChartURL           string
	ChartCommand       string
	ChartDocsURL       string
}

func releaseDescriptionAssetName(name string) bool {
	return name != "" && name != "." && path.Base(name) == name && !strings.ContainsAny(name, "\\\r\n")
}

func validateReleaseDescriptionSource(source releaseDescriptionSource, repository, tag string) error {
	if !releaseVersionPattern.MatchString(tag) {
		return fmt.Errorf("invalid release tag %q", tag)
	}
	manifest := source.Manifest
	if manifest.SchemaVersion != 1 && manifest.SchemaVersion != 2 {
		return fmt.Errorf("unsupported release manifest schema %d", manifest.SchemaVersion)
	}
	if manifest.Project != repository || manifest.Version != tag || source.Release == nil || source.Release.GetTagName() != tag {
		return fmt.Errorf("release and manifest must belong to %s at %s", repository, tag)
	}
	if source.Release.GetDraft() || source.Release.GetPrerelease() != strings.Contains(tag, "-") {
		return fmt.Errorf("release %s has incorrect draft or prerelease status", tag)
	}
	if manifest.Registry != "ghcr.io/"+repository {
		return fmt.Errorf("release manifest registry does not match %s", repository)
	}
	if manifest.ManifestAsset != releaseManifestFilename || !releaseDescriptionAssetName(manifest.ChecksumAsset) || manifest.ChecksumAsset == manifest.ManifestAsset {
		return fmt.Errorf("release manifest has invalid manifest or checksum asset")
	}
	published := make(map[string]bool)
	for _, asset := range source.Release.Assets {
		if !releaseDescriptionAssetName(asset.GetName()) || published[asset.GetName()] {
			return fmt.Errorf("invalid or duplicate published asset %q", asset.GetName())
		}
		published[asset.GetName()] = true
	}
	inventory := map[string]bool{manifest.ManifestAsset: true, manifest.ChecksumAsset: true}
	for _, asset := range manifest.Assets {
		if !releaseDescriptionAssetName(asset.Name) || inventory[asset.Name] || !releaseDescriptionDigestPattern.MatchString(asset.Digest) {
			return fmt.Errorf("invalid or duplicate manifest asset %q", asset.Name)
		}
		inventory[asset.Name] = true
	}
	for name := range inventory {
		if !published[name] {
			return fmt.Errorf("release is missing asset %q", name)
		}
	}
	for name := range published {
		if !inventory[name] {
			return fmt.Errorf("release has unexpected asset %q", name)
		}
	}
	requireAsset := func(name string) error {
		if !inventory[name] || name == manifest.ManifestAsset || name == manifest.ChecksumAsset {
			return fmt.Errorf("release variant references unknown artifact %q", name)
		}
		return nil
	}
	seen := make(map[string]bool)
	if len(manifest.Variants) == 0 {
		return fmt.Errorf("release manifest has no variants")
	}
	for _, variant := range manifest.Variants {
		var targetOs sys.Os
		var architecture sys.Arch
		if err := targetOs.Set(variant.Os); err != nil {
			return err
		}
		if err := architecture.Set(variant.Architecture); err != nil {
			return err
		}
		if variant.Edition != "generic" && variant.Edition != "extended" {
			return fmt.Errorf("unsupported release edition %q", variant.Edition)
		}
		key := variant.Os + "/" + variant.Architecture + "/" + variant.Edition
		if seen[key] {
			return fmt.Errorf("duplicate release variant %s", key)
		}
		seen[key] = true
		if err := requireAsset(variant.Archive); err != nil {
			return err
		}
		for _, native := range []struct {
			name, format string
			sboms        *releaseManifestSbomFiles
		}{
			{variant.Deb, "deb", variant.Sboms.Deb}, {variant.RPM, "rpm", variant.Sboms.RPM},
			{variant.ArchLinux, "archlinux", variant.Sboms.ArchLinux}, {variant.APK, "apk", variant.Sboms.APK},
		} {
			if (native.name == "") != (native.sboms == nil) {
				return fmt.Errorf("release variant %s has incomplete Linux package SBOMs", key)
			}
			if native.name != "" {
				var edition sys.Edition
				if err := edition.Set(variant.Edition); err != nil {
					return err
				}
				if !supportsLinuxPackageFormat(&bib.Platform{Os: targetOs, Arch: architecture, Edition: edition}, native.format) || !strings.HasSuffix(native.name, linuxPackageExtension(native.format)) {
					return fmt.Errorf("invalid Linux package platform or format: %s", key)
				}
				if err := requireAsset(native.name); err != nil {
					return err
				}
			}
		}
		if variant.Installer != "" {
			platform := &bib.Platform{Os: targetOs, Arch: architecture, Edition: sys.EditionGeneric}
			if variant.Edition != "generic" || !supportsMSI(platform) && !supportsPKG(platform) {
				return fmt.Errorf("invalid installer platform %s", key)
			}
			extension := ".msi"
			if targetOs == sys.OsDarwin {
				extension = ".pkg"
			}
			if !strings.HasSuffix(variant.Installer, extension) {
				return fmt.Errorf("invalid installer format for %s", key)
			}
			if err := requireAsset(variant.Installer); err != nil {
				return err
			}
		}
		for _, sboms := range []*releaseManifestSbomFiles{variant.Sboms.Archive, variant.Sboms.Installer, variant.Sboms.Image, variant.Sboms.Deb, variant.Sboms.RPM, variant.Sboms.ArchLinux, variant.Sboms.APK} {
			if sboms == nil {
				continue
			}
			for _, name := range []string{sboms.Spdx, sboms.CycloneDx} {
				if err := requireAsset(name); err != nil {
					return err
				}
			}
		}
		if variant.Sboms.Archive == nil || (variant.Image == nil) != (variant.Sboms.Image == nil) || (variant.Installer == "") != (variant.Sboms.Installer == nil) {
			return fmt.Errorf("release variant %s has incomplete SBOMs", key)
		}
	}
	if chart := manifest.Chart; chart != nil {
		if chart.Version != strings.TrimPrefix(tag, "v") {
			return fmt.Errorf("chart version does not match release %s", tag)
		}
		if err := requireAsset(chart.Asset); err != nil {
			return err
		}
	}
	if manifest.SourceBundle != "" {
		// Published releases retain their original manifest-owned filenames.
		if manifest.SourceBundle != sourcebundle.ArchiveFilename && manifest.SourceBundle != "bifroest-"+tag+"-source-bundle.tzst" {
			return fmt.Errorf("invalid source bundle filename for release %s", tag)
		}
		if err := requireAsset(manifest.SourceBundle); err != nil {
			return err
		}
	}
	if manifest.SourceWithWebUIBundle != "" {
		if manifest.SourceWithWebUIBundle != sourcebundle.WebUIArchiveFilename && manifest.SourceWithWebUIBundle != "bifroest-"+tag+"-source-with-webui-bundle.tzst" {
			return fmt.Errorf("invalid source-with-webui bundle filename for release %s", tag)
		}
		if err := requireAsset(manifest.SourceWithWebUIBundle); err != nil {
			return err
		}
	}
	return nil
}

func releaseDescriptionOSName(targetOs string) string {
	switch targetOs {
	case "linux":
		return "Linux"
	case "darwin":
		return "macOS"
	case "windows":
		return "Windows"
	default:
		return targetOs
	}
}

func releaseDescriptionPackageIcon(name string) (filename, format string, err error) {
	switch {
	case strings.HasSuffix(name, ".tar.gz"), strings.HasSuffix(name, ".tgz"):
		return "tgz.github.svg", "TGZ", nil
	case strings.HasSuffix(name, ".zip"):
		return "zip.github.svg", "ZIP", nil
	case strings.HasSuffix(name, ".msi"):
		return "msi.github.svg", "MSI", nil
	case strings.HasSuffix(name, ".pkg"):
		return "pkg.github.svg", "PKG", nil
	case strings.HasSuffix(name, ".deb"):
		return "deb.github.svg", "DEB", nil
	case strings.HasSuffix(name, ".rpm"):
		return "rpm.github.svg", "RPM", nil
	case strings.HasSuffix(name, ".pkg.tar.zst"):
		return "archlinux.github.svg", "Arch", nil
	case strings.HasSuffix(name, ".apk"):
		return "apk.github.svg", "APK", nil
	default:
		return "", "", fmt.Errorf("unsupported release package format %q", name)
	}
}

func releaseDescriptionPackageNames(variant releaseManifestVariant) []string {
	var names []string
	// Installers precede portable archives: PKG/TGZ on macOS, MSI/ZIP on Windows.
	for _, name := range []string{variant.Deb, variant.RPM, variant.ArchLinux, variant.APK, variant.Installer, variant.Archive} {
		if name != "" {
			names = append(names, name)
		}
	}
	return names
}

func newReleaseDescriptionView(source releaseDescriptionSource) (releaseDescriptionView, error) {
	manifest := source.Manifest
	view := releaseDescriptionView{
		Tag:                manifest.Version,
		DocsURL:            "https://bifroest.engity.org/" + url.PathEscape(manifest.Version) + "/setup/",
		UnavailableIconURL: releaseDescriptionUnavailableIconURL,
	}
	assetURL := func(name string) string {
		return "https://github.com/" + manifest.Project + "/releases/download/" + url.PathEscape(manifest.Version) + "/" + url.PathEscape(name)
	}
	view.ChecksumsURL = assetURL(manifest.ChecksumAsset)
	view.ManifestURL = assetURL(manifest.ManifestAsset)
	variants := make(map[string]releaseManifestVariant)
	architectures := make(map[sys.Arch]bool)
	imageEditions := make(map[string]bool)
	slots := make(map[string]int)
	for _, variant := range manifest.Variants {
		variants[variant.Os+"/"+variant.Architecture+"/"+variant.Edition] = variant
		var arch sys.Arch
		if err := arch.Set(variant.Architecture); err != nil {
			return view, err
		}
		architectures[arch] = true
		slots[variant.Os] = max(slots[variant.Os], len(releaseDescriptionPackageNames(variant)))
		if variant.Image != nil {
			imageEditions[variant.Edition] = true
		}
	}
	arches := make([]sys.Arch, 0, len(architectures))
	for arch := range architectures {
		arches = append(arches, arch)
	}
	slices.Sort(arches)
	tableTemplate, err := template.New("table").Parse(releaseDescriptionTableTemplate)
	if err != nil {
		return view, err
	}
	table := releaseDescriptionTable{
		OperatingSystems: []string{"Linux", "macOS", "Windows"},
		SeparatorIconURL: releaseDescriptionSeparatorIconURL,
	}
	for _, bundle := range []struct {
		name, icon, alt, title string
	}{
		{manifest.SourceBundle, "source.github.svg", "SRC", "Download complete TZST source bundle (Go + Bun; all platforms)"},
		{manifest.SourceWithWebUIBundle, "source-webui.github.svg", "WEB", "Download TZST source bundle with prepared WebUI (no Bun; all platforms)"},
	} {
		if bundle.name != "" {
			table.SourceBundles = append(table.SourceBundles, releaseDescriptionLink{
				URL: assetURL(bundle.name), IconURL: releaseDescriptionIconBaseURL + bundle.icon,
				Alt: bundle.alt, Title: bundle.title, Width: releaseDescriptionIconSize,
			})
		}
	}
	for _, arch := range arches {
		row := releaseDescriptionRow{Architecture: arch.String()}
		for _, targetOs := range []string{"linux", "darwin", "windows"} {
			cell := releaseDescriptionCell{}
			for _, edition := range []string{"generic", "extended"} {
				var links []releaseDescriptionLink
				variant := variants[targetOs+"/"+arch.String()+"/"+edition]
				platform := releaseDescriptionOSName(targetOs) + " " + arch.String()
				editionName := strings.ToUpper(edition[:1]) + edition[1:]
				for _, name := range releaseDescriptionPackageNames(variant) {
					filename, format, err := releaseDescriptionPackageIcon(name)
					if err != nil {
						return view, err
					}
					kind := "package"
					if format == "MSI" || format == "PKG" {
						kind = "installer"
					}
					links = append(links, releaseDescriptionLink{
						URL: assetURL(name), IconURL: releaseDescriptionIconBaseURL + filename,
						Alt: format, Title: "Download Bifröst " + editionName + " " + format + " " + kind + " for " + platform, Width: releaseDescriptionIconSize,
					})
				}
				if len(links) == 0 {
					links = append(links, releaseDescriptionLink{
						IconURL: releaseDescriptionUnavailableIconURL, Alt: "○", Title: "Bifröst is not available as " + editionName + " edition on " + platform, Width: releaseDescriptionIconSize,
					})
				}
				// Split unused slots equally around the visible icons. Half-slot
				// spacers keep a single download or unavailable marker centered.
				paddingWidth := (max(1, slots[targetOs]) - len(links)) * releaseDescriptionIconSize / 2
				if paddingWidth > 0 {
					spacer := releaseDescriptionLink{IconURL: releaseDescriptionEmptyIconURL, Width: paddingWidth}
					links = append([]releaseDescriptionLink{spacer}, links...)
					links = append(links, spacer)
				}
				cell.Editions = append(cell.Editions, links)
			}
			row.Cells = append(row.Cells, cell)
		}
		table.Rows = append(table.Rows, row)
	}
	var output bytes.Buffer
	if err := tableTemplate.Execute(&output, table); err != nil {
		return view, err
	}
	// Only HTML produced by html/template is trusted, never release body text.
	view.DownloadTable = template.HTML(output.String())
	for _, edition := range []string{"generic", "extended"} {
		if imageEditions[edition] {
			view.PullCommands = append(view.PullCommands,
				"docker pull "+manifest.Registry+":"+edition+"-"+strings.TrimPrefix(manifest.Version, "v"))
		}
	}
	if chart := manifest.Chart; chart != nil {
		view.ChartURL = assetURL(chart.Asset)
		view.ChartCommand = "helm pull oci://" + manifest.Registry + " --version " + chart.Version
		view.ChartDocsURL = view.DocsURL + "kubernetes/"
	}
	return view, nil
}

func renderReleaseDescription(view releaseDescriptionView) string {
	var output strings.Builder
	fmt.Fprintf(&output, "## Downloads\n\n[Installation and platform details](%s) · [SHA-256 checksums](%s) · [Release manifest](%s)\n\n", view.DocsURL, view.ChecksumsURL, view.ManifestURL)
	fmt.Fprintf(&output, "Each cell shows **Generic | Extended**, with all available package formats on each side. <picture><img src=\"%s\" width=\"16\" height=\"16\" alt=\"○\"></picture> means not available.\n\n", view.UnavailableIconURL)
	output.WriteString(string(view.DownloadTable))
	if len(view.PullCommands) > 0 {
		fmt.Fprintf(&output, "\n\n## Docker/OCI images\n\n[Container installation instructions](%sdocker/)\n\n", view.DocsURL)
		for _, command := range view.PullCommands {
			fmt.Fprintf(&output, "```sh\n%s\n```\n\n", command)
		}
	}
	if view.ChartURL != "" {
		fmt.Fprintf(&output, "\n\n## Helm chart\n\n[Download the chart](%s) · [Installation instructions](%s)\n\n```sh\n%s\n```\n", view.ChartURL, view.ChartDocsURL, view.ChartCommand)
	}
	return strings.TrimSpace(output.String()) + "\n"
}

func renderReleaseDescriptionPreview(writer io.Writer, view releaseDescriptionView) error {
	// Only the local HTML uses adjacent files; GitHub Markdown keeps the HTTPS image URLs.
	view.DownloadTable = template.HTML(strings.ReplaceAll(string(view.DownloadTable), releaseDescriptionIconBaseURL, ""))
	view.UnavailableIconURL = releaseDescriptionUnavailableIconFilename
	parsed, err := template.New("preview").Parse(releaseDescriptionPreviewTemplate)
	if err != nil {
		return err
	}
	return parsed.Execute(writer, view)
}

func readReleaseDescriptionIcon(filename string) ([]byte, error) {
	return bifroest.DownloadIcon(filename)
}

func decodeReleaseDescriptionManifest(raw []byte) (releaseManifest, error) {
	var manifest releaseManifest
	if err := json.Unmarshal(raw, &manifest); err != nil {
		return manifest, fmt.Errorf("cannot decode release manifest: %w", err)
	}
	return manifest, nil
}
