package docsite

import (
	"encoding/json"
	"fmt"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"

	build "github.com/engity-com/bifroest/internal/build"
	"github.com/engity-com/bifroest/pkg/sys"
)

// ReleaseData is a rendering projection of the existing release manifest, not
// a separately maintained release inventory. Platform support comes from the
// product's build model. Unknown manifest fields remain forward-compatible.
type ReleaseData struct {
	Version  string            `json:"version"`
	Verified bool              `json:"verified"`
	Assets   map[string]string `json:"assets"`
	Packages []ReleasePackage  `json:"packages"`
	Images   []ReleaseImage    `json:"images"`
	Sources  []ReleaseSource   `json:"sources"`
	Chart    *ReleaseChart     `json:"chart,omitempty"`
}

type ReleaseSource struct {
	Kind        string `json:"kind"`
	Name        string `json:"name"`
	Label       string `json:"label"`
	URL         string `json:"url"`
	ChecksumURL string `json:"checksum_url"`
}

type ReleaseChart struct {
	Version string `json:"version"`
	URL     string `json:"url"`
}

type SupportEntry struct {
	OS           string `json:"os"`
	Architecture string `json:"architecture"`
	Edition      string `json:"edition"`
	Image        bool   `json:"image"`
}

func SupportData() []SupportEntry {
	var result []SupportEntry
	for key, image := range releasePlatforms() {
		fields := strings.Split(key, "/")
		result = append(result, SupportEntry{fields[0], fields[1], fields[2], image})
	}
	slices.SortFunc(result, func(a, b SupportEntry) int {
		return strings.Compare(a.OS+"/"+a.Architecture+"/"+a.Edition, b.OS+"/"+b.Architecture+"/"+b.Edition)
	})
	return result
}

type ReleasePackage struct {
	OS           string `json:"os"`
	Architecture string `json:"architecture"`
	Edition      string `json:"edition"`
	Format       string `json:"format"`
	Name         string `json:"name"`
	URL          string `json:"url"`
	SPDX         string `json:"spdx"`
	CycloneDX    string `json:"cyclonedx"`
	FileFormat   string `json:"file_format"`
}

type ReleaseImage struct {
	OS           string `json:"os"`
	Architecture string `json:"architecture"`
	Edition      string `json:"edition"`
	Reference    string `json:"reference"`
	SPDX         string `json:"spdx"`
	CycloneDX    string `json:"cyclonedx"`
	PackageURL   string `json:"package_url"`
}

type manifestProjection struct {
	SchemaVersion int    `json:"schemaVersion"`
	Project       string `json:"project"`
	Version       string `json:"version"`
	Registry      string `json:"registry"`
	ManifestAsset string `json:"manifestAsset"`
	ChecksumAsset string `json:"checksumAsset"`
	Assets        []struct {
		Name string `json:"name"`
	} `json:"assets"`
	Variants []struct {
		OS           string                    `json:"os"`
		Architecture string                    `json:"architecture"`
		Edition      string                    `json:"edition"`
		Archive      string                    `json:"archive"`
		Installer    string                    `json:"installer"`
		Deb          string                    `json:"deb"`
		RPM          string                    `json:"rpm"`
		ArchLinux    string                    `json:"archlinux"`
		APK          string                    `json:"apk"`
		Notice       string                    `json:"notice"`
		SBOMs        map[string]sbomProjection `json:"sboms"`
		Image        *imageProjection          `json:"image"`
	} `json:"variants"`
	Chart *struct {
		Asset   string `json:"asset"`
		Version string `json:"version"`
	} `json:"chart"`
	SourceBundle          json.RawMessage `json:"sourceBundle"`
	SourceWithWebUIBundle json.RawMessage `json:"sourceWithWebUIBundle"`
}

type sbomProjection struct {
	SPDX      string `json:"spdx"`
	CycloneDX string `json:"cycloneDx"`
}

type imageProjection struct {
	Tag               string `json:"tag"`
	PlatformDigest    string `json:"platformDigest"`
	PlatformReference string `json:"platformReference"`
	IndexDigest       string `json:"indexDigest"`
	IndexReference    string `json:"indexReference"`
}

var releaseVersion = regexp.MustCompile(`^v(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-(?:alpha|beta)[1-9]\d*)?$`)

// ValidReleaseTag reports whether tag can identify a supported release.
func ValidReleaseTag(tag string) bool { return releaseVersion.MatchString(tag) }

var imageDigest = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
var imageTag = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$`)
var sourceBundle = regexp.MustCompile(`^bifroest-(?:[A-Za-z0-9._-]+-)?source-bundle\.tzst$`)

func releasePlatforms() map[string]bool {
	result := map[string]bool{}
	// Published releases combine the native Linux and macOS build hosts. This
	// intentionally does not confuse "buildable on this machine" with support.
	for _, host := range []struct {
		os   sys.Os
		arch sys.Arch
	}{
		{sys.OsLinux, sys.ArchAmd64}, {sys.OsDarwin, sys.ArchArm64},
	} {
		for platform := range build.AllBinaryPlatforms(false, host.os, host.arch) {
			result[platform.String()] = platform.IsImageSupported()
		}
	}
	return result
}

func ValidateRelease(raw []byte, published []string, expectedVersion string) (*ReleaseData, error) {
	var manifest manifestProjection
	if err := json.Unmarshal(raw, &manifest); err != nil {
		return nil, fmt.Errorf("invalid release manifest: %w", err)
	}
	if manifest.SchemaVersion != 1 && manifest.SchemaVersion != 2 {
		return nil, fmt.Errorf("unsupported release schema %d", manifest.SchemaVersion)
	}
	if manifest.Project != "engity-com/bifroest" || !releaseVersion.MatchString(expectedVersion) ||
		manifest.Version != expectedVersion {
		return nil, fmt.Errorf("release manifest project/version mismatch")
	}
	safeName := func(name string) bool {
		return name != "" && name != "." && path.Base(name) == name &&
			!strings.ContainsAny(name, "\\\x00\r\n?#: ")
	}
	names := map[string]bool{}
	for _, asset := range manifest.Assets {
		if !safeName(asset.Name) || names[asset.Name] {
			return nil, fmt.Errorf("invalid or duplicate asset %q", asset.Name)
		}
		names[asset.Name] = true
	}
	if !safeName(manifest.ManifestAsset) || !safeName(manifest.ChecksumAsset) ||
		manifest.ManifestAsset == manifest.ChecksumAsset {
		return nil, fmt.Errorf("invalid manifest/checksum asset names")
	}
	wantPublished := map[string]bool{}
	for name := range names {
		wantPublished[name] = true
	}
	wantPublished[manifest.ManifestAsset], wantPublished[manifest.ChecksumAsset] = true, true
	gotPublished := map[string]bool{}
	for _, name := range published {
		if name = strings.TrimSpace(name); name != "" {
			gotPublished[name] = true
		}
	}
	if len(gotPublished) != len(wantPublished) {
		return nil, fmt.Errorf("published release asset inventory differs")
	}
	for name := range wantPublished {
		if !gotPublished[name] {
			return nil, fmt.Errorf("published release is missing %q", name)
		}
	}
	data := &ReleaseData{Version: manifest.Version, Verified: true, Assets: map[string]string{}}
	assetURL := func(name string) string {
		return "https://github.com/engity-com/bifroest/releases/download/" + manifest.Version + "/" + url.PathEscape(name)
	}
	for name := range wantPublished {
		data.Assets[name] = assetURL(name)
	}
	requireAsset := func(name string) error {
		if !names[name] {
			return fmt.Errorf("manifest references unknown asset %q", name)
		}
		return nil
	}
	platforms := releasePlatforms()
	seen := map[string]bool{}
	formats := []struct{ key, suffix string }{
		{"archive", ""}, {"installer", ""}, {"deb", ".deb"}, {"rpm", ".rpm"},
		{"archlinux", ".pkg.tar.zst"}, {"apk", ".apk"},
	}
	for _, variant := range manifest.Variants {
		key := variant.OS + "/" + variant.Architecture + "/" + variant.Edition
		wantImage, supported := platforms[key]
		if !supported || seen[key] || variant.Archive == "" {
			return nil, fmt.Errorf("unsupported, duplicate or incomplete variant %s", key)
		}
		seen[key] = true
		packages := map[string]string{
			"archive": variant.Archive, "installer": variant.Installer,
			"deb": variant.Deb, "rpm": variant.RPM, "archlinux": variant.ArchLinux, "apk": variant.APK,
		}
		if manifest.SchemaVersion == 1 && variant.Notice == "" {
			return nil, fmt.Errorf("schema 1 variant %s has no notice", key)
		}
		if variant.Notice != "" {
			if err := requireAsset(variant.Notice); err != nil {
				return nil, err
			}
		}
		for _, format := range formats {
			name := packages[format.key]
			sboms, hasSBOM := variant.SBOMs[format.key]
			if name == "" {
				if hasSBOM {
					return nil, fmt.Errorf("%s has %s SBOMs without a package", key, format.key)
				}
				continue
			}
			installerSuffix := map[string]string{"windows": ".msi", "darwin": ".pkg"}[variant.OS]
			validInstaller := installerSuffix != "" && strings.HasSuffix(name, installerSuffix)
			if format.key == "installer" && (variant.Edition != "generic" ||
				!slices.Contains([]string{"amd64", "arm64"}, variant.Architecture) ||
				!validInstaller) {
				return nil, fmt.Errorf("invalid installer for %s", key)
			}
			if format.suffix != "" && (variant.OS != "linux" || !strings.HasSuffix(name, format.suffix) ||
				format.key == "apk" && variant.Edition != "generic") {
				return nil, fmt.Errorf("invalid %s package for %s", format.key, key)
			}
			for _, required := range []string{name, sboms.SPDX, sboms.CycloneDX} {
				if err := requireAsset(required); err != nil {
					return nil, err
				}
			}
			fileFormat, err := packageFileFormat(name)
			if err != nil {
				return nil, err
			}
			data.Packages = append(data.Packages, ReleasePackage{
				variant.OS, variant.Architecture, variant.Edition, format.key,
				name, assetURL(name), assetURL(sboms.SPDX), assetURL(sboms.CycloneDX), fileFormat,
			})
		}
		for _, pair := range variant.SBOMs {
			for _, name := range []string{pair.SPDX, pair.CycloneDX} {
				if name != "" {
					if err := requireAsset(name); err != nil {
						return nil, err
					}
				}
			}
		}
		if (variant.Image != nil) != wantImage {
			return nil, fmt.Errorf("image support differs for %s", key)
		}
		if variant.Image != nil {
			sboms := variant.SBOMs["image"]
			for _, required := range []string{sboms.SPDX, sboms.CycloneDX} {
				if err := requireAsset(required); err != nil {
					return nil, err
				}
			}
			reference, err := containerReference(*variant.Image, manifest.Registry)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", key, err)
			}
			tagged, _, _ := strings.Cut(reference, "@")
			if i := strings.LastIndex(tagged, ":"); i > strings.LastIndex(tagged, "/") &&
				!strings.HasSuffix(tagged[i+1:], "-"+strings.TrimPrefix(manifest.Version, "v")) {
				return nil, fmt.Errorf("%s: container tag does not belong to %s", key, manifest.Version)
			}
			data.Images = append(data.Images, ReleaseImage{
				variant.OS, variant.Architecture, variant.Edition, reference,
				assetURL(sboms.SPDX), assetURL(sboms.CycloneDX),
				containerPackageURL(reference),
			})
		}
	}
	if len(seen) != len(platforms) {
		return nil, fmt.Errorf("release variants do not match supported platforms")
	}
	if manifest.Chart != nil {
		if manifest.Chart.Version != strings.TrimPrefix(manifest.Version, "v") {
			return nil, fmt.Errorf("chart/application version mismatch")
		}
		if err := requireAsset(manifest.Chart.Asset); err != nil {
			return nil, err
		}
		data.Chart = &ReleaseChart{manifest.Chart.Version, assetURL(manifest.Chart.Asset)}
	}
	if len(manifest.SourceBundle) > 0 {
		var name string
		if err := json.Unmarshal(manifest.SourceBundle, &name); err != nil || !sourceBundle.MatchString(name) {
			return nil, fmt.Errorf("invalid source bundle")
		}
		if err := requireAsset(name); err != nil {
			return nil, err
		}
		data.Sources = append(data.Sources, ReleaseSource{
			"complete", name, "Complete (Go + Bun)", assetURL(name), assetURL(manifest.ChecksumAsset),
		})
	}
	if len(manifest.SourceWithWebUIBundle) > 0 {
		var name string
		if err := json.Unmarshal(manifest.SourceWithWebUIBundle, &name); err != nil ||
			name != "bifroest-source-with-webui-bundle.tzst" && name != "bifroest-"+manifest.Version+"-source-with-webui-bundle.tzst" {
			return nil, fmt.Errorf("invalid prepared source bundle")
		}
		if err := requireAsset(name); err != nil {
			return nil, err
		}
		data.Sources = append(data.Sources, ReleaseSource{
			"prepared", name, "Prepared WebUI (Go only)", assetURL(name), assetURL(manifest.ChecksumAsset),
		})
	}
	return data, nil
}

// PublishedAssetNames accepts the existing line inventory, or a saved GitHub
// releases API response. It never makes an API request during a build/test.
func PublishedAssetNames(raw []byte) ([]string, error) {
	text := strings.TrimSpace(string(raw))
	if !strings.HasPrefix(text, "{") && !strings.HasPrefix(text, "[") {
		return strings.Split(text, "\n"), nil
	}
	type asset struct {
		Name string `json:"name"`
	}
	var assets []asset
	if strings.HasPrefix(text, "{") {
		var release struct {
			Assets []asset `json:"assets"`
		}
		if err := json.Unmarshal(raw, &release); err != nil {
			return nil, err
		}
		assets = release.Assets
	} else if err := json.Unmarshal(raw, &assets); err != nil {
		return nil, err
	}
	if len(assets) == 0 {
		return nil, fmt.Errorf("published release has no assets")
	}
	names := make([]string, len(assets))
	for i, asset := range assets {
		if asset.Name == "" {
			return nil, fmt.Errorf("published asset has no name")
		}
		names[i] = asset.Name
	}
	return names, nil
}

func containerPackageURL(reference string) string {
	result := "https://github.com/engity-com/bifroest/pkgs/container/bifroest"
	tagged, _, _ := strings.Cut(reference, "@")
	if i := strings.LastIndex(tagged, ":"); i > strings.LastIndex(tagged, "/") {
		result += "?tag=" + url.QueryEscape(tagged[i+1:])
	}
	return result
}

func packageFileFormat(name string) (string, error) {
	for _, format := range []struct{ suffix, name string }{
		{".pkg.tar.zst", "archlinux"}, {".tar.gz", "tgz"}, {".tgz", "tgz"},
		{".zip", "zip"}, {".msi", "msi"}, {".pkg", "pkg"}, {".deb", "deb"}, {".rpm", "rpm"}, {".apk", "apk"},
	} {
		if strings.HasSuffix(name, format.suffix) {
			return format.name, nil
		}
	}
	return "", fmt.Errorf("unsupported release package format %q", name)
}

func containerReference(image imageProjection, registry string) (string, error) {
	tagged, embedded, _ := strings.Cut(image.Tag, "@")
	tag := ""
	if strings.HasPrefix(tagged, "https://") || strings.HasPrefix(tagged, "http://") {
		u, err := url.Parse(tagged)
		if err != nil {
			return "", err
		}
		tag, tagged = u.Query().Get("tag"), ""
	} else if strings.LastIndex(tagged, ":") > strings.LastIndex(tagged, "/") {
		i := strings.LastIndex(tagged, ":")
		tag, registry = tagged[i+1:], tagged[:i]
	} else if tagged != "" {
		registry = tagged
	}
	if tag != "" && !imageTag.MatchString(tag) {
		return "", fmt.Errorf("invalid container tag")
	}
	digest, reference := image.PlatformDigest, image.PlatformReference
	if digest == "" {
		digest, reference = image.IndexDigest, image.IndexReference
	}
	if digest == "" {
		digest = embedded
	}
	if digest != "" && !imageDigest.MatchString(digest) {
		return "", fmt.Errorf("invalid container digest")
	}
	if reference != "" {
		repository, pinned, ok := strings.Cut(reference, "@")
		if !ok || repository == "" || pinned != digest {
			return "", fmt.Errorf("container reference/digest mismatch")
		}
		registry = repository
	}
	if registry == "" {
		registry = "ghcr.io/engity-com/bifroest"
	}
	if strings.ContainsAny(registry, " \r\n?#") || strings.Contains(registry, "://") {
		return "", fmt.Errorf("invalid registry")
	}
	if tag != "" {
		registry += ":" + tag
	}
	if digest != "" {
		registry += "@" + digest
	}
	if tag == "" && digest == "" {
		return "", fmt.Errorf("container image has neither tag nor digest")
	}
	return registry, nil
}
