package docsite

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/net/html"
)

func TestPublishedReleaseInputs(t *testing.T) {
	if os.Getenv("BIFROEST_TEST_DOCS_HUGO") != "1" {
		t.Skip("run mise run test:docs with locally captured release inputs")
	}
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile("testdata/published-releases.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixtures []struct {
		Tag       string `json:"tag"`
		SHA256    string `json:"manifest_sha256"`
		Published int    `json:"published_assets"`
		Packages  int    `json:"packages"`
		Sources   int    `json:"sources"`
	}
	if err := json.Unmarshal(raw, &fixtures); err != nil {
		t.Fatal(err)
	}
	for _, fixture := range fixtures {
		t.Run(fixture.Tag, func(t *testing.T) {
			// Capturing these public inputs is an explicit preparation step.
			// The ordinary test/build never uses the network.
			base := filepath.Join(root, "var/docs-migration/releases", fixture.Tag)
			manifest, err := os.ReadFile(filepath.Join(base, "manifest.json"))
			if os.IsNotExist(err) {
				t.Skip("optional published manifest absent; see CONTRIBUTING.md")
			}
			if err != nil {
				t.Fatal(err)
			}
			sum := sha256.Sum256(manifest)
			if hex.EncodeToString(sum[:]) != fixture.SHA256 {
				t.Fatal("published manifest differs from the reviewed capture")
			}
			inventory, err := os.ReadFile(filepath.Join(base, "release.json"))
			if err != nil {
				t.Fatal(err)
			}
			names, err := PublishedAssetNames(inventory)
			if err != nil {
				t.Fatal(err)
			}
			release, err := ValidateRelease(manifest, names, fixture.Tag)
			if err != nil {
				t.Fatal(err)
			}
			if len(names) != fixture.Published || len(release.Packages) != fixture.Packages || len(release.Sources) != fixture.Sources {
				t.Fatalf("published release projection changed: assets=%d packages=%d sources=%d", len(names), len(release.Packages), len(release.Sources))
			}
			directory := t.TempDir()
			prefix := "/" + fixture.Tag + "/"
			if err := BuildSite(t.Context(), root, directory, "https://bifroest.engity.org"+prefix, release); err != nil {
				t.Fatal(err)
			}
			checkReleaseOutput(t, directory, prefix, release)
		})
	}
}

func checkReleaseOutput(t *testing.T, directory, prefix string, release *ReleaseData) {
	t.Helper()
	snapshot, err := SnapshotSite(directory)
	if err != nil {
		t.Fatal(err)
	}
	checkArtifactLinks(t, snapshot, "/", prefix)
	document := outputPage(t, directory, "setup/source-builds.md")
	for _, platform := range []string{"linux", "macos", "windows"} {
		if (findID(document, platform) != nil) != (len(release.Sources) != 0) {
			t.Fatalf("source platform %s is missing or advertises unavailable source commands", platform)
		}
	}
	wantTabs := 0
	if len(release.Sources) > 1 {
		wantTabs = 3
	}
	if got := len(classNodes(document, "td-tabs")); got != wantTabs {
		t.Fatalf("source tabs=%d, want %d for %d available bundles", got, wantTabs, len(release.Sources))
	}
	if len(release.Sources) == 0 && !strings.Contains(nodeText(document), "No source bundle is published for this release.") {
		t.Fatal("missing explicit legacy source-bundle fallback")
	}
	for _, platform := range []string{"linux", "macos", "windows"} {
		document := outputPage(t, directory, "setup/"+platform+".md")
		if platform == "linux" {
			checkLinuxInstallationAnchors(t, document)
		}
		for _, table := range descendants(document, func(n *html.Node) bool { return attribute(n, "data-kind") == "package_downloads" }) {
			for _, link := range linksIn(table) {
				found := false
				for _, pkg := range release.Packages {
					found = found || link == pkg.URL || link == pkg.SPDX || link == pkg.CycloneDX
				}
				if !found {
					t.Fatalf("%s: invented package or SBOM: %s", platform, link)
				}
			}
		}
	}
}

func TestHugoReleaseProfiles(t *testing.T) {
	if os.Getenv("BIFROEST_TEST_DOCS_HUGO") != "1" {
		t.Skip("run mise run test:docs")
	}
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	for _, profile := range []string{"complete", "prepared", "none", "legacy"} {
		t.Run(profile, func(t *testing.T) {
			schema := 2
			if profile == "legacy" {
				schema = 1
			}
			raw, published := releaseFixture(t, schema)
			var manifest map[string]any
			if err := json.Unmarshal(raw, &manifest); err != nil {
				t.Fatal(err)
			}
			if profile != "complete" {
				delete(manifest, "sourceBundle")
			}
			if profile != "prepared" {
				delete(manifest, "sourceWithWebUIBundle")
			}
			if profile == "legacy" {
				delete(manifest, "chart")
			}
			raw, err := json.Marshal(manifest)
			if err != nil {
				t.Fatal(err)
			}
			release, err := ValidateRelease(raw, published, "v1.2.3-beta1")
			if err != nil {
				t.Fatal(err)
			}
			directory := t.TempDir()
			prefix := "/" + release.Version + "/"
			if err := BuildSite(t.Context(), root, directory, "https://bifroest.engity.org"+prefix, release); err != nil {
				t.Fatal(err)
			}
			checkReleaseOutput(t, directory, prefix, release)
		})
	}
}
