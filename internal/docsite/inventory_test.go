package docsite

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestSnapshotAndPublicationPrefixes(t *testing.T) {
	directory := t.TempDir()
	files := map[string]string{
		"index.html":        `<title>Home &amp; docs</title><a href="./guide/#MixedCase">Guide</a>`,
		"guide/index.html":  `<h2 id="MixedCase">Entry</h2><a href="../">Home</a><img src="../assets/vector.bin">`,
		"assets/vector.bin": "\x00\x01\xff",
	}
	for name, content := range files {
		target := filepath.Join(directory, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(target), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(target, []byte(content), 0644); err != nil {
			t.Fatal(err)
		}
	}
	snapshot, err := SnapshotSite(directory)
	if err != nil {
		t.Fatal(err)
	}
	for _, prefix := range []string{"/", "/v1.2.3/", "/pr-42/"} {
		if failures := CheckLinks(snapshot, prefix); len(failures) > 0 {
			t.Fatalf("%s: %v", prefix, failures)
		}
	}
	for _, page := range snapshot.Pages {
		if page.URL == "/" && page.Title != "Home & docs" {
			t.Fatalf("unexpected title %q", page.Title)
		}
	}
	snapshot.Pages[0].Links = append(snapshot.Pages[0].Links, "/guide/#MixedCase")
	if failures := CheckLinks(snapshot, "/v1.2.3/"); len(failures) != 1 {
		t.Fatalf("root escape not detected: %v", failures)
	}
}

func TestMissingContractsPreserveCaseAndVectorBytes(t *testing.T) {
	before := &Snapshot{
		Pages:  []Page{{URL: "/guide/", IDs: []string{"property-loginAllowed", "old"}}},
		Assets: map[string]string{"/assets/audit-format-vectors/data.bin": "original"},
	}
	after := &Snapshot{
		Pages:  []Page{{URL: "/guide/", IDs: []string{"property-loginallowed"}}},
		Assets: map[string]string{"/assets/audit-format-vectors/data.bin": "changed"},
	}
	missing := MissingContracts(before, after)
	if len(missing) != 3 || !slices.Contains(missing, "/guide/#property-loginAllowed") {
		t.Fatalf("unexpected missing contracts: %v", missing)
	}
}

func TestInventoryPreservesNavigationAndSkipsThemeSources(t *testing.T) {
	root := t.TempDir()
	for name, content := range map[string]string{
		"docs/index.md":                   "# Home\n{{% property name=\"enabled\" %}}\n## Setup {#setup}\n[Other](other/index.md#MixedCase)",
		"docs/other/index.md":             "A section with an existing index.",
		"docs/layouts/reference-entry.md": "not documentation content",
		"docs/hugo.yaml":                  "menus:\n  main:\n    - identifier: home\n      name: Home\n    - identifier: reference\n      name: Reference\n",
		"docs/data/docs_nav.json":         `{"sections":[{"menu":"home","url":"/"},{"menu":"reference","children":[{"children":[{"url":"/other/"}]},{"url":"https://github.com/engity-com/bifroest"}]}]}`,
	} {
		target := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(target), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(target, []byte(content), 0644); err != nil {
			t.Fatal(err)
		}
	}
	inventory, err := InventorySources(root)
	if err != nil {
		t.Fatal(err)
	}
	if inventory.MarkdownFiles != 2 || inventory.Shortcodes["property"] != 1 ||
		inventory.ExplicitAnchors != 1 || inventory.MarkdownLinks != 1 {
		t.Fatalf("incorrect source inventory: %+v", inventory)
	}
	tree := inventory.NavigationTree
	if tree[1].Children[0].Children[0].Source != "other/index.md" || tree[1].Children[1].Source != "https://github.com/engity-com/bifroest" {
		t.Fatalf("navigation hierarchy was lost: %+v", tree)
	}
	if len(inventory.SourceSHA256) != 2 {
		t.Fatal("source inventory incomplete")
	}
}

func TestContentContractsExcludeThemeChrome(t *testing.T) {
	page, err := ParsePage([]byte(`<nav id="old-theme-sidebar"></nav>
<article class="md-content__inner md-typeset"><h2 id="property-loginAllowed">Property</h2><span id="__codelineno-1"></span></article>`))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(page.ContentIDs, []string{"property-loginAllowed"}) {
		t.Fatalf("theme implementation leaked into public contracts: %v", page.ContentIDs)
	}
}
