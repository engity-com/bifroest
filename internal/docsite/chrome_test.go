package docsite

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/net/html"
)

func checkNativeChrome(t *testing.T, rootDirectory, directory, prefix string) {
	t.Helper()
	document := outputPage(t, directory, "reference/environment/docker.md")
	root := descendants(document, func(node *html.Node) bool { return node.Data == "html" })
	if len(root) != 1 || attribute(root[0], "data-td-site-preset") != "slate" ||
		attribute(root[0], "data-td-preset") != "slate" || attribute(root[0], "data-td-typography") != "technical" {
		t.Fatal("documentation no longer uses OINK's native Slate preset and typography")
	}
	if len(classNodes(document, "bifroest-versions")) != 0 {
		t.Fatal("custom version dropdown returned")
	}
	navigation := classNodes(document, "td-nav-menu-zone")
	if len(navigation) != 1 {
		t.Fatal("native top navigation missing")
	}
	entries := descendants(navigation[0], func(node *html.Node) bool {
		return node.Data == "a" && attribute(node, "data-td-navbar-level") == "0"
	})
	expected := []struct{ label, path, icon string }{
		{"Home", "", "fa-house"}, {"Getting started", "setup/", "fa-rocket"},
		{"Reference", "reference/", "fa-book"}, {"File formats", "formats/", "fa-file-code"},
		{"Community", "community/", "fa-people-group"},
	}
	if len(entries) != len(expected) {
		t.Fatalf("native top navigation has %d entries, want %d", len(entries), len(expected))
	}
	for i, entry := range expected {
		link := entries[i]
		if strings.TrimSpace(nodeText(link)) != entry.label || attribute(link, "href") != "/"+entry.path ||
			len(classNodes(link, entry.icon)) != 1 {
			t.Fatalf("top entry %q lost its order, label, icon or publication prefix", entry.label)
		}
		active := strings.Contains(attribute(link, "class"), "active")
		if active != (entry.label == "Reference") {
			t.Fatalf("incorrect active section for configuration reference: %s", entry.label)
		}
		panel := findID(document, attribute(link, "aria-controls"))
		if panel == nil || attribute(panel, "hidden") != "" || len(linksIn(panel)) == 0 {
			t.Fatalf("native dropdown missing for %s", entry.label)
		}
		seenIcons := map[string]bool{}
		for _, child := range descendants(panel, func(node *html.Node) bool { return node.Data == "a" }) {
			icons := descendants(child, func(node *html.Node) bool { return node.Data == "i" && node.Parent == child })
			if len(icons) != 1 || strings.Contains(attribute(icons[0], "class"), "fa-link") {
				t.Fatalf("%s: dropdown item %q has no topic icon or kept the generic link placeholder", entry.label, attribute(child, "aria-label"))
			}
			icon := attribute(icons[0], "class")
			if seenIcons[icon] {
				t.Fatalf("%s: distinct dropdown topics repeat icon %q", entry.label, icon)
			}
			seenIcons[icon] = true
		}
	}
	icons := descendants(document, func(node *html.Node) bool {
		return node.Data == "link" && attribute(node, "rel") == "icon"
	})
	if len(icons) != 1 || attribute(icons[0], "type") != "image/svg+xml" {
		t.Fatal("repository-owned SVG favicon missing")
	}
	iconURL := strings.TrimPrefix(attribute(icons[0], "href"), "/")
	iconBytes, err := os.ReadFile(filepath.Join(directory, filepath.FromSlash(iconURL)))
	if err != nil {
		t.Fatal(err)
	}
	wantIcon, err := os.ReadFile(filepath.Join(rootDirectory, "docs/assets/favicon.svg"))
	if err != nil || !bytes.Equal(iconBytes, wantIcon) {
		t.Fatal("favicon does not reuse the existing MkDocs artwork")
	}
	wordmarks := append(classNodes(document, "td-nav-wordmark"), classNodes(document, "td-shell-brand-logo--wordmark")...)
	if len(wordmarks) != 2 || len(classNodes(document, "td-shell-wordmark")) != 0 || len(classNodes(document, "td-nav-title")) != 0 {
		t.Fatal("existing SVG wordmark was replaced with theme-generated lettering")
	}
	for _, image := range wordmarks {
		if image.Data != "img" || attribute(image, "src") != "/assets/logo-with-text.svg#wordmark" ||
			!strings.Contains(attribute(image.Parent, "aria-label"), "Engity's Bifröst") {
			t.Fatal("native branding does not use the original accessible SVG lettering")
		}
	}
	source, err := os.ReadFile(filepath.Join(rootDirectory, "docs/assets/logo-with-text.svg"))
	if err != nil {
		t.Fatal(err)
	}
	published, err := os.ReadFile(filepath.Join(directory, "assets/logo-with-text.svg"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(source, published) {
		t.Fatal("published wordmark differs from the original repository-owned artwork")
	}
	digest := sha256.Sum256(source)
	scripts := descendants(document, func(node *html.Node) bool {
		return node.Data == "script" && attribute(node, "data-bifroest-brand-version") == hex.EncodeToString(digest[:])
	})
	if len(scripts) != 1 {
		t.Fatal("wordmark cache revision does not follow the actual SVG source")
	}
	header := classNodes(document, "td-nav-version-menu")
	footer := classNodes(document, "td-version-menu")
	if len(header) != 1 || len(footer) != 1 {
		t.Fatal("native header/footer version menus missing")
	}
	for _, menu := range append(header, footer...) {
		triggers := descendants(menu, func(node *html.Node) bool {
			return node.Data == "button" && attribute(node, "aria-label") == "Documentation versions"
		})
		if len(triggers) != 1 || attribute(triggers[0], "aria-expanded") != "false" {
			t.Fatal("native version-menu trigger missing")
		}
		links := descendants(menu, func(node *html.Node) bool { return node.Data == "a" })
		if len(links) != 2 || attribute(links[0], "href") != "https://bifroest.engity.org"+prefix ||
			attribute(links[0], "aria-current") != "page" ||
			attribute(links[1], "aria-current") != "" ||
			attribute(links[1], "href") != "https://bifroest.engity.org/latest/" {
			t.Fatal("native version menu lost its current/latest offline links")
		}
		if strings.HasPrefix(prefix, "/pr-") && nodeText(links[0]) != "PR-"+strings.Trim(strings.TrimPrefix(prefix, "/pr-"), "/") {
			t.Fatal("PR preview is mislabeled as a published release")
		}
	}
}

func checkLanding(t *testing.T, directory, prefix string) {
	t.Helper()
	document := outputPage(t, directory, "index.md")
	headings := descendants(document, func(node *html.Node) bool { return node.Data == "h1" })
	if len(headings) != 1 || len(classNodes(document, "td-landing-hero")) != 1 ||
		len(classNodes(document, "td-landing-card")) != 15 || findID(document, "td-section-nav") != nil {
		t.Fatal("Home lost its hero, consistent navigation/feature/workflow cards or standalone landing layout")
	}
	heading := headings[0]
	if attribute(heading, "id") != "bifroest-home-title" || heading.FirstChild == nil ||
		heading.FirstChild.Type != html.TextNode || heading.FirstChild.NextSibling != nil ||
		nodeText(heading) != "Engity's Bifröst" {
		t.Fatal("home H1 must contain only the product name as plain HTML text")
	}
	wordmarks := classNodes(document, "bifroest-home-wordmark")
	if len(wordmarks) != 1 || wordmarks[0].Parent != heading.Parent {
		t.Fatal("the visible wordmark must be separate from the H1")
	}
	brand := descendants(wordmarks[0], func(node *html.Node) bool { return node.Data == "svg" })
	if len(brand) != 1 || attribute(brand[0], "aria-hidden") != "true" || attribute(brand[0], "focusable") != "false" ||
		attribute(brand[0], "viewBox") != "1050 480 1864 790" ||
		nodeText(findID(brand[0], "bifroest-home-brand-title")) != nodeText(heading) ||
		len(descendants(brand[0], func(node *html.Node) bool { return node.Data == "style" })) != 0 {
		t.Fatal("hero must keep the original visual wordmark without exposing a second heading or embedding standalone SVG styles")
	}
	if len(classNodes(document, "bifroest-logo")) != 0 {
		t.Fatal("redundant lower-page logo returned")
	}
	features := findID(document, "features")
	if features == nil || len(classNodes(features, "td-landing-card")) != 5 ||
		len(classNodes(findID(document, "choose-your-task"), "td-landing-card")) != 6 {
		t.Fatal("features or practical guides are not integrated into the landing's card layout")
	}
	for _, qualification := range []string{"isolation depends on the permissions",
		"not raw keyboard input or SFTP", "still needs an end-to-end check"} {
		if !strings.Contains(nodeText(features), qualification) {
			t.Fatalf("landing redesign lost an important product qualification: %s", qualification)
		}
	}
	actions := classNodes(document, "td-landing-hero__actions")
	if len(actions) != 1 {
		t.Fatal("landing hero actions missing")
	}
	links := linksIn(actions[0])
	if len(links) != 3 || links[0] != prefix+"setup/" || links[1] != prefix+"usecases/" || links[2] != prefix+"guides/" {
		t.Fatalf("landing actions leave the artifact or target wrong sections: %v", links)
	}
	for _, id := range []string{"engitys-bifrost", "ssh-access-your-identities-your-environments", "choose-your-task",
		"features", "more-topics", "Logo", "Title", "Engity", "Name"} {
		if findID(document, id) == nil {
			t.Fatalf("landing dropped original content/brand anchor %s", id)
		}
	}
	if icons := descendants(document, func(node *html.Node) bool {
		return node.Data == "link" && attribute(node, "rel") == "icon" && attribute(node, "type") == "image/svg+xml"
	}); len(icons) != 1 {
		t.Fatal("landing lacks the same SVG favicon as the documentation")
	}
}
