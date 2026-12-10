package docsite

import (
	"encoding/xml"
	"image/png"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/net/html"
	"gopkg.in/yaml.v3"
)

type headMetadata struct {
	title string
	meta  map[string][]string
	links map[string][]string
}

func nodeText(node *html.Node) string {
	if node == nil {
		return ""
	}
	var result strings.Builder
	var visit func(*html.Node)
	visit = func(n *html.Node) {
		if n.Type == html.TextNode {
			result.WriteString(n.Data)
		}
		for child := n.FirstChild; child != nil; child = child.NextSibling {
			visit(child)
		}
	}
	visit(node)
	return result.String()
}

func readHead(t *testing.T, document *html.Node) headMetadata {
	t.Helper()
	result := headMetadata{meta: map[string][]string{}, links: map[string][]string{}}
	heads := descendants(document, func(n *html.Node) bool { return n.Data == "head" })
	if len(heads) != 1 {
		t.Fatal("expected exactly one head")
	}
	for _, n := range descendants(heads[0], func(n *html.Node) bool { return true }) {
		switch n.Data {
		case "title":
			result.title = nodeText(n)
		case "meta":
			key := attribute(n, "name")
			if key == "" {
				key = attribute(n, "property")
			}
			result.meta[key] = append(result.meta[key], attribute(n, "content"))
		case "link":
			key := attribute(n, "rel")
			result.links[key] = append(result.links[key], attribute(n, "href"))
		}
	}
	return result
}

func checkMetadata(t *testing.T, root, directory string, snapshot *Snapshot) {
	t.Helper()
	const site = "https://bifroest.engity.org"
	image := site + "/assets/social-banner.png"
	file, err := os.Open(filepath.Join(root, "docs/assets/social-banner.png"))
	if err != nil {
		t.Fatal(err)
	}
	dimensions, err := png.DecodeConfig(file)
	_ = file.Close()
	if err != nil {
		t.Fatal(err)
	}
	inventory, err := InventorySources(root)
	if err != nil {
		t.Fatal(err)
	}
	descriptions := map[string]string{}
	for source := range inventory.SourceSHA256 {
		raw, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(source)))
		if err != nil {
			t.Fatal(err)
		}
		var metadata struct {
			Description string `yaml:"description"`
		}
		if strings.HasPrefix(string(raw), "---\n") {
			parts := strings.SplitN(string(raw), "---", 3)
			if len(parts) != 3 {
				t.Fatalf("%s: malformed original front matter", source)
			}
			if err := yaml.Unmarshal([]byte(parts[1]), &metadata); err != nil {
				t.Fatal(err)
			}
		}
		description := strings.TrimSpace(metadata.Description)
		if description == "" {
			description = "Flexible SSH server and gateway with configurable authorization and session environments."
		}
		descriptions[sourceURL(strings.TrimPrefix(source, "docs/"))] = description
	}
	for _, page := range snapshot.Pages {
		filename := strings.TrimPrefix(page.URL, "/")
		if !strings.HasSuffix(filename, ".html") {
			filename += "index.html"
		}
		document, err := html.Parse(strings.NewReader(readOutput(t, directory, filename)))
		if err != nil {
			t.Fatal(err)
		}
		if len(classNodes(document, "td-section-index")) != 0 {
			t.Fatalf("%s: automatic child-page listing must be disabled everywhere", page.URL)
		}
		for _, content := range classNodes(document, "td-content") {
			for _, table := range descendants(content, func(n *html.Node) bool { return n.Data == "table" }) {
				if !slices.Contains(strings.Fields(attribute(table.Parent, "class")), "td-table-scroll") ||
					attribute(table.Parent, "tabindex") != "0" {
					t.Fatalf("%s: a documentation table is missing its focusable scroll region", page.URL)
				}
			}
		}
		head := readHead(t, document)
		url := site + page.URL
		for key, expected := range map[string]string{
			"og:title": head.title, "twitter:title": head.title, "og:url": url,
			"og:locale": "en_US", "og:image": image, "twitter:image": image,
			"og:image:type": "image/png", "og:image:width": strconv.Itoa(dimensions.Width),
			"og:image:height": strconv.Itoa(dimensions.Height),
			"twitter:site":    "@ENGITY_com", "twitter:card": "summary_large_image",
		} {
			if !slices.Equal(head.meta[key], []string{expected}) {
				t.Fatalf("%s: %s = %v, want %q exactly once", page.URL, key, head.meta[key], expected)
			}
		}
		if !slices.Equal(head.links["canonical"], []string{url}) {
			t.Fatalf("%s: canonical URL mismatch: %v", page.URL, head.links["canonical"])
		}
		description := head.meta["description"]
		if len(description) != 1 || description[0] == "" ||
			!slices.Equal(description, head.meta["og:description"]) ||
			!slices.Equal(description, head.meta["twitter:description"]) {
			t.Fatalf("%s: missing/inconsistent descriptions: %v", page.URL, head.meta)
		}
		if expected, ok := descriptions[page.URL]; ok && description[0] != expected {
			t.Fatalf("%s: description differs from authored source: %q, want %q", page.URL, description[0], expected)
		}
		kind := "article"
		if page.URL == "/" {
			kind = "website"
		}
		if !slices.Equal(head.meta["og:type"], []string{kind}) {
			t.Fatalf("%s: incorrect social page type", page.URL)
		}
		if page.URL == "/" || strings.HasPrefix(page.URL, "/setup/") {
			legacy := slices.Contains([]string{"/setup/distribution/", "/setup/on-host/", "/setup/in-docker/", "/setup/in-kubernetes/"}, page.URL)
			robots := "index, follow"
			if legacy {
				robots = "noindex, follow"
			}
			if !slices.Equal(head.meta["robots"], []string{robots}) {
				t.Fatalf("%s: duplicate or incorrect robots metadata: %v", page.URL, head.meta["robots"])
			}
		}
	}
	special := readHead(t, outputPage(t, directory, "migration-fixtures.md"))
	description := `Use "Keycloak" & Bifröst <locally>.`
	if special.title != `Migration "regression" & <fixtures> | Engity's Bifröst` ||
		!slices.Equal(special.meta["custom:example"], []string{description}) ||
		!slices.Equal(special.meta["description"], []string{description}) {
		t.Fatalf("special-character/custom metadata damaged: %+v", special)
	}
	for _, source := range []string{"migration-empty-description.md", "migration-missing-description.md"} {
		head := readHead(t, outputPage(t, directory, source))
		if !slices.Equal(head.meta["description"], []string{"Flexible SSH server and gateway with configurable authorization and session environments."}) {
			t.Fatalf("%s: site fallback replaced by generated content: %v", source, head.meta["description"])
		}
	}
	var sitemap struct {
		URLs []struct {
			Location string `xml:"loc"`
		} `xml:"url"`
	}
	raw, err := os.ReadFile(filepath.Join(directory, "sitemap.xml"))
	if err != nil {
		t.Fatal(err)
	}
	if err := xml.Unmarshal(raw, &sitemap); err != nil {
		t.Fatal(err)
	}
	if len(sitemap.URLs) == 0 {
		t.Fatal("empty sitemap")
	}
	for _, entry := range sitemap.URLs {
		if !slices.ContainsFunc(snapshot.Pages, func(page Page) bool { return entry.Location == site+page.URL }) ||
			strings.Contains(entry.Location, "/navigation/") || strings.Contains(entry.Location, "/legal/") && !strings.HasSuffix(entry.Location, "/legal/license/") {
			t.Fatalf("unpublished section or publication-prefix leak in sitemap: %s", entry.Location)
		}
	}
	checkRepositoryActions(t, directory)
}

func checkRepositoryActions(t *testing.T, directory string) {
	t.Helper()
	for _, source := range []string{"index.md", "setup/index.md", "concept.md", "reference/transports/tls/index.md", "reference/cli/key/export/index.md", "reference/cli/key/export/public.md"} {
		document := outputPage(t, directory, source)
		base := "https://github.com/engity-com/bifroest/"
		path := "main/docs/" + source
		for action, expected := range map[string]string{
			"edit_page":    base + "edit/" + path,
			"view_history": base + "commits/" + path,
		} {
			links := descendants(document, func(n *html.Node) bool {
				return n.Data == "a" && attribute(n, "data-td-action") == action
			})
			if len(links) != 1 || attribute(links[0], "href") != expected {
				t.Fatalf("%s: native %s action does not name its actual Hugo source", source, action)
			}
		}
		sourceLinks := descendants(document, func(n *html.Node) bool {
			return n.Data == "a" && strings.TrimSpace(nodeText(n)) == "View source"
		})
		menu := findID(document, "td-page-actions-menu")
		if len(sourceLinks) != 1 || menu == nil || sourceLinks[0].Parent.Parent != menu ||
			attribute(sourceLinks[0], "href") != base+"blob/"+path {
			t.Fatalf("%s: expected one View source link, inside the native menu, naming the actual Hugo source", source)
		}
	}
}

func checkMinimumVersionNotes(t *testing.T, directory string) {
	t.Helper()
	for source, count := range map[string]int{
		"reference/connection/http/index.md": 2, "setup/kubernetes.md": 1, "migration-fixtures.md": 3,
	} {
		document := outputPage(t, directory, source)
		buttons := classNodes(document, "minimum-version-note")
		if len(buttons) != count {
			t.Fatalf("%s: coverage-note count differs: %d", source, len(buttons))
		}
		seen := map[string]bool{}
		for _, button := range buttons {
			target := attribute(button, "popovertarget")
			note := findID(document, target)
			codes := descendants(button.Parent, func(n *html.Node) bool { return n.Data == "code" })
			if button.Data != "button" || attribute(button, "type") != "button" || len(codes) != 1 {
				t.Fatalf("%s: version code and hint button no longer share a table cell", source)
			}
			version := nodeText(codes[0])
			if seen[target] || note == nil || attribute(button, "aria-describedby") != target ||
				attribute(note, "popover") != "auto" || attribute(note, "role") != "note" ||
				!strings.Contains(attribute(button, "aria-label"), version) ||
				attribute(button, "title") != nodeText(note) ||
				!strings.HasPrefix(nodeText(note), "Expected minimum version "+version+", not a verified lower bound.") {
				t.Fatalf("%s: duplicate, detached or unqualified coverage note %s", source, target)
			}
			if injected := descendants(button.Parent, func(n *html.Node) bool { return n.Data == "script" || n.Data == "img" }); len(injected) != 0 {
				t.Fatal("coverage-note input was rendered as active HTML")
			}
			seen[target] = true
		}
		if source == "reference/connection/http/index.md" {
			for i, version := range []string{"8.15.0", "8.16.0"} {
				note := attribute(buttons[i], "title")
				for _, expected := range []string{
					"Expected minimum version " + version + ",",
					"curl 8.18.0 on Linux", "curl 8.22.0 on Windows",
					"macOS has not been tested natively.",
				} {
					if !strings.Contains(note, expected) {
						t.Fatalf("curl %s: missing coverage qualification %q", version, expected)
					}
				}
			}
			for _, expected := range []string{"failed concurrent duplex", "unsuitable for SSH over WSS"} {
				if !strings.Contains(attribute(buttons[1], "title"), expected) {
					t.Fatalf("Windows WSS warning lost: %s", expected)
				}
			}
		}
		if source == "migration-fixtures.md" {
			version := `8.15.0<script>alert("version")</script>`
			tested := `curl "8.18.0" <img src=x onerror="alert(1)"> & others.`
			note := attribute(buttons[2], "title")
			if !strings.Contains(note, version) || !strings.Contains(note, tested) {
				t.Fatal("escaped coverage-note text was damaged")
			}
		}
	}
}
