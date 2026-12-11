package docsite

import (
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/net/html"
)

func outputPage(t *testing.T, directory, source string) *html.Node {
	t.Helper()
	document, err := html.Parse(strings.NewReader(readOutput(t, directory, strings.TrimPrefix(sourceURL(source), "/")+"index.html")))
	if err != nil {
		t.Fatal(err)
	}
	// Most content assertions compare destinations, not URL spelling. Resolve
	// page-relative URLs in the canonical mount. Portability itself is tested
	// against the unmodified HTML and both mounts in the browser.
	canonical := descendants(document, func(node *html.Node) bool {
		return node.Data == "link" && attribute(node, "rel") == "canonical"
	})
	if len(canonical) == 1 {
		base, err := url.Parse(attribute(canonical[0], "href"))
		if err != nil {
			t.Fatal(err)
		}
		resolveRelativeTestLinks(document, base)
	}
	return document
}

func resolveRelativeTestLinks(document *html.Node, base *url.URL) {
	for _, node := range descendants(document, func(*html.Node) bool { return true }) {
		for i, attr := range node.Attr {
			if (attr.Key != "href" && attr.Key != "src") ||
				(!strings.HasPrefix(attr.Val, "./") && !strings.HasPrefix(attr.Val, "../")) {
				continue
			}
			if relative, err := url.Parse(attr.Val); err == nil {
				target := base.ResolveReference(relative)
				target.Scheme, target.Host = "", ""
				node.Attr[i].Val = target.String()
			}
		}
	}
}

func attribute(node *html.Node, key string) string {
	for _, attr := range node.Attr {
		if attr.Key == key {
			return attr.Val
		}
	}
	return ""
}

func descendants(node *html.Node, match func(*html.Node) bool) []*html.Node {
	var result []*html.Node
	if node == nil {
		return result
	}
	var visit func(*html.Node)
	visit = func(current *html.Node) {
		if current.Type == html.ElementNode && match(current) {
			result = append(result, current)
		}
		for child := current.FirstChild; child != nil; child = child.NextSibling {
			visit(child)
		}
	}
	visit(node)
	return result
}

func linksIn(node *html.Node) []string {
	var result []string
	for _, link := range descendants(node, func(n *html.Node) bool { return n.Data == "a" }) {
		result = append(result, attribute(link, "href"))
	}
	return result
}

func classNodes(node *html.Node, class string) []*html.Node {
	return descendants(node, func(n *html.Node) bool {
		return slices.Contains(strings.Fields(attribute(n, "class")), class)
	})
}

func checkDocumentationContent(t *testing.T, root, directory, prefix string, release *ReleaseData) {
	t.Helper()
	inventory, err := InventorySources(root)
	if err != nil {
		t.Fatal(err)
	}
	for name := range inventory.SourceSHA256 {
		source := strings.TrimPrefix(name, "docs/")
		output := strings.TrimPrefix(sourceURL(source), "/") + "index.html"
		if _, err := os.Stat(filepath.Join(directory, filepath.FromSlash(output))); err != nil {
			t.Fatalf("%s no longer renders at its original path: %v", name, err)
		}
	}
	for _, source := range inventory.Navigation {
		document := outputPage(t, directory, source)
		if headings := descendants(document, func(n *html.Node) bool { return n.Data == "h1" }); len(headings) != 1 {
			t.Fatalf("%s: expected one H1, got %d", source, len(headings))
		}
	}
	checkNavigation(t, directory, prefix, inventory)
	checkInstallationComponents(t, directory, prefix, release)
	checkRenderedDownloadIcons(t, directory)
	checkRenderedSupportIcons(t, directory)

	search, err := ReadSearchIndex(directory)
	if err != nil {
		t.Fatal(err)
	}
	for _, excluded := range []string{"setup/distribution/", "setup/on-host/", "reference/cli/run/", "migration-fixtures/", "navigation/"} {
		for _, item := range search {
			if strings.Contains(item.Ref, excluded) {
				t.Fatalf("excluded page leaked into local search: %s", item.Ref)
			}
		}
	}
	for _, source := range []string{"setup/distribution.md", "setup/on-host.md"} {
		content := readOutput(t, directory, strings.TrimPrefix(sourceURL(source), "/")+"index.html")
		if !strings.Contains(content, `name="robots" content="noindex, follow"`) ||
			!strings.Contains(content, "data-legacy-redirect=") || !strings.Contains(content, "/js/legacy-redirects.") {
			t.Fatalf("%s: legacy redirect/noindex contract lost", source)
		}
	}
	upgrade := outputPage(t, directory, "setup/upgrade.md")
	headline := classNodes(upgrade, "upgrade-notes-headline")
	if len(headline) != 1 || attribute(headline[0], "data-release") != release.Version ||
		attribute(headline[0], "data-baseline") != "v0.7.7" {
		t.Fatal("explicit upgrade baseline/release lost")
	}
	for _, source := range []string{"legal/license.md", "community/code-of-conduct.md", "setup/linux.md"} {
		content := readOutput(t, directory, strings.TrimPrefix(sourceURL(source), "/")+"index.html")
		if strings.Contains(content, "--8&lt;--") || strings.Contains(content, "{{%") {
			t.Fatalf("%s: repository snippet was not rendered", source)
		}
	}
	// The ignored MkDocs reference is optional on a fresh checkout. When
	// present, every captured URL/content ID and public vector is compared.
	baseline, err := os.ReadFile(filepath.Join(root, "var/docs-migration/reference.json"))
	if err == nil {
		var before Snapshot
		if err := json.Unmarshal(baseline, &before); err != nil {
			t.Fatal(err)
		}
		after, err := SnapshotSite(directory)
		if err != nil {
			t.Fatal(err)
		}
		if missing := MissingContracts(&before, after); len(missing) != 0 {
			t.Fatalf("MkDocs contracts lost: %v", missing)
		}
		checkCopiedExamples(t, root, directory, release)
	} else if !os.IsNotExist(err) {
		t.Fatal(err)
	}
}

func checkCopiedExamples(t *testing.T, root, directory string, release *ReleaseData) {
	t.Helper()
	codeValues := func(document *html.Node, fencedOnly bool) []string {
		var result []string
		for _, node := range descendants(document, func(n *html.Node) bool {
			return n.Data == "code" && (!fencedOnly || n.Parent != nil && n.Parent.Data == "pre")
		}) {
			text := strings.TrimSpace(textElements(t, nodeHTML(t, node), "code")[0])
			for ancestor := node.Parent; ancestor != nil; ancestor = ancestor.Parent {
				if slices.Contains(strings.Fields(attribute(ancestor, "class")), "property-description-default-block") {
					// The old macro escaped Markdown ticks even inside fenced
					// JSON, producing invalid \` escapes. Preserve the actual
					// default value, not this renderer-specific escaping bug.
					text = strings.ReplaceAll(text, "\\`", "`")
					break
				}
			}
			if json.Valid([]byte(text)) {
				var value any
				if err := json.Unmarshal([]byte(text), &value); err != nil {
					t.Fatal(err)
				}
				raw, err := json.Marshal(value)
				if err != nil {
					t.Fatal(err)
				}
				text = string(raw)
			}
			result = append(result, text)
		}
		return result
	}
	for _, source := range []string{
		"reference/environment/docker.md", "reference/testing/reports.md", "reference/cli/key/export/public.md",
		"setup/linux.md", "setup/macos.md", "setup/windows.md",
	} {
		old := outputPage(t, filepath.Join(root, "var/docs-migration/reference"), source)
		current := outputPage(t, directory, source)
		// JSON compaction can turn a generated default block into inline code.
		// Its value, not that presentation threshold, is the contract.
		codes := codeValues(current, false)
		for _, text := range codeValues(old, true) {
			text = strings.ReplaceAll(text, "/releases/latest/download/", "/releases/download/"+release.Version+"/")
			text = strings.ReplaceAll(text, "raw.githubusercontent.com/engity-com/bifroest/main/", "raw.githubusercontent.com/engity-com/bifroest/"+release.Version+"/")
			if !slices.Contains(codes, text) {
				t.Fatalf("%s: reference example changed:\n%s", source, text)
			}
		}
	}
}

func checkNavigation(t *testing.T, directory, prefix string, inventory *Inventory) {
	t.Helper()
	document := outputPage(t, directory, "reference/cli/key/export/public.md")
	var want []string
	sources := inventory.Navigation
	for _, source := range sources {
		want = append(want, prefix+strings.TrimPrefix(sourceURL(source), "/"))
	}
	checkScopedSidebars(t, directory, prefix, inventory)
	for i, source := range sources {
		current := outputPage(t, directory, source)
		for _, edge := range []struct {
			rel   string
			index int
		}{{"prev", i - 1}, {"next", i + 1}} {
			links := descendants(current, func(n *html.Node) bool { return n.Data == "link" && attribute(n, "rel") == edge.rel })
			if edge.index < 0 || edge.index >= len(want) {
				if len(links) != 0 {
					t.Fatalf("%s: unexpected %s link", source, edge.rel)
				}
			} else if len(links) != 1 || attribute(links[0], "href") != want[edge.index] {
				t.Fatalf("%s: %s does not follow authored navigation", source, edge.rel)
			}
		}
	}
	breadcrumbs := classNodes(document, "td-breadcrumbs")
	if len(breadcrumbs) != 1 || !slices.Equal(linksIn(breadcrumbs[0]), []string{
		prefix + "reference/", prefix + "reference/cli/", prefix + "reference/cli/key/", prefix + "reference/cli/key/export/",
	}) {
		t.Fatal("deep CLI breadcrumbs lost their hierarchy")
	}
	context := outputPage(t, directory, "reference/context/index.md")
	contents := classNodes(context, "td-content")
	if len(contents) != 1 {
		t.Fatal("context index missing")
	}
	variants := descendants(contents[0], func(n *html.Node) bool { return n.Data == "ol" })
	if len(variants) != 1 {
		t.Fatal("context variants list missing or duplicated")
	}
	contextLinks := linksIn(variants[0])
	var expected []string
	for _, link := range want {
		if strings.HasPrefix(link, prefix+"reference/context/") && link != prefix+"reference/context/" {
			expected = append(expected, link)
		}
	}
	if !slices.Equal(contextLinks, expected) {
		t.Fatalf("context variants reordered or duplicated: %v", contextLinks)
	}

	transports := outputPage(t, directory, transportOverview)
	contents = classNodes(transports, "td-content")
	if len(contents) != 1 {
		t.Fatal("Transports content is missing")
	}
	variants = descendants(contents[0], func(n *html.Node) bool { return n.Data == "ol" })
	if len(variants) != 1 || !slices.Equal(linksIn(variants[0]), []string{prefix + "reference/transports/tls/"}) {
		t.Fatal("Transports overview must list TLS as its only variant")
	}
	tls := outputPage(t, directory, "reference/transports/tls/index.md")
	breadcrumbs = classNodes(tls, "td-breadcrumbs")
	if len(breadcrumbs) != 1 || !slices.Equal(linksIn(breadcrumbs[0]), []string{prefix + "reference/", prefix + "reference/transports/"}) {
		t.Fatal("TLS does not link back to its Transports section")
	}
	sidebar := findID(tls, "td-section-nav")
	tlsLinks := descendants(sidebar, func(n *html.Node) bool {
		return n.Data == "a" && attribute(n, "href") == prefix+"reference/transports/tls/"
	})
	if len(tlsLinks) != 1 || len(descendants(tlsLinks[0], func(n *html.Node) bool { return n.Data == "i" })) != 0 {
		t.Fatal("TLS must be a sidebar link without an icon")
	}
}

const transportOverview = "reference/transports/index.md"

func checkScopedSidebars(t *testing.T, directory, prefix string, inventory *Inventory) {
	t.Helper()
	var collect func(NavigationNode) []string
	collect = func(node NavigationNode) []string {
		var sources []string
		if strings.HasSuffix(node.Source, ".md") {
			sources = append(sources, node.Source)
		}
		for _, child := range node.Children {
			sources = append(sources, collect(child)...)
		}
		return sources
	}
	for _, section := range inventory.NavigationTree {
		sources := collect(section)
		var want []string
		for _, source := range sources {
			want = append(want, prefix+strings.TrimPrefix(sourceURL(source), "/"))
		}
		checkedSources := slices.Clone(sources)
		if section.Title == "Reference" {
			checkedSources = append(checkedSources, "reference/cli/run.md", "reference/cli/audit/decrypt.md")
		}
		for _, source := range checkedSources {
			document := outputPage(t, directory, source)
			if source == "index.md" {
				if findID(document, "td-section-nav") != nil || len(classNodes(document, "td-landing-hero")) != 1 ||
					findID(document, "engitys-bifrost") == nil || len(descendants(document, func(node *html.Node) bool {
					return node.Data == "h1"
				})) != 1 {
					t.Fatal("Home must be a native, single-heading landing page without a documentation sidebar")
				}
				continue
			}
			var actual []string
			for _, link := range linksIn(findID(document, "td-section-nav")) {
				if strings.HasPrefix(link, prefix) {
					actual = append(actual, link)
				}
			}
			if !slices.Equal(actual, want) {
				t.Fatalf("%s: sidebar must contain only %s, in original order:\ngot %v\nwant %v", source, section.Title, actual, want)
			}
			if len(classNodes(document, "td-shell-root")) != 0 {
				t.Fatalf("%s: redundant sidebar root switcher returned", source)
			}
			// OINK reuses this same icon/overflow menu at phone widths;
			// docs pages do not render a second mobile main menu.
			active := descendants(document, func(node *html.Node) bool {
				return node.Data == "a" && attribute(node, "data-td-navbar-level") == "0" &&
					attribute(node, "data-td-navbar-region") == "desktop" &&
					slices.Contains(strings.Fields(attribute(node, "class")), "active")
			})
			if len(active) != 1 || attribute(active[0], "data-td-navbar-label") != section.Title {
				t.Fatalf("%s: top navigation does not select exactly %s", source, section.Title)
			}
			sidebar := findID(document, "td-section-nav")
			wrappers := classNodes(sidebar, "td-shell-tree__item--group")
			for _, wrapper := range wrappers {
				if wrapper.Parent != nil && strings.Contains(attribute(wrapper.Parent, "class"), "td-shell-tree__list--1") &&
					strings.Contains(nodeText(wrapper), section.Title) {
					t.Fatalf("%s: redundant collapsible main-section wrapper returned", source)
				}
			}
			// Immediate child destinations match the native header dropdown;
			// synthetic dividers have no link of their own.
			panel := findID(document, attribute(active[0], "aria-controls"))
			for _, menuLink := range descendants(panel, func(node *html.Node) bool { return node.Data == "a" }) {
				links := descendants(sidebar, func(node *html.Node) bool {
					return node.Data == "a" && attribute(node, "href") == attribute(menuLink, "href")
				})
				if len(links) != 1 {
					t.Fatalf("%s: dropdown destination %s is absent/duplicated in its scoped sidebar", source, attribute(menuLink, "href"))
				}
				sideIcons, menuIcons := descendants(links[0], func(node *html.Node) bool { return node.Data == "i" }),
					descendants(menuLink, func(node *html.Node) bool { return node.Data == "i" && node.Parent == menuLink })
				if len(sideIcons) > 0 && (len(menuIcons) != 1 || attribute(sideIcons[0], "class") != attribute(menuIcons[0], "class")) {
					t.Fatalf("%s: menu and sidebar page icons differ", source)
				}
			}
		}
	}
}

func checkInstallationComponents(t *testing.T, directory, prefix string, release *ReleaseData) {
	t.Helper()
	checkCOPRDocumentation(t, directory)
	for _, source := range []string{"setup/docker.md", "setup/kubernetes.md"} {
		document := outputPage(t, directory, source)
		tables := descendants(document, func(n *html.Node) bool { return attribute(n, "data-kind") == "compatibility_matrix" })
		if len(tables) != 1 {
			t.Fatalf("%s: image support matrix missing", source)
		}
		states := descendants(tables[0], func(n *html.Node) bool { return attribute(n, "data-supported") != "" })
		var expected []string
		for _, arch := range []string{"386", "amd64", "armv6", "armv7", "arm64", "riscv64"} {
			for _, os := range []string{"linux", "darwin", "windows"} {
				for _, edition := range []string{"generic", "extended"} {
					state := "none"
					for _, support := range SupportData() {
						if support.Architecture == arch && support.OS == os && support.Edition == edition && support.Image {
							state = "true"
						}
					}
					expected = append(expected, state)
				}
			}
		}
		var actual []string
		for _, state := range states {
			actual = append(actual, attribute(state, "data-supported"))
		}
		if !slices.Equal(actual, expected) {
			t.Fatalf("%s: rendered support matrix differs from the Go platform model:\ngot %v\nwant %v", source, actual, expected)
		}
	}
	docker := outputPage(t, directory, "setup/docker.md")
	for _, image := range release.Images {
		name, digest, _ := strings.Cut(image.Reference, "@sha256:")
		display := name + "@sha256:" + digest[:20] + "..."
		links := descendants(docker, func(n *html.Node) bool {
			return attribute(n, "data-reference") == image.Reference
		})
		// Different platforms may share a reference (the synthetic manifest
		// deliberately does). Match the package-specific SBOMs in its row.
		if !slices.ContainsFunc(links, func(link *html.Node) bool {
			rowLinks := linksIn(link.Parent.Parent)
			return attribute(link, "href") == image.PackageURL && nodeText(link) == display &&
				slices.Contains(rowLinks, image.SPDX) && slices.Contains(rowLinks, image.CycloneDX)
		}) {
			t.Fatalf("short display or full image copy/fallback/SBOM contract missing: %s", image.Reference)
		}
	}
	chart := outputPage(t, directory, "setup/kubernetes.md")
	if !slices.Contains(linksIn(chart), release.Chart.URL) {
		t.Fatal("manifest-owned Helm chart download missing")
	}
	for _, platform := range []string{"linux", "macos", "windows"} {
		document := outputPage(t, directory, "setup/"+platform+".md")
		osName := platform
		if osName == "macos" {
			osName = "darwin"
		}
		for _, pkg := range release.Packages {
			if pkg.OS != osName {
				continue
			}
			anchor := pkg.FileFormat
			if anchor == "archlinux" {
				anchor = "arch"
			}
			panels := descendants(document, func(node *html.Node) bool {
				return attribute(node, "role") == "tabpanel" && attribute(node, "data-td-tabs-value") == anchor
			})
			if len(panels) != 1 {
				t.Fatalf("%s: expected one native package tab for %s, got %d", platform, anchor, len(panels))
			}
			panel := panels[0]
			for _, target := range []string{pkg.URL, pkg.SPDX, pkg.CycloneDX} {
				if !slices.Contains(linksIn(panel), target) {
					t.Fatalf("%s: manifest-owned package/SBOM absent: %s", platform, target)
				}
			}
		}
	}
	source := outputPage(t, directory, "setup/source-builds.md")
	for _, platform := range []string{"linux", "macos", "windows"} {
		for _, bundle := range release.Sources {
			panel := findID(source, "source-"+platform+"-"+bundle.Kind)
			if panel == nil || attribute(panel, "role") != "tabpanel" {
				t.Fatalf("native source tab missing: %s/%s", platform, bundle.Kind)
			}
			links := linksIn(panel)
			if !slices.Contains(links, bundle.URL) || !slices.Contains(links, bundle.ChecksumURL) {
				t.Fatal("source bundle/checksum does not come from selected manifest")
			}
			code := strings.Join(textElements(t, nodeHTML(t, panel), "code"), "\n")
			if !strings.Contains(code, "'"+bundle.URL+"'") || !strings.Contains(code, bundle.Name) ||
				strings.Contains(code, "{{") || strings.Contains(code, "&amp;") {
				t.Fatalf("source command text damaged: %s/%s: %s", platform, bundle.Kind, code)
			}
			if bundle.Kind == "prepared" && slices.Contains(links, "https://bun.sh/docs/installation") {
				t.Fatal("prepared WebUI instructions require Bun")
			}
			if bundle.Kind == "complete" && !slices.Contains(links, "https://bun.sh/docs/installation") {
				t.Fatal("complete source instructions omit Bun")
			}
		}
	}
	cli := outputPage(t, directory, "reference/cli/key/export/public.md")
	invocation := descendants(cli, func(n *html.Node) bool { return attribute(n, "data-kind") == "cli-invocation" })
	if len(invocation) != 1 {
		t.Fatal("CLI invocation matrix missing")
	}
	states := descendants(invocation[0], func(n *html.Node) bool { return attribute(n, "data-supported") != "" })
	if len(states) != 3 {
		t.Fatal("CLI invocation matrix incomplete")
	}
	for _, state := range states {
		if attribute(state, "data-supported") != "true" {
			t.Fatal("remote/direct SSH invocation support lost")
		}
	}
	syntax := classNodes(cli, "cli-syntax")
	if len(syntax) != 2 || !slices.Contains(linksIn(syntax[1]), "#argument-flowName") ||
		!slices.Contains(linksIn(syntax[1]), prefix+"reference/cli/management/#select-a-target") {
		t.Fatal("CLI syntax/argument links lost")
	}
}
