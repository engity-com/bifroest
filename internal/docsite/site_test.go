package docsite

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/net/html"
)

func TestHugoDocumentation(t *testing.T) {
	if os.Getenv("BIFROEST_TEST_DOCS_HUGO") != "1" {
		t.Skip("run mise run test:docs to build with the pinned Hugo")
	}
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	raw, published := releaseFixture(t, 2)
	release, err := ValidateRelease(raw, published, "v1.2.3-beta1")
	if err != nil {
		t.Fatal(err)
	}
	for _, prefix := range []string{"/v1.2.3-beta1/", "/pr-42/"} {
		t.Run(prefix, func(t *testing.T) {
			directory := t.TempDir()
			if err := BuildSite(t.Context(), root, directory, "https://bifroest.engity.org"+prefix, release); err != nil {
				t.Fatal(err)
			}
			snapshot, err := SnapshotSite(directory)
			if err != nil {
				t.Fatal(err)
			}
			mounts := []string{prefix}
			if strings.HasPrefix(prefix, "/v") {
				mounts = append(mounts, "/")
			}
			checkArtifactLinks(t, snapshot, mounts...)
			checkReferenceEntries(t, directory)
			checkDocumentationContent(t, root, directory, "/", release)
			checkMetadata(t, root, directory, snapshot)
			checkNativeChrome(t, root, directory, prefix)
			checkLanding(t, directory, "/")
			checkTypedReferences(t, root, directory, "/")
			checkPAMDocumentation(t, directory)
			checkTestingContracts(t, root, directory, "/")
			checkMinimumVersionNotes(t, directory)
			checkConfigurationExamples(t, directory, "/", snapshot)
			cli := readOutput(t, directory, "reference/cli/key/export/public/index.html")
			for _, expected := range []string{
				`rel="canonical" href="https://bifroest.engity.org/reference/cli/key/export/public/"`,
				`rel="prev" href="../../../../../reference/cli/key/export/"`,
				`rel="next" href="../../../../../reference/cli/key/export/ca/"`,
				`aria-label="Breadcrumb"`,
			} {
				if !strings.Contains(cli, expected) {
					t.Fatalf("canonical/navigation contract missing: %s", expected)
				}
			}
			search, err := ReadSearchIndex(directory)
			if err != nil {
				t.Fatal(err)
			}
			for _, item := range search {
				if !slices.ContainsFunc(snapshot.Pages, func(page Page) bool { return item.Ref == page.URL }) {
					t.Fatalf("search result is not relative to the artifact root: %s", item.Ref)
				}
			}
			for _, want := range []struct{ suffix, id string }{
				{"reference/environment/docker/", "property-loginAllowed"},
				{"reference/cli/key/export/public/", "key-export-public-flag-identityFile"},
			} {
				found := false
				for _, item := range search {
					if strings.HasSuffix(item.Ref, want.suffix) {
						for _, section := range item.Sections {
							found = found || section.ID == want.id
						}
					}
				}
				if !found {
					t.Fatalf("search index lacks %s#%s", want.suffix, want.id)
				}
			}
			for _, platform := range []string{"linux", "windows"} {
				content := readOutput(t, directory, "setup/"+platform+"/index.html")
				codes := textElements(t, content, "code")
				if !slices.ContainsFunc(codes, func(value string) bool {
					return strings.Contains(value, "https://github.com/engity-com/bifroest/releases/download/v1.2.3-beta1/bifroest-"+platform+"-amd64-")
				}) {
					t.Fatalf("release asset was not expanded in %s code: %v", platform, codes)
				}
				if strings.Contains(content, "VERIFIED_RELEASE_DATA_REQUIRED") || strings.Contains(content, "{{&lt;") {
					t.Fatal("unexpanded shortcode in code")
				}
			}
			setup := readOutput(t, directory, "setup/index.html")
			if !strings.Contains(setup, release.Packages[0].URL) {
				t.Fatal("manifest-owned downloads missing")
			}
			for _, vectors := range []string{"audit-format-vectors", "recording-format-vectors"} {
				expected, err := SnapshotSite(filepath.Join(root, "docs", "assets", vectors))
				if err != nil {
					t.Fatal(err)
				}
				for name, digest := range expected.Assets {
					if snapshot.Assets["/assets/"+vectors+name] != digest {
						t.Fatalf("public vector changed: %s%s", vectors, name)
					}
				}
			}
		})
	}
}

func checkReferenceEntries(t *testing.T, directory string) {
	t.Helper()
	content := readOutput(t, directory, "reference/environment/docker/index.html")
	for _, id := range []string{"property-loginAllowed", "preparationProcess-pull-image-property-image"} {
		if !strings.Contains(content, `id="`+id+`"`) || !strings.Contains(content, `href="#`+id+`"`) {
			t.Fatalf("heading/TOC entry missing: %s", id)
		}
	}
	// Check the TOC subtree, not a heading's self-link.
	document, err := html.Parse(strings.NewReader(content))
	if err != nil {
		t.Fatal(err)
	}
	toc := findID(document, "TableOfContents")
	if toc == nil || !strings.Contains(nodeHTML(t, toc), "#property-loginAllowed") {
		t.Fatal("property is absent from Hugo's TOC")
	}
	if strings.Contains(nodeHTML(t, toc), "#fixture-deep-heading") {
		t.Fatal("page-specific toc_depth was ignored")
	}
	if strings.Contains(content, `id="fixture-property-any"`) {
		t.Fatal("synthetic examples leaked into product documentation")
	}
	fixtures := readOutput(t, directory, "migration-fixtures/index.html")
	if !strings.Contains(fixtures, `id="fixture-property-any"`) {
		t.Fatal("wildcard reference ID changed")
	}
	if !strings.Contains(fixtures, ">Requirement</a>") || !strings.Contains(fixtures, "<strong>Optional</strong>") {
		t.Fatal("requirement or optional semantics lost")
	}
	for _, expected := range []string{"false", `""`, `"{{ env ` + "`DOCKER_HOST`" + ` }}"`} {
		if !slices.Contains(textElements(t, content, "code"), expected) {
			t.Fatalf("default value not preserved: %q", expected)
		}
	}
	for _, expected := range []string{"0", "[]"} {
		if !slices.Contains(textElements(t, fixtures, "code"), expected) {
			t.Fatalf("fixture default not preserved: %q", expected)
		}
	}
	fixtureDocument, err := html.Parse(strings.NewReader(fixtures))
	if err != nil {
		t.Fatal(err)
	}
	fixtureTOC := findID(fixtureDocument, "TableOfContents")
	if fixtureTOC == nil || strings.Contains(nodeHTML(t, fixtureTOC), "#fixture-deep-heading") {
		t.Fatal("fixture toc_depth was ignored")
	}
	if strings.Count(content, "<h1") != 1 {
		t.Fatal("duplicate H1")
	}
	if !strings.Contains(fixtures, `"environment":{"LANG":"en_US.UTF-8"}`) &&
		!slices.ContainsFunc(textElements(t, fixtures, "code"), func(value string) bool {
			return strings.Contains(value, `"environment":{"LANG":"en_US.UTF-8"}`)
		}) {
		t.Fatal("structured default lost")
	}
}

func readOutput(t *testing.T, root, name string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(name)))
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func findID(node *html.Node, id string) *html.Node {
	for _, attr := range node.Attr {
		if attr.Key == "id" && attr.Val == id {
			return node
		}
	}
	for child := node.FirstChild; child != nil; child = child.NextSibling {
		if found := findID(child, id); found != nil {
			return found
		}
	}
	return nil
}

func textElements(t *testing.T, source, tag string) []string {
	t.Helper()
	document, err := html.Parse(strings.NewReader(source))
	if err != nil {
		t.Fatal(err)
	}
	var result []string
	var text func(*html.Node) string
	text = func(node *html.Node) string {
		value := ""
		if node.Type == html.TextNode {
			value = node.Data
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			value += text(child)
		}
		return value
	}
	var visit func(*html.Node)
	visit = func(node *html.Node) {
		if node.Type == html.ElementNode && node.Data == tag {
			result = append(result, text(node))
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			visit(child)
		}
	}
	visit(document)
	return result
}

func nodeHTML(t *testing.T, node *html.Node) string {
	t.Helper()
	var buffer bytes.Buffer
	if err := html.Render(&buffer, node); err != nil {
		t.Fatal(err)
	}
	return buffer.String()
}
