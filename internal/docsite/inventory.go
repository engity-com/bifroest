// Package docsite checks the public contracts of the documentation,
// independently of the product build and of a particular static-site generator.
package docsite

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"golang.org/x/net/html"
	"gopkg.in/yaml.v3"
)

type Inventory struct {
	MarkdownFiles   int               `json:"markdownFiles"`
	ShortcodeFiles  int               `json:"shortcodeFiles"`
	Shortcodes      map[string]int    `json:"shortcodes"`
	ExplicitAnchors int               `json:"explicitAnchors"`
	MarkdownLinks   int               `json:"markdownLinks"`
	Navigation      []string          `json:"navigation"`
	NavigationTree  []NavigationNode  `json:"navigationTree"`
	SourceSHA256    map[string]string `json:"sourceSHA256"`
}

type NavigationNode struct {
	Title    string           `json:"title,omitempty"`
	Source   string           `json:"source,omitempty"`
	Children []NavigationNode `json:"children,omitempty"`
}

var shortcodeCall = regexp.MustCompile(`\{\{[<%]\s*([A-Za-z_][\w-]*)\b`)
var explicitAnchor = regexp.MustCompile(`\{\s*#`)
var markdownLink = regexp.MustCompile(`\]\([^\n)]*\.md(?:#[^\n)]*)?\)`)

func sourceURL(source string) string {
	source = strings.TrimSuffix(source, ".md")
	if source == "index" {
		return "/"
	}
	return "/" + strings.TrimSuffix(source, "/index") + "/"
}

func InventorySources(root string) (*Inventory, error) {
	result := &Inventory{Shortcodes: map[string]int{}, SourceSHA256: map[string]string{}}
	sources := map[string]string{}
	err := fs.WalkDir(os.DirFS(filepath.Join(root, "docs")), ".", func(name string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			if name != "." && (strings.HasPrefix(entry.Name(), ".") ||
				slices.Contains([]string{"assets", "data", "layouts", "public", "resources"}, name)) {
				return fs.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(name, ".md") {
			return nil
		}
		raw, err := os.ReadFile(filepath.Join(root, "docs", filepath.FromSlash(name)))
		if err != nil {
			return err
		}
		result.MarkdownFiles++
		page := sourceURL(name)
		if previous, found := sources[page]; found {
			return fmt.Errorf("%s and %s share the public path %s", previous, name, page)
		}
		sources[page] = name
		sum := sha256.Sum256(raw)
		result.SourceSHA256["docs/"+name] = hex.EncodeToString(sum[:])
		calls := shortcodeCall.FindAllSubmatch(raw, -1)
		if len(calls) != 0 {
			result.ShortcodeFiles++
		}
		for _, match := range calls {
			result.Shortcodes[string(match[1])]++
		}
		result.ExplicitAnchors += len(explicitAnchor.FindAll(raw, -1))
		result.MarkdownLinks += len(markdownLink.FindAll(raw, -1))
		return nil
	})
	if err != nil {
		return nil, err
	}
	if err := inventoryNavigation(root, sources, result); err != nil {
		return nil, err
	}
	return result, nil
}

func inventoryNavigation(root string, sources map[string]string, result *Inventory) error {
	raw, err := os.ReadFile(filepath.Join(root, "docs", "hugo.yaml"))
	if err != nil {
		return err
	}
	var config struct {
		Menus struct {
			Main []struct{ Identifier, Name string }
		}
	}
	if err := yaml.Unmarshal(raw, &config); err != nil {
		return err
	}
	titles := map[string]string{}
	for _, entry := range config.Menus.Main {
		titles[entry.Identifier] = entry.Name
	}
	raw, err = os.ReadFile(filepath.Join(root, "docs", "data", "docs_nav.json"))
	if err != nil {
		return err
	}
	type navEntry struct {
		Menu     string
		URL      string
		Children []navEntry
	}
	var navigation struct{ Sections []navEntry }
	if err := json.Unmarshal(raw, &navigation); err != nil {
		return err
	}
	var visit func(navEntry) (NavigationNode, error)
	visit = func(entry navEntry) (NavigationNode, error) {
		node := NavigationNode{Title: titles[entry.Menu], Source: entry.URL}
		if strings.HasPrefix(entry.URL, "/") {
			node.Source = sources[entry.URL]
			if entry.URL == "/reference/transports/" {
				node.Source = "reference/transports/index.md" // Virtual section from the content adapter.
			}
			if node.Source == "" {
				return node, fmt.Errorf("no documentation source for navigation destination %s", entry.URL)
			}
			result.Navigation = append(result.Navigation, node.Source)
		}
		for _, child := range entry.Children {
			mapped, err := visit(child)
			if err != nil {
				return node, err
			}
			node.Children = append(node.Children, mapped)
		}
		return node, nil
	}
	for _, section := range navigation.Sections {
		node, err := visit(section)
		if err != nil {
			return err
		}
		result.NavigationTree = append(result.NavigationTree, node)
	}
	return nil
}

type Page struct {
	URL        string   `json:"url"`
	Title      string   `json:"title"`
	IDs        []string `json:"ids"`
	Links      []string `json:"links"`
	ContentIDs []string `json:"contentIDs"`
}

type Snapshot struct {
	Pages  []Page            `json:"pages"`
	Assets map[string]string `json:"assetsSHA256"`
}

func SnapshotSite(directory string) (*Snapshot, error) {
	result := &Snapshot{Assets: map[string]string{}}
	err := fs.WalkDir(os.DirFS(directory), ".", func(name string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			return nil
		}
		raw, err := os.ReadFile(filepath.Join(directory, filepath.FromSlash(name)))
		if err != nil {
			return err
		}
		if strings.HasSuffix(name, ".html") {
			page, err := ParsePage(raw)
			if err != nil {
				return fmt.Errorf("%s: %w", name, err)
			}
			page.URL = "/" + strings.TrimSuffix(name, "index.html")
			result.Pages = append(result.Pages, *page)
		} else {
			sum := sha256.Sum256(raw)
			result.Assets["/"+name] = hex.EncodeToString(sum[:])
		}
		return nil
	})
	return result, err
}

func ParsePage(raw []byte) (*Page, error) {
	document, err := html.Parse(strings.NewReader(string(raw)))
	if err != nil {
		return nil, err
	}
	result := &Page{ContentIDs: []string{}}
	var visit func(*html.Node, bool, bool)
	visit = func(node *html.Node, inTitle, inContent bool) {
		inTitle = inTitle || node.Type == html.ElementNode && node.Data == "title"
		for _, attr := range node.Attr {
			if attr.Key == "class" && (slices.Contains(strings.Fields(attr.Val), "md-content__inner") ||
				slices.Contains(strings.Fields(attr.Val), "td-content")) {
				inContent = true
			}
		}
		if inTitle && node.Type == html.TextNode {
			result.Title += node.Data
		}
		for _, attr := range node.Attr {
			if attr.Key == "id" {
				result.IDs = append(result.IDs, attr.Val)
				if inContent && !strings.HasPrefix(attr.Val, "__") &&
					!strings.HasPrefix(attr.Val, "td-") {
					result.ContentIDs = append(result.ContentIDs, attr.Val)
				}
			}
			if attr.Key == "href" || attr.Key == "src" || attr.Key == "data-td-index-src" || attr.Key == "data-td-body-src" {
				result.Links = append(result.Links, attr.Val)
			}
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			visit(child, inTitle, inContent)
		}
	}
	visit(document, false, false)
	result.Title = strings.TrimSpace(result.Title)
	slices.Sort(result.IDs)
	slices.Sort(result.ContentIDs)
	return result, nil
}

// MissingContracts compares public page paths, anchors and assets, not theme
// markup. A partial prototype intentionally reports its unported pages.
func MissingContracts(before, after *Snapshot) []string {
	pages := map[string]Page{}
	for _, page := range after.Pages {
		pages[page.URL] = page
	}
	var missing []string
	for _, old := range before.Pages {
		current, found := pages[old.URL]
		if !found {
			missing = append(missing, old.URL)
			continue
		}
		ids := old.ContentIDs
		if ids == nil {
			ids = old.IDs
		}
		for _, id := range ids {
			if !slices.Contains(current.IDs, id) {
				missing = append(missing, old.URL+"#"+id)
			}
		}
	}
	for name, digest := range before.Assets {
		// Theme-generated files are not public product downloads.
		if strings.Contains(name, "-format-vectors/") && after.Assets[name] != digest {
			missing = append(missing, name+" (bytes changed or missing)")
		}
	}
	slices.Sort(missing)
	return missing
}

// CheckLinks resolves output at a publication prefix and rejects local links
// that escape that mount instead of resolving within the same artifact.
func CheckLinks(site *Snapshot, prefix string) []string {
	if len(site.Pages) == 0 {
		return []string{"site has no HTML pages"}
	}
	prefix = publicationPrefix(prefix)
	pages := map[string]Page{}
	var failures []string
	for _, page := range site.Pages {
		for i := 1; i < len(page.IDs); i++ {
			if page.IDs[i] == page.IDs[i-1] {
				failures = append(failures, page.URL+": duplicate ID "+page.IDs[i])
			}
		}
		pages[page.URL] = page
		if strings.HasSuffix(page.URL, "/") {
			pages[page.URL+"index.html"] = page
		}
	}
	for _, page := range site.Pages {
		base, _ := url.Parse("https://docs.invalid" + prefix + strings.TrimPrefix(page.URL, "/"))
		for _, link := range page.Links {
			reference, err := url.Parse(link)
			if err != nil {
				failures = append(failures, page.URL+": invalid URL "+link)
				continue
			}
			target := base.ResolveReference(reference)
			if target.Host != base.Host || target.Scheme != base.Scheme {
				continue
			}
			relative, withinMount := strings.CutPrefix(target.Path, prefix)
			if !withinMount {
				failures = append(failures, page.URL+": escapes "+prefix+": "+link)
				continue
			}
			local := path.Clean("/" + relative)
			if strings.HasSuffix(target.Path, "/") && local != "/" {
				local += "/"
			}
			if destination, found := pages[local]; found {
				if target.Fragment != "" && !slices.Contains(destination.IDs, target.Fragment) {
					failures = append(failures, page.URL+": missing fragment "+link)
				}
			} else if _, found := site.Assets[local]; !found {
				failures = append(failures, page.URL+": missing target "+link)
			}
		}
	}
	slices.Sort(failures)
	return slices.Compact(failures)
}

func publicationPrefix(value string) string {
	value = "/" + strings.Trim(value, "/")
	if value != "/" {
		value += "/"
	}
	return value
}
