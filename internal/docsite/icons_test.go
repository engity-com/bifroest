package docsite

import (
	"encoding/xml"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/net/html"
)

func downloadIconFiles(t *testing.T) []string {
	t.Helper()
	directory := filepath.Join("..", "..", "docs", "assets", "downloads")
	var files []string
	err := filepath.WalkDir(directory, func(file string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !entry.IsDir() && strings.HasSuffix(entry.Name(), ".svg") {
			files = append(files, file)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return files
}

func TestDownloadIconResources(t *testing.T) {
	files := downloadIconFiles(t)
	if len(files) != 27 {
		t.Fatalf("download-icon inventory changed: %d", len(files))
	}
	for _, file := range files {
		t.Run(filepath.Base(file), func(t *testing.T) {
			raw, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			decoder := xml.NewDecoder(strings.NewReader(string(raw)))
			var root xml.StartElement
			var title, description, styles string
			styleCount := 0
			first := true
			for {
				token, err := decoder.Token()
				if err == io.EOF {
					break
				}
				if err != nil {
					t.Fatal(err)
				}
				element, ok := token.(xml.StartElement)
				if !ok {
					continue
				}
				if first {
					root, first = element, false
				}
				if element.Name.Space != "http://www.w3.org/2000/svg" ||
					!slices.Contains([]string{"svg", "title", "desc", "style", "g", "path", "circle"}, element.Name.Local) {
					t.Fatalf("unexpected SVG element: %v", element.Name)
				}
				for _, attr := range element.Attr {
					name, value := strings.ToLower(attr.Name.Local), strings.ToLower(attr.Value)
					if name == "id" || strings.HasPrefix(name, "on") || strings.Contains(name, "href") ||
						strings.Contains(value, "url(") {
						t.Fatalf("SVG is not safe for repeated, offline inline use: %v", attr)
					}
					if (name == "fill" || name == "stroke") && value != "none" && value != "currentcolor" {
						t.Fatalf("SVG overrides surrounding link color: %v", attr)
					}
				}
				var value *string
				switch element.Name.Local {
				case "title":
					value = &title
				case "desc":
					value = &description
				case "style":
					value = &styles
					styleCount++
				}
				if value != nil {
					var text svgElement
					if err := decoder.DecodeElement(&text, &element); err != nil {
						t.Fatal(err)
					}
					if len(text.Children) != 0 {
						t.Fatal("SVG metadata/styles must contain text, not nested markup")
					}
					*value = text.Text
				}
			}
			attrs := map[string]string{}
			for _, attr := range root.Attr {
				attrs[attr.Name.Local] = attr.Value
			}
			if root.Name.Local != "svg" || attrs["width"] != "16" || attrs["height"] != "16" || attrs["viewBox"] != "0 0 24 24" {
				t.Fatal("download icon changed its SVG canvas")
			}
			name := filepath.Base(file)
			if name == "empty.svg" || name == "separator.svg" {
				if attrs["role"] != "presentation" || attrs["aria-hidden"] != "true" || attrs["focusable"] != "false" {
					t.Fatal("decorative icon exposed to assistive technology")
				}
				if name == "empty.svg" && (title != "" || description != "" || styles != "") {
					t.Fatal("empty placeholder gained visible content")
				}
			} else if attrs["role"] != "img" || attrs["aria-label"] != title || title == "" || description == "" {
				t.Fatal("standalone download icon has no accessible title/description")
			}
			if name != "empty.svg" {
				if styleCount != 1 || attrs["fill"] != "currentColor" || attrs["color"] != "" {
					t.Fatal("standalone SVG colors no longer inherit correctly when inlined")
				}
				light, dark := "black", "white"
				if strings.HasSuffix(name, ".github.svg") {
					light, dark = "#0969da", "#4493f8"
				}
				expected := "svg:root{color:" + light + ";}@media(prefers-color-scheme:dark){svg:root{color:" + dark + ";}}"
				if strings.Join(strings.Fields(styles), "") != expected {
					t.Fatal("standalone dark/light colors override inline color or changed their palette")
				}
			}
		})
	}
}

func checkRenderedDownloadIcons(t *testing.T, directory string) {
	t.Helper()
	checked := 0
	for _, source := range []string{"setup/index.md", "setup/linux.md", "setup/macos.md", "setup/windows.md"} {
		document := outputPage(t, directory, source)
		for _, svg := range classNodes(document, "distribution-icon") {
			if attribute(svg, "aria-hidden") != "true" || attribute(svg, "focusable") != "false" ||
				attribute(svg, "width") != "16" || attribute(svg, "height") != "16" ||
				attribute(svg, "aria-label") != "" {
				t.Fatalf("%s: inline icon is not decorative within its named wrapper", source)
			}
			for _, element := range descendants(svg, func(*html.Node) bool { return true }) {
				if attribute(element, "id") != "" || slices.Contains([]string{"title", "desc", "style", "script"}, element.Data) {
					t.Fatalf("%s: inline icon duplicates a title/ID or overrides surrounding colors", source)
				}
			}
			if attribute(svg, "data-icon") != "separator.svg" {
				wrapper := svg.Parent
				for wrapper != nil && wrapper.Data != "a" && attribute(wrapper, "role") != "img" {
					wrapper = wrapper.Parent
				}
				if wrapper == nil || attribute(wrapper, "title") == "" || attribute(wrapper, "aria-label") == "" {
					t.Fatalf("%s: download/availability icon lost its named wrapper", source)
				}
			}
			checked++
		}
	}
	if checked < 100 {
		t.Fatalf("unexpectedly little rendered icon coverage: %d", checked)
	}
}

func checkRenderedSupportIcons(t *testing.T, directory string) {
	t.Helper()
	expectedPath := map[string]string{
		"true": "M17.28", "false": "M9.036", "none": "M1 12",
	}
	seen := map[string]bool{}
	for _, source := range []string{"reference/authorization/local.md", "setup/docker.md", "reference/cli/key/export/public.md"} {
		document := outputPage(t, directory, source)
		markers := descendants(document, func(n *html.Node) bool {
			return attribute(n, "data-supported") != "" && slices.Contains(strings.Fields(attribute(n, "class")), "bifroest-icon")
		})
		if len(markers) == 0 {
			t.Fatalf("%s: no compatibility SVG markers were rendered", source)
		}
		for _, marker := range markers {
			state := attribute(marker, "data-supported")
			label := attribute(marker, "aria-label")
			if attribute(marker, "role") != "img" || label == "" || attribute(marker, "title") != label ||
				strings.TrimSpace(nodeText(marker)) != "" {
				t.Fatalf("%s: state %q lost its accessible label or reverted to a text glyph", source, state)
			}
			svg := descendants(marker, func(n *html.Node) bool { return n.Data == "svg" })
			if len(svg) != 1 || attribute(svg[0], "aria-hidden") != "true" || attribute(svg[0], "viewBox") != "0 0 24 24" {
				t.Fatalf("%s: state %q does not use a decorative 24-unit SVG", source, state)
			}
			paths := descendants(svg[0], func(n *html.Node) bool { return n.Data == "path" })
			if start, ok := expectedPath[state]; !ok || len(paths) == 0 || !strings.HasPrefix(attribute(paths[0], "d"), start) {
				t.Fatalf("%s: state %q lost its matching Octicon", source, state)
			}
			seen[state] = true
		}
	}
	if len(seen) != len(expectedPath) {
		t.Fatal("not all compatibility states rendered")
	}
}
