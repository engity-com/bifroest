package docsite

import (
	"encoding/xml"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

type svgElement struct {
	XMLName  xml.Name
	Attrs    []xml.Attr   `xml:",any,attr"`
	Text     string       `xml:",chardata"`
	Children []svgElement `xml:",any"`
}

func readSVG(t *testing.T, name string) svgElement {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "docs", "assets", "downloads", name))
	if err != nil {
		t.Fatal(err)
	}
	var result svgElement
	if err := xml.Unmarshal(raw, &result); err != nil {
		t.Fatal(err)
	}
	return result
}

func svgAttributes(element svgElement) map[string]string {
	result := map[string]string{}
	for _, attr := range element.Attrs {
		if attr.Name.Local != "xmlns" {
			result[attr.Name.Local] = attr.Value
		}
	}
	return result
}

func svgGroup(t *testing.T, element svgElement, name string) svgElement {
	t.Helper()
	for _, child := range element.Children {
		if child.XMLName.Local == "g" && svgAttributes(child)["class"] == name {
			return child
		}
	}
	t.Fatalf("SVG group %q missing", name)
	return svgElement{}
}

func svgWithoutStyle(element svgElement) svgElement {
	element.Text = strings.TrimSpace(element.Text)
	element.Children = slices.DeleteFunc(slices.Clone(element.Children), func(child svgElement) bool {
		return child.XMLName.Local == "style"
	})
	for i := range element.Children {
		element.Children[i] = svgWithoutStyle(element.Children[i])
	}
	return element
}

func TestDownloadIconSymbols(t *testing.T) {
	symbols := map[string]struct {
		title, kind, description string
		glyphs                   int
	}{
		"tgz":          {"TGZ archive", "archive", "zipped folder", 3},
		"zip":          {"ZIP archive", "archive", "zipped folder", 3},
		"msi":          {"MSI package", "package", "", 3},
		"pkg":          {"PKG package", "package", "", 3},
		"deb":          {"DEB package", "package", "", 3},
		"rpm":          {"RPM package", "package", "", 3},
		"archlinux":    {"Arch Linux package", "package", "", 3},
		"apk":          {"Alpine APK package", "package", "", 3},
		"spdx":         {"SPDX SBOM", "inventory", "software bill of materials", 4},
		"cyclonedx":    {"CycloneDX SBOM", "inventory", "software bill of materials", 3},
		"source":       {"SRC source bundle", "bundle", "code brackets", 3},
		"source-webui": {"WEB source bundle with prepared WebUI", "bundle", "browser window", 3},
	}
	expected := []string{"empty.svg", "separator.svg", "unavailable.svg"}
	for name, spec := range symbols {
		expected = append(expected, name+".svg", name+".github.svg")
		t.Run(name, func(t *testing.T) {
			base, github := readSVG(t, name+".svg"), readSVG(t, name+".github.svg")
			if !reflect.DeepEqual(svgWithoutStyle(base), svgWithoutStyle(github)) {
				t.Fatal("GitHub icon variant changes more than standalone image colors")
			}
			var title, description string
			for _, child := range base.Children {
				switch child.XMLName.Local {
				case "title":
					title = child.Text
				case "desc":
					description = child.Text
				}
				if child.XMLName.Local == "g" {
					kind := svgAttributes(child)["class"]
					if kind != spec.kind && kind != "format" {
						t.Fatalf("icon advertises a different artifact type: %s", kind)
					}
				}
			}
			svgGroup(t, base, spec.kind)
			if title != spec.title || !strings.Contains(description, spec.description) {
				t.Fatalf("artifact symbol mislabeled: title=%q description=%q", title, description)
			}
			if got := len(svgGroup(t, base, "format").Children); got != spec.glyphs {
				t.Fatalf("vector format lettering: got %d glyphs, want %d", got, spec.glyphs)
			}
		})
	}
	files := downloadIconFiles(t)
	actual := make([]string, len(files))
	for i, file := range files {
		relative, err := filepath.Rel(filepath.Join("..", "..", "docs", "assets", "downloads"), file)
		if err != nil {
			t.Fatal(err)
		}
		actual[i] = filepath.ToSlash(relative)
	}
	slices.Sort(expected)
	slices.Sort(actual)
	if !slices.Equal(actual, expected) {
		t.Fatalf("download-icon inventory: got %v, want %v", actual, expected)
	}
	complete, prepared := readSVG(t, "source.svg"), readSVG(t, "source-webui.svg")
	for _, kind := range []string{"bundle", "format"} {
		if reflect.DeepEqual(svgGroup(t, complete, kind), svgGroup(t, prepared, kind)) {
			t.Fatalf("prepared source icon lost its distinct %s geometry", kind)
		}
	}
	unavailable := readSVG(t, "unavailable.svg")
	if !slices.ContainsFunc(unavailable.Children, func(child svgElement) bool {
		return child.XMLName.Local == "circle" && svgAttributes(child)["fill"] == "none"
	}) {
		t.Fatal("unavailable symbol lost its unfilled circle")
	}
}

func TestDecorativeDownloadIconGeometry(t *testing.T) {
	for _, name := range []string{"empty.svg", "separator.svg"} {
		t.Run(name, func(t *testing.T) {
			icon := readSVG(t, name)
			expected := map[string]string{
				"width": "16", "height": "16", "viewBox": "0 0 24 24",
				"role": "presentation", "aria-hidden": "true", "focusable": "false",
			}
			if name == "separator.svg" {
				expected["fill"] = "currentColor"
			}
			if !reflect.DeepEqual(svgAttributes(icon), expected) || strings.TrimSpace(icon.Text) != "" {
				t.Fatal("decorative icon attributes or text changed")
			}
			if name == "empty.svg" {
				if len(icon.Children) != 0 {
					t.Fatal("empty placeholder gained visible content")
				}
				return
			}
			if len(icon.Children) != 2 || icon.Children[0].XMLName.Local != "style" || icon.Children[1].XMLName.Local != "path" {
				t.Fatal("separator is no longer a self-contained styled path")
			}
			expected = map[string]string{
				"d": "M12 3v18", "fill": "none", "stroke": "currentColor",
				"stroke-width": "2", "stroke-linecap": "round",
			}
			if !reflect.DeepEqual(svgAttributes(icon.Children[1]), expected) {
				t.Fatal("separator lost its centered line and horizontal spacing")
			}
		})
	}
}
