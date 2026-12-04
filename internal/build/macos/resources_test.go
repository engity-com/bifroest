// SPDX-License-Identifier: Apache-2.0

package macos

import (
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/net/html"
)

func TestEveryInstallerHTMLResourceUsesTheSameNativeSystemTypography(t *testing.T) {
	var styles []string
	require.NoError(t, filepath.WalkDir("../../../contrib/packages/macos", func(path string, entry fs.DirEntry, err error) error {
		require.NoError(t, err)
		if entry.IsDir() || filepath.Ext(path) != ".html" {
			return nil
		}
		t.Run(filepath.Base(path), func(t *testing.T) {
			raw, err := os.ReadFile(path)
			require.NoError(t, err)
			root, err := html.Parse(strings.NewReader(string(raw)))
			require.NoError(t, err)
			var visit func(*html.Node)
			var style strings.Builder
			visit = func(node *html.Node) {
				if node.Type == html.ElementNode && node.Data == "style" {
					for child := node.FirstChild; child != nil; child = child.NextSibling {
						style.WriteString(child.Data)
					}
				}
				for child := node.FirstChild; child != nil; child = child.NextSibling {
					visit(child)
				}
			}
			visit(root)
			css := style.String()
			styles = append(styles, css)
			for _, declaration := range []string{
				"font-family: -apple-system, BlinkMacSystemFont",
				`"Helvetica Neue", Helvetica, Arial, sans-serif`,
				"font-size: 13px", "font-size: 17px", "font-weight: 600",
				"color-scheme: light dark",
			} {
				require.Contains(t, css, declaration)
			}
			require.NotContains(t, strings.ToLower(css), "times")
			require.NotContains(t, string(raw), "<link", "keep fonts self-contained for Apple's HTML importer")
			require.NotContains(t, string(raw), "<script")
		})
		return nil
	}))
	require.GreaterOrEqual(t, len(styles), 2)
	for _, css := range styles[1:] {
		require.Equal(t, styles[0], css, "welcome and completion must use identical typography")
	}
}

func TestNativeHTMLImporterDoesNotFallBackToTimes(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("Apple's native HTML importer requires macOS")
	}
	for _, name := range []string{"Welcome.html", "Conclusion.html"} {
		t.Run(name, func(t *testing.T) {
			command := exec.CommandContext(t.Context(), "/usr/bin/textutil", "-convert", "rtf", "-stdout",
				filepath.Join("../../../contrib/packages/macos", name))
			output, err := command.CombinedOutput()
			require.NoError(t, err, string(output))
			require.Contains(t, string(output), `{\rtf`)
			require.NotContains(t, string(output), "Times", "the native importer must honor the sans-serif font stack")
		})
	}
}
