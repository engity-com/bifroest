package docsite

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestSiteCannotCleanProjectSourcesOrOtherOutput(t *testing.T) {
	root := t.TempDir()
	for _, destination := range []string{
		root,
		filepath.Dir(root),
		filepath.Join(root, "docs"),
		filepath.Join(root, "var"),
		filepath.Join(root, "var", "bifroest.engity.org"),
	} {
		err := BuildSite(t.Context(), root, destination, SiteURL, nil)
		if err == nil || !strings.Contains(err.Error(), "documentation destination") &&
			!strings.Contains(err.Error(), "documentation output") {
			t.Fatalf("unsafe destination was not rejected before calling Hugo: %s (%v)", destination, err)
		}
	}
}
