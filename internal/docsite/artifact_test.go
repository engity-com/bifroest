package docsite

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestDocumentationArtifact(t *testing.T) {
	directory := os.Getenv("BIFROEST_DOCS_ARTIFACT")
	if directory == "" {
		t.Skip("run mise run test:docs:artifact after building the documentation")
	}
	if !filepath.IsAbs(directory) {
		directory = filepath.Join("..", "..", directory)
	}
	snapshot, err := SnapshotSite(directory)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(snapshot.Pages, func(page Page) bool { return page.URL == "/" }) {
		t.Fatalf("%s: documentation home page is missing", directory)
	}
	mounts := []string{"/"}
	if prefix := publicationPrefix(os.Getenv("BIFROEST_DOCS_PREFIX")); prefix != "/" {
		mounts = append(mounts, prefix)
	}
	checkArtifactLinks(t, snapshot, mounts...)
}

func checkArtifactLinks(t *testing.T, snapshot *Snapshot, mounts ...string) {
	t.Helper()
	for _, mount := range mounts {
		if failures := CheckLinks(snapshot, mount); len(failures) != 0 {
			t.Errorf("%s:\n%s", mount, strings.Join(failures, "\n"))
		} else {
			t.Logf("checked %d pages at %s", len(snapshot.Pages), mount)
		}
	}
}
