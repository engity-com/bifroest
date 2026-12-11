package docsite

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/net/html"
)

func checkLinuxInstallationAnchors(t *testing.T, document *html.Node) {
	t.Helper()
	for _, id := range []string{"copr", "packages", "archives", "archive"} {
		if findID(document, id) == nil || !slices.Contains(linksIn(document), "#"+id) {
			t.Fatalf("Linux installation route is missing its anchor or link: %s", id)
		}
	}
	for _, id := range []string{"native-packages", "choose-a-package", "installation", "configure-and-start", "package-tgz"} {
		if findID(document, id) == nil {
			t.Fatalf("Linux installation compatibility anchor is missing: %s", id)
		}
	}
}

func checkCOPRDocumentation(t *testing.T, directory string) {
	t.Helper()
	document := outputPage(t, directory, "setup/linux.md")
	checkLinuxInstallationAnchors(t, document)
	var section strings.Builder
	var code []string
	for node := findID(document, "copr").NextSibling; node != nil; node = node.NextSibling {
		if node.Type == html.ElementNode && node.Data == "h2" {
			break
		}
		section.WriteString(nodeText(node))
		code = append(code, textElements(t, nodeHTML(t, node), "code")...)
	}
	commands := strings.Join(code, "\n")
	for _, command := range []string{
		"sudo dnf copr enable engity/bifroest",
		"sudo dnf install bifroest",
		"sudo curl -fLsS -o /etc/yum.repos.d/engity-bifroest.repo 'https://copr.fedorainfracloud.org/coprs/engity/bifroest/repo/amazonlinux-2023/engity-bifroest-amazonlinux-2023.repo'",
		"sudo zypper addrepo 'https://copr.fedorainfracloud.org/coprs/engity/bifroest/repo/opensuse-leap-16.0/engity-bifroest-opensuse-leap-16.0.repo'",
		"sudo zypper refresh",
		"sudo zypper install bifroest",
		"bifroest version --long=true",
	} {
		if !strings.Contains(commands, command) {
			t.Fatalf("COPR installation command missing or damaged: %s", command)
		}
	}
	for _, unsafe := range []string{"--nogpgcheck", "--no-gpg-checks", "gpgcheck=0", "service install", "install bifroest-extended"} {
		if strings.Contains(commands, unsafe) {
			t.Fatalf("COPR instructions bypass package/signature policy: %s", unsafe)
		}
	}
	for _, notice := range []string{
		"Extended", "not bifroest-extended",
		"Keep package signature verification enabled", "do not enable, start or restart it",
		"GitHub package checksums and SBOMs do not describe them",
	} {
		if !strings.Contains(section.String(), notice) {
			t.Fatalf("COPR installation guidance is missing %q", notice)
		}
	}
	if strings.Contains(section.String(), "Alpine") || strings.Contains(section.String(), "OpenRC") {
		t.Fatal("COPR instructions must not include Alpine/OpenRC service guidance")
	}
}

func TestHugoDevelopmentInstallationAnchors(t *testing.T) {
	if os.Getenv("BIFROEST_TEST_DOCS_HUGO") != "1" {
		t.Skip("run mise run test:docs")
	}
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	directory := t.TempDir()
	if err := BuildSite(t.Context(), root, directory, "https://bifroest.engity.org/pr-42/", nil); err != nil {
		t.Fatal(err)
	}
	snapshot, err := SnapshotSite(directory)
	if err != nil {
		t.Fatal(err)
	}
	checkArtifactLinks(t, snapshot, "/", "/pr-42/")
	document := outputPage(t, directory, "setup/linux.md")
	checkLinuxInstallationAnchors(t, document)
	if !strings.Contains(nodeText(document), "No verified release data supplied") {
		t.Fatal("development preview must keep the explicit missing-release fallback")
	}
}
