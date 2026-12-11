package docsite

import (
	"slices"
	"strings"
	"testing"

	"golang.org/x/net/html"
)

func checkCOPRDocumentation(t *testing.T, directory string) {
	t.Helper()
	document := outputPage(t, directory, "setup/linux.md")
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
