package docsite

import (
	"slices"
	"strings"
	"testing"

	"golang.org/x/net/html"
)

func checkPAMDocumentation(t *testing.T, directory string) {
	t.Helper()
	reference := outputPage(t, directory, "reference/authorization/local.md")
	for _, spec := range []struct {
		id, defaultValue string
		notes            []string
	}{
		{"property-pamService-linux-extended", "bifroest", []string{"/etc/pam.d/bifroest", "contrib/packages/linux", "TGZ", "0644", "pamService: sshd"}},
		{"property-pamService-macos", "sshd", nil},
		{"property-pamService-else", `""`, nil},
	} {
		heading := findID(reference, spec.id)
		if heading == nil {
			t.Fatalf("PAM platform heading %s is missing", spec.id)
		}
		var paragraph *html.Node
		var section strings.Builder
		for node := heading.NextSibling; node != nil; node = node.NextSibling {
			if node.Type != html.ElementNode {
				continue
			}
			if slices.Contains([]string{"h1", "h2", "h3", "h4", "h5", "h6"}, node.Data) {
				break
			}
			if paragraph == nil && node.Data == "p" {
				paragraph = node
			}
			section.WriteString(nodeText(node))
		}
		if paragraph == nil || !slices.Contains(textElements(t, nodeHTML(t, paragraph), "code"), spec.defaultValue) {
			t.Fatalf("%s: wrong documented PAM default, want %q", spec.id, spec.defaultValue)
		}
		for _, note := range spec.notes {
			if !strings.Contains(section.String(), note) {
				t.Fatalf("%s: missing native or manual PAM installation guidance about %s", spec.id, note)
			}
		}
	}
	browser := readOutput(t, directory, "guides/browser-access/index.html")
	if !strings.Contains(browser, "/etc/pam.d/bifroest") || strings.Contains(browser, "/etc/pam.d/sshd") {
		t.Fatal("browser guide names the wrong Linux PAM service")
	}
	upgrade := outputPage(t, directory, "setup/upgrade.md")
	text := nodeText(upgrade)
	for _, notice := range []string{"default changes from sshd to bifroest", "pamService: sshd", "macOS still defaults to sshd"} {
		if !strings.Contains(text, notice) {
			t.Fatalf("upgrade guide is missing PAM notice %q", notice)
		}
	}
}

func TestPackagedPAMPoliciesKeepSystemPolicy(t *testing.T) {
	const root = "../.."
	for _, family := range []string{"debian", "redhat", "suse", "archlinux"} {
		policy := readOutput(t, root, "contrib/packages/linux/pam-"+family)
		for _, rule := range []string{"account    required     pam_nologin.so", "password   required     pam_deny.so", "session    required     pam_deny.so"} {
			if !strings.Contains(policy, rule) {
				t.Fatalf("%s PAM profile is missing %q", family, rule)
			}
		}
		if strings.Contains(policy, "pam_unix.so") || strings.Contains(policy, "pam_permit.so") {
			t.Fatalf("%s PAM profile bypasses the system stack", family)
		}
	}
	for file, required := range map[string][]string{
		"contrib/packages/linux/bifroest.spec": {"Requires:       authselect\n"},
		"cmd/package-linux/main.go":            {`if *edition == "extended"`, `RPMPAMProfileContent(*pamFamily, *root)`},
		".github/workflows/build.yml":          {"run: mise run test:packages:pam"},
	} {
		text := readOutput(t, root, file)
		for _, token := range required {
			if !strings.Contains(text, token) {
				t.Fatalf("%s is missing PAM guard %q", file, token)
			}
		}
	}
}
