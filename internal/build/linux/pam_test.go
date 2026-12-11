package linux

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestExtendedPackagesShipOwnedPamProfilesAndRuntimeDependencies(t *testing.T) {
	for _, entry := range []struct {
		format, family string
		dependencies   []string
	}{
		{"deb", "debian", []string{"libpam-runtime", "libpam-modules"}},
		{"rpm", "redhat", []string{"authselect"}},
		{"archlinux", "archlinux", []string{"pambase"}},
	} {
		t.Run(entry.format, func(t *testing.T) {
			for _, edition := range []string{"generic", "extended"} {
				config, err := Configuration(Request{Format: entry.format, Architecture: "amd64", Edition: edition,
					Version: "v1.2.3", SourceRoot: "../../..", Time: time.Unix(0, 0)})
				if err != nil {
					t.Fatal(err)
				}
				var profiles []Content
				for _, item := range config["contents"].([]Content) {
					if item.Target == "/"+PAMProfilePath {
						profiles = append(profiles, item)
					}
				}
				if edition == "generic" {
					if len(profiles) != 0 {
						t.Fatal("Generic package must not install a PAM profile")
					}
					continue
				}
				if len(profiles) != 1 || profiles[0].Type != "config|noreplace" || profiles[0].Info.Mode != 0644 ||
					profiles[0].Info.Owner != "root" || profiles[0].Info.Group != "root" {
					t.Fatal(profiles)
				}
				if filepath.Base(profiles[0].Source) != "pam-"+entry.family {
					t.Fatal(profiles[0])
				}
				for _, dependency := range entry.dependencies {
					if !slices.Contains(config["depends"].([]string), dependency) {
						t.Fatal("missing dependency", dependency, config["depends"])
					}
				}
				raw, err := os.ReadFile(profiles[0].Source)
				if err != nil {
					t.Fatal(err)
				}
				policy := string(raw)
				for _, required := range []string{"account    required     pam_nologin.so", "password   required     pam_deny.so", "session    required     pam_deny.so"} {
					if !strings.Contains(policy, required) {
						t.Fatal("missing policy", required)
					}
				}
				for _, forbidden := range []string{"pam_unix.so", "pam_permit.so", "sshd", "nullok"} {
					if strings.Contains(policy, forbidden) {
						t.Fatal("profile must delegate to system policy, not", forbidden)
					}
				}
			}
		})
	}
	for _, format := range []string{"tgz", "apk", "unknown"} {
		if _, err := PAMProfileContent(format, "."); err == nil {
			t.Fatal("unsupported PAM package format", format)
		}
	}
	if _, err := Configuration(Request{Format: "rpm", Architecture: "amd64", Edition: "extended", Version: "v1.2.3", Time: time.Unix(0, 0),
		Contents: []Content{{Target: "/" + PAMProfilePath}}}); err == nil {
		t.Fatal("duplicate PAM profile accepted")
	}
}

func TestPamProfilesDelegateBothAuthenticationAndAccountPolicy(t *testing.T) {
	for family, rules := range map[string][]string{
		"debian":    {"auth       include      common-auth", "account    include      common-account"},
		"redhat":    {"auth       substack     password-auth", "auth       include      postlogin", "account    include      password-auth"},
		"suse":      {"auth       include      common-auth", "account    include      common-account"},
		"archlinux": {"auth       include      system-remote-login", "account    include      system-remote-login"},
	} {
		raw, err := os.ReadFile(filepath.Join("../../../contrib/packages/linux", "pam-"+family))
		if err != nil {
			t.Fatal(err)
		}
		for _, rule := range rules {
			if !strings.Contains(string(raw), rule) {
				t.Fatal(family, rule)
			}
		}
	}
}

func TestNativeRPMSelectsItsReviewedPAMFamilyWithoutChangingPortableDefaults(t *testing.T) {
	for _, family := range []string{"redhat", "suse"} {
		profile, err := RPMPAMProfileContent(family, "../../..")
		if err != nil {
			t.Fatal(err)
		}
		if filepath.Base(profile.Source) != "pam-"+family || profile.Target != "/"+PAMProfilePath ||
			profile.Type != "config|noreplace" || profile.Info.Mode != 0644 {
			t.Fatal("incorrect native PAM policy", profile)
		}
		raw, err := os.ReadFile(profile.Source)
		if err != nil {
			t.Fatal(err)
		}
		for _, required := range []string{"account    required     pam_nologin.so",
			"password   required     pam_deny.so", "session    required     pam_deny.so"} {
			if !strings.Contains(string(raw), required) {
				t.Fatal("missing policy", required)
			}
		}
		for _, forbidden := range []string{"pam_unix.so", "pam_permit.so", "nullok", "sshd"} {
			if strings.Contains(string(raw), forbidden) {
				t.Fatal("policy bypasses the administrator's stack", forbidden)
			}
		}
	}
	for _, family := range []string{"", "debian", "opensuse", "../suse"} {
		if _, err := RPMPAMProfileContent(family, "."); err == nil {
			t.Fatal("unreviewed RPM family accepted", family)
		}
	}
	profile, err := PAMProfileContent("rpm", "../../..")
	if err != nil || filepath.Base(profile.Source) != "pam-redhat" {
		t.Fatal("portable RPM default changed", profile, err)
	}
}
