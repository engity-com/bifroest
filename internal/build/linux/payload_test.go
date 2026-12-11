package linux

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/engity-com/bifroest/internal/build/gotool"
	linuxservice "github.com/engity-com/bifroest/internal/service/linux"
)

func fixturePayload(t *testing.T) Payload {
	t.Helper()
	root := t.TempDir()
	for _, name := range []string{
		"bifroest", "notices", "browser", "README.md", "SECURITY.md", "LICENSE",
		"LICENSES/MIT.txt", gotool.ReviewedLicensePath, "contrib/configurations/on-host.yaml",
		"contrib/packages/linux/pam-redhat", "contrib/packages/linux/pam-suse",
	} {
		filename := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(filename), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filename, []byte("fixture "+name+"\n"), 0644); err != nil {
			t.Fatal(err)
		}
	}
	return Payload{Root: root, Binary: filepath.Join(root, "bifroest"), Notices: filepath.Join(root, "notices"),
		BrowserManifest: filepath.Join(root, "browser"), GoLicense: "BSD-3-Clause-Go-1.60.1.txt",
		GoLicenseSource: filepath.Join(root, gotool.ReviewedLicensePath)}
}

func TestSharedPayloadStagesOriginalInputsAndService(t *testing.T) {
	payload := fixturePayload(t)
	contents, err := payload.Contents()
	if err != nil {
		t.Fatal(err)
	}
	stamp := time.Unix(1234567890, 0)
	dest := filepath.Join(t.TempDir(), "payload")
	if err := StageRPM(contents, dest, stamp); err != nil {
		t.Fatal(err)
	}
	list, err := os.ReadFile(filepath.Join(dest, ".rpm-files"))
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range contents {
		filename := filepath.Join(dest, filepath.FromSlash(entry.Target))
		want, err := os.ReadFile(entry.Source)
		if err != nil {
			t.Fatal(err)
		}
		got, err := os.ReadFile(filename)
		if err != nil || !bytes.Equal(want, got) {
			t.Fatal(entry.Target, err)
		}
		info, err := os.Stat(filename)
		if err != nil {
			t.Fatal(err)
		}
		// Windows cannot represent POSIX permissions. The RPM metadata must
		// still carry the exact package modes on every staging host.
		if runtime.GOOS != "windows" && uint32(info.Mode().Perm()) != entry.Info.Mode {
			t.Fatalf("%s: staged mode %04o, want %04o", entry.Target, info.Mode().Perm(), entry.Info.Mode)
		}
		if !info.ModTime().Equal(stamp) {
			t.Fatalf("%s: staged timestamp %v, want %v", entry.Target, info.ModTime(), stamp)
		}
		flags := map[string]string{"": "", "license": "%license ", "config|noreplace": "%config(noreplace) "}
		flag, found := flags[entry.Type]
		if !found {
			t.Fatal("unexpected fixture entry type", entry.Type)
		}
		line := fmt.Sprintf("%%attr(%04o,root,root) %s%q\n", entry.Info.Mode, flag, entry.Target)
		if !strings.Contains("\n"+string(list), "\n"+line) {
			t.Fatalf("RPM file metadata is missing %q", line)
		}
	}
	unit, err := os.ReadFile(filepath.Join(dest, "usr/lib/systemd/system/bifroest.service"))
	want, _ := linuxservice.PackageDefinition(linuxservice.Systemd)
	if err != nil || !bytes.Equal(unit, want) {
		t.Fatal(err)
	}
	for _, value := range []string{
		`%attr(0640,root,root) %config(noreplace) "/etc/engity/bifroest/configuration.yaml"`,
		`%license "/usr/share/doc/bifroest/LICENSES/BSD-3-Clause-Go-1.60.1.txt"`,
		`%dir %attr(0755,root,root) "/usr/share/doc/bifroest/LICENSES"`,
		`%attr(0644,root,root) "/usr/lib/systemd/system/bifroest.service"`,
	} {
		if !strings.Contains(string(list), value) {
			t.Fatal(value, string(list))
		}
	}
	if err := StageRPM(contents, dest, stamp); err == nil {
		t.Fatal("existing destination was overwritten")
	}
}

func TestRPMStagingRejectsTraversalDuplicatesAndSymlinks(t *testing.T) {
	payload := fixturePayload(t)
	for _, target := range []string{"../outside", "/etc/../outside", "/bad\npath", "/bad%macro", "/bad\\path", "/.rpm-files", "/bad\x1bpath"} {
		if err := StageRPM([]Content{{Source: payload.Binary, Target: target, Info: FileInfo{Mode: 0644}}},
			filepath.Join(t.TempDir(), "payload"), time.Unix(0, 0)); err == nil {
			t.Fatal(target)
		}
	}
	entry := Content{Source: payload.Binary, Target: "/usr/bin/bifroest", Info: FileInfo{Mode: 0755}}
	if err := StageRPM([]Content{entry, entry}, filepath.Join(t.TempDir(), "payload"), time.Unix(0, 0)); err == nil {
		t.Fatal("duplicate path accepted")
	}
	link := filepath.Join(payload.Root, "link")
	if err := os.Symlink(payload.Binary, link); err != nil {
		t.Skip(err)
	}
	entry.Source = link
	if err := StageRPM([]Content{entry}, filepath.Join(t.TempDir(), "payload"), time.Unix(0, 0)); err == nil {
		t.Fatal("symlink accepted")
	}
}

func TestRPMStagingPreservesPamPolicyBytesAndConfigFlags(t *testing.T) {
	for _, family := range []string{"redhat", "suse"} {
		t.Run(family, func(t *testing.T) {
			testRPMStagingPreservesPamPolicy(t, family)
		})
	}
}

func testRPMStagingPreservesPamPolicy(t *testing.T, family string) {
	t.Helper()
	payload := fixturePayload(t)
	profile, err := RPMPAMProfileContent(family, payload.Root)
	if err != nil {
		t.Fatal(err)
	}
	destination := filepath.Join(t.TempDir(), "payload")
	if err := StageRPM([]Content{profile}, destination, time.Unix(1234567890, 0)); err != nil {
		t.Fatal(err)
	}
	expected, err := os.ReadFile(profile.Source)
	if err != nil {
		t.Fatal(err)
	}
	actual, err := os.ReadFile(filepath.Join(destination, PAMProfilePath))
	if err != nil || !bytes.Equal(actual, expected) {
		t.Fatal("staging changed the PAM policy", err)
	}
	list, err := os.ReadFile(filepath.Join(destination, ".rpm-files"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(list), `%attr(0644,root,root) %config(noreplace) "/etc/pam.d/bifroest"`) {
		t.Fatal("PAM policy must be root-owned and protected on upgrade", string(list))
	}
}
