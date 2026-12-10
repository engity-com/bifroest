package pamprofile

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
)

type unreadableProfileFS struct{ fs.FS }

func (root unreadableProfileFS) Stat(name string) (fs.FileInfo, error) {
	return fs.Stat(root.FS, name)
}

func (root unreadableProfileFS) Open(name string) (fs.File, error) {
	if name == "etc/pam.d/bifroest" {
		return nil, fs.ErrPermission
	}
	return root.FS.Open(name)
}

func TestUnreadableMachinePolicyIsNotHiddenByVendorPolicy(t *testing.T) {
	root := unreadableProfileFS{fstest.MapFS{
		"etc/pam.d/bifroest":     {Data: []byte("auth required pam_deny.so\n")},
		"usr/lib/pam.d/bifroest": {Data: []byte("auth required pam_permit.so\n")},
	}}
	if err := check(root, "linux", "bifroest"); !errors.Is(err, ErrUnavailable) || !errors.Is(err, fs.ErrPermission) {
		t.Fatal(err)
	}
}

func TestProfileDiscoveryAcceptsAdministratorManagedSymlinks(t *testing.T) {
	directory := t.TempDir()
	for _, path := range []string{"etc/pam.d", "etc/authselect"} {
		if err := os.MkdirAll(filepath.Join(directory, path), 0755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(directory, "etc/authselect/policy"), []byte("auth required pam_deny.so\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../authselect/policy", filepath.Join(directory, "etc/pam.d/bifroest")); err != nil {
		t.Skip(err)
	}
	if err := check(os.DirFS(directory), "linux", "bifroest"); err != nil {
		t.Fatal(err)
	}
}

func TestProfilePresence(t *testing.T) {
	for _, directory := range []string{"etc/pam.d", "usr/lib/pam.d", "usr/share/pam.d", "usr/share/pam/pam.d"} {
		t.Run(directory, func(t *testing.T) {
			root := fstest.MapFS{directory + "/bifroest": {Data: []byte("auth include system-auth\n")}}
			if err := check(root, "linux", "bifroest"); err != nil {
				t.Fatal(err)
			}
			if err := check(root, "linux", "BIFROEST"); err != nil {
				t.Fatal(err)
			}
		})
	}
	for _, service := range []string{"bifroest", "sshd", "login", "custom-profile"} {
		if err := check(fstest.MapFS{"etc/pam.d/" + service: {Data: []byte("auth required pam_deny.so\n")}}, "darwin", service); err != nil {
			t.Fatal(err)
		}
	}
}

func TestMissingProfileNeverAcceptsOtherOrAnIneffectivePamConf(t *testing.T) {
	for _, root := range []fstest.MapFS{
		{},
		{"etc/pam.d/other": {Data: []byte("auth sufficient pam_permit.so\n")}},
		{"etc/pam.d": {Mode: fs.ModeDir | 0755}, "etc/pam.conf": {Data: []byte("bifroest auth required pam_unix.so\n")}},
		{"etc/pam.conf": {Data: []byte("other auth sufficient pam_permit.so\n")}},
		{"etc/pam.d/bifroest": {Mode: fs.ModeDir | 0755}},
		{"etc/pam.conf": {Mode: fs.ModeDir | 0755}},
	} {
		err := check(root, "linux", "bifroest")
		if err == nil || !strings.Contains(err.Error(), `"bifroest"`) || strings.Contains(err.Error(), "%!") {
			t.Fatal(err)
		}
	}
}

func TestLegacyPamConfIsBoundedAndRequiresAnExplicitService(t *testing.T) {
	root := fstest.MapFS{"etc/pam.conf": {Data: []byte("# bifroest auth required ignored.so\nbifroest auth required pam_unix.so\nbifroest account required pam_unix.so\n")}}
	if err := check(root, "linux", "bifroest"); err != nil {
		t.Fatal(err)
	}
	root["etc/pam.conf"].Data = []byte("bifroest auth required pam_unix.so\n" + strings.Repeat("# padding\n", 120000))
	if err := check(root, "linux", "bifroest"); err == nil {
		t.Fatal("oversized pam.conf accepted")
	}
}

func TestServiceNamesAreNotPaths(t *testing.T) {
	for _, name := range []string{"", "bifroest", "sshd", "custom.local_1"} {
		if err := ValidateService(name); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{".", "..", "../sshd", "/etc/pam.d/sshd", "bad/name", "bad\\name", "a\x00b", "bad\nname", "bad name", strings.Repeat("a", 256)} {
		if err := ValidateService(name); err == nil {
			t.Fatalf("invalid service accepted: %q", name)
		}
	}
	if err := check(fstest.MapFS{}, "linux", ""); err != nil {
		t.Fatal(err)
	}
}
