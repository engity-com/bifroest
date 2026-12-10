package linux

import (
	"fmt"
	"path/filepath"
)

const PAMProfilePath = "etc/pam.d/bifroest"

// PAMProfileContent selects a policy for the supported package target family.
// RPM targets here are Fedora/Enterprise Linux, not arbitrary RPM distributions.
// No host /etc/os-release or packaging-host PAM configuration enters the payload.
func PAMProfileContent(format, sourceRoot string) (Content, error) {
	var family string
	switch format {
	case "deb":
		family = "debian"
	case "rpm":
		family = "redhat"
	case "archlinux":
		family = "archlinux"
	default:
		return Content{}, fmt.Errorf("no Extended PAM profile for package format %q", format)
	}
	return Content{
		Source: filepath.Join(sourceRoot, "contrib/packages/linux/pam-"+family),
		Target: "/" + PAMProfilePath, Type: "config|noreplace", Info: FileInfo{Mode: 0644},
	}, nil
}
