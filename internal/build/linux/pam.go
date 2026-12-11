package linux

import (
	"fmt"
	"path/filepath"
)

const PAMProfilePath = "etc/pam.d/bifroest"

// PAMProfileContent selects a policy for the supported package target family.
// Portable RPM targets remain Fedora/Enterprise Linux. Native RPM builds select
// their family explicitly through RPMPAMProfileContent.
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
	return pamProfileContent(family, sourceRoot), nil
}

// RPMPAMProfileContent selects a reviewed native RPM policy, never the build
// host's configuration. Amazon Linux uses the same authselect stack as EL.
func RPMPAMProfileContent(family, sourceRoot string) (Content, error) {
	switch family {
	case "redhat", "suse":
		return pamProfileContent(family, sourceRoot), nil
	default:
		return Content{}, fmt.Errorf("unsupported native RPM PAM family %q", family)
	}
}

func pamProfileContent(family, sourceRoot string) Content {
	return Content{
		Source: filepath.Join(sourceRoot, "contrib/packages/linux/pam-"+family),
		Target: "/" + PAMProfilePath, Type: "config|noreplace", Info: FileInfo{Mode: 0644},
	}
}
