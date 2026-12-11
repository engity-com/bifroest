package copr

import (
	"os"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestBuildTargetDocumentationCoversNativeArchitecturesAndEL9Python(t *testing.T) {
	raw, err := os.ReadFile("../../../contrib/packages/linux/COPR.md")
	require.NoError(t, err)
	for _, token := range []string{
		"almalinux-10", "alma+epel-10", "x86_64_v2",
		"rhel-9", "centos-stream-9", "epel-9", "almalinux-9",
		"python3.12", "go.mod", "i386", "i686", "riscv64",
		"rocky-10", "Debian release build image",
		"ppc64le", "s390x", "release artifact pipeline",
		"amazonlinux-2023", "opensuse-leap-16.0", "pam-suse", "pam-config",
		"share/doc/packages/go/<major.minor>/LICENSE",
	} {
		require.Contains(t, string(raw), token)
	}
}
