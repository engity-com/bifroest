package single

import (
	"testing"

	"github.com/engity-com/bifroest/pkg/sys"
)

func TestNativeExtendedPlatformSelection(t *testing.T) {
	for _, host := range []sys.Arch{sys.Arch386, sys.ArchAmd64, sys.ArchArm64, sys.ArchArmV7, sys.ArchRiscV64, sys.ArchPpc64le, sys.ArchS390x} {
		t.Run(host.String(), func(t *testing.T) {
			platform, err := Platform(Options{Edition: "extended"}, sys.OsLinux, host)
			if err != nil {
				t.Fatal(err)
			}
			if platform.Os != sys.OsLinux || platform.Arch != host || platform.Edition != sys.EditionExtended {
				t.Fatalf("native default selected %v", platform)
			}
			platform, err = Platform(Options{OS: "linux", Arch: host.Bare(), Edition: "extended"}, sys.OsLinux, host)
			if err != nil || platform.Arch != host {
				t.Fatalf("explicit native target %v: %v", platform, err)
			}
		})
	}
}
