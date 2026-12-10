package build

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/engity-com/bifroest/pkg/sys"
)

func TestNativeLinuxExtendedPlatforms(t *testing.T) {
	for _, arch := range sys.AllArchVariants() {
		if !IsOsAndArchSupported(sys.OsLinux, arch) {
			continue
		}
		t.Run(arch.String(), func(t *testing.T) {
			platform := Platform{Os: sys.OsLinux, Arch: arch, Edition: sys.EditionExtended}
			require.NoError(t, platform.AssertBinarySupported(sys.OsLinux, arch))
			env := sys.EnvVars{"CC": "host-compiler"}
			platform.SetToEnv(sys.OsLinux, arch, env)
			require.Equal(t, "host-compiler", env["CC"], "preserve the native compiler")
			require.Equal(t, "1", env["CGO_ENABLED"])
			require.Equal(t, "linux", env["GOOS"])
			require.Equal(t, arch.Bare(), env["GOARCH"])
			if arch == sys.ArchPpc64le {
				require.Equal(t, "power8", env["GOPPC64"])
			}
		})
	}
}

func TestNativeOnlyArchitecturesCannotBecomeReleaseArtifacts(t *testing.T) {
	nativeOnly := []sys.Arch{sys.ArchPpc64le, sys.ArchS390x}
	for _, arch := range nativeOnly {
		for _, edition := range []sys.Edition{sys.EditionGeneric, sys.EditionExtended} {
			platform := Platform{Os: sys.OsLinux, Arch: arch, Edition: edition}
			require.NoError(t, platform.AssertBinarySupported(sys.OsLinux, arch))
			require.Error(t, platform.AssertBinarySupported(sys.OsLinux, sys.ArchAmd64))
			require.False(t, platform.IsImageSupported())
		}
	}
	for _, host := range []sys.Arch{sys.ArchAmd64, sys.ArchArm64, sys.ArchPpc64le, sys.ArchS390x} {
		for _, forTesting := range []bool{false, true} {
			for platform := range AllBinaryPlatforms(forTesting, sys.OsLinux, host) {
				require.NotContains(t, nativeOnly, platform.Arch, "native-only target leaked into release enumeration")
			}
		}
	}
}

func TestExtendedCrossCompilationStillRequiresKnownCompiler(t *testing.T) {
	require.True(t, DoesEditionSupportBinaryFor(sys.EditionExtended, sys.OsLinux, sys.ArchArm64, sys.OsLinux, sys.ArchAmd64))
	env := sys.EnvVars{}
	(Platform{Os: sys.OsLinux, Arch: sys.ArchArm64, Edition: sys.EditionExtended}).SetToEnv(sys.OsLinux, sys.ArchAmd64, env)
	require.Equal(t, "aarch64-linux-gnu-gcc", env["CC"])
	for _, target := range []sys.Arch{sys.ArchAmd64, sys.ArchArmV7, sys.Arch386} {
		require.False(t, DoesEditionSupportBinaryFor(sys.EditionExtended, sys.OsLinux, target, sys.OsLinux, sys.ArchArm64))
	}
	require.False(t, DoesEditionSupportBinaryFor(sys.EditionExtended, sys.OsWindows, sys.ArchArm64, sys.OsWindows, sys.ArchArm64))
}
