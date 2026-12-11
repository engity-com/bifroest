package binary

import (
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/engity-com/bifroest/internal/build"
	"github.com/engity-com/bifroest/pkg/sys"
)

func TestReleaseEnvironmentDoesNotInheritAmbientGoFlags(t *testing.T) {
	t.Setenv("GOFLAGS", "-mod=vendor -tags=local_build")
	request := BuildRequest{Platform: build.Platform{Os: sys.OsLinux, Arch: sys.ArchAmd64, Edition: sys.EditionGeneric}}
	env := request.Environment()
	require.Equal(t, "-mod=readonly", env["GOFLAGS"])
	require.Equal(t, "off", env["GOENV"])
	require.Equal(t, "off", env["GOWORK"])
	require.Equal(t, "linux", env["GOOS"])
	require.Equal(t, "amd64", env["GOARCH"])
	require.Equal(t, "0", env["CGO_ENABLED"])
}

func TestSingleBuildCanUseVendoredModulesForTheTargetAndLicenseTools(t *testing.T) {
	t.Setenv("GOOS", "linux")
	t.Setenv("GOARCH", "amd64")
	request := BuildRequest{
		Platform:   build.Platform{Os: sys.OsWindows, Arch: sys.ArchArm64, Edition: sys.EditionGeneric},
		ModuleMode: "vendor",
	}
	env := request.Environment()
	require.Equal(t, "-mod=vendor", env["GOFLAGS"])
	require.Equal(t, "windows", env["GOOS"])
	require.Equal(t, "arm64", env["GOARCH"])
	require.Equal(t, "0", env["CGO_ENABLED"])
	request.Tags = []string{"fixture"}
	require.Equal(t, "-mod=vendor -tags=fixture", request.Environment()["GOFLAGS"])
}

func TestSnapshotDefaultsResolveIdenticallyForCompilationAndLicenseCollection(t *testing.T) {
	t.Chdir(t.TempDir())
	request := BuildRequest{Platform: build.Platform{Os: sys.OsLinux, Arch: sys.ArchAmd64, Edition: sys.EditionGeneric}}
	require.Equal(t, "readonly", request.EffectiveModuleMode())
	require.NoError(t, os.WriteFile("source-bundle.json", []byte("{}"), 0644))
	require.Empty(t, request.ModuleMode, "the release entry point leaves this implicit")
	require.Equal(t, "vendor", request.EffectiveModuleMode())
	env := request.Environment()
	require.Equal(t, "-mod="+request.EffectiveModuleMode(), env["GOFLAGS"])
	for _, name := range []string{"GOPROXY", "GOSUMDB"} {
		require.Equal(t, "off", env[name])
	}
	require.Equal(t, "local", env["GOTOOLCHAIN"])
	request.ModuleMode = "readonly"
	require.Equal(t, "readonly", request.EffectiveModuleMode(), "explicit caller intent is retained")
	require.Equal(t, "-mod=readonly", request.Environment()["GOFLAGS"])
}

func TestLinuxExtendedEnablesGNUFeaturesWithoutReplacingCompilerFlags(t *testing.T) {
	for _, inherited := range []string{"", `-DLOCAL_POLICY=1 -I"/custom SDK/include"`} {
		t.Run(inherited, func(t *testing.T) {
			t.Setenv("CGO_CPPFLAGS", inherited)
			t.Setenv("CGO_CFLAGS", "-O2 -g")
			t.Setenv("CGO_LDFLAGS", "-Wl,--as-needed")
			for _, arch := range []sys.Arch{
				sys.Arch386, sys.ArchAmd64, sys.ArchArmV7, sys.ArchArm64,
				sys.ArchRiscV64, sys.ArchPpc64le, sys.ArchS390x,
			} {
				request := BuildRequest{
					Platform:         build.Platform{Os: sys.OsLinux, Arch: arch, Edition: sys.EditionExtended},
					AssumedBuildOs:   sys.OsLinux,
					AssumedBuildArch: arch,
				}
				env := request.Environment()
				require.Equal(t, "1", env["CGO_ENABLED"])
				require.Equal(t, strings.TrimSpace(inherited+" -D_GNU_SOURCE"), env["CGO_CPPFLAGS"])
				require.Equal(t, "-O2 -g", env["CGO_CFLAGS"])
				require.Equal(t, "-Wl,--as-needed", env["CGO_LDFLAGS"])
			}
			require.Equal(t, inherited, os.Getenv("CGO_CPPFLAGS"), "do not change the process environment")
		})
	}
}

func TestGNUFeatureFlagsAreScopedToLinuxExtended(t *testing.T) {
	t.Setenv("CGO_CPPFLAGS", "-DLOCAL_POLICY=1")
	for _, platform := range []build.Platform{
		{Os: sys.OsLinux, Arch: sys.ArchAmd64, Edition: sys.EditionGeneric},
		{Os: sys.OsDarwin, Arch: sys.ArchArm64, Edition: sys.EditionGeneric},
		{Os: sys.OsWindows, Arch: sys.ArchAmd64, Edition: sys.EditionGeneric},
	} {
		t.Run(platform.String(), func(t *testing.T) {
			env := (BuildRequest{Platform: platform}).Environment()
			require.Equal(t, "-DLOCAL_POLICY=1", env["CGO_CPPFLAGS"])
			require.Equal(t, "0", env["CGO_ENABLED"])
		})
	}
}
