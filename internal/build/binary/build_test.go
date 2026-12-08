package binary

import (
	"os"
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
