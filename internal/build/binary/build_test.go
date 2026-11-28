package binary

import (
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
