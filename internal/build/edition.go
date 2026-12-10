package build

import (
	"github.com/engity-com/bifroest/pkg/sys"
)

func DoesEditionSupportBinaryFor(e sys.Edition, o sys.Os, a sys.Arch, assumedOs sys.Os, assumedArch sys.Arch) bool {
	if !IsOsAndArchSupported(o, a) {
		return false
	}

	if assumedOs == 0 {
		assumedOs = Goos
	}
	if assumedArch == 0 {
		assumedArch = Goarch
	}
	if GetArchDetails(a).nativeOnly && (assumedOs != o || assumedArch != a) {
		return false
	}

	if o == sys.OsDarwin {
		// Apple Silicon also cross-compiles Intel binaries without Rosetta.
		// Both outputs are inspected; only ARM binaries get an execution check.
		return e == sys.EditionGeneric && assumedOs == o &&
			(assumedArch == a || (assumedArch == sys.ArchArm64 && a == sys.ArchAmd64))
	}

	if e == sys.EditionGeneric {
		return true
	}

	if e == sys.EditionExtended {
		// Native Linux builds use the host's compiler/PAM development files.
		// The table below describes cross-compilers, not native capability.
		if o == sys.OsLinux && assumedOs == o && assumedArch == a {
			return true
		}
		buildDetails := archToDetails[a].os[o].build[archBuildKey{assumedOs, assumedArch}]
		return buildDetails.crossCc != ""
	}

	return false
}

func SetEditionToEnv(e sys.Edition, env interface{ SetEnv(key, val string) }) {
	switch e {
	case sys.EditionExtended:
		env.SetEnv("CGO_ENABLED", "1")
	default:
		env.SetEnv("CGO_ENABLED", "0")
	}
}

func EditionToLdFlags(e sys.Edition) string {
	result := "-X main.edition=" + e.String()
	if e == sys.EditionExtended {
		result += " -linkmode external"
	}
	return result
}
