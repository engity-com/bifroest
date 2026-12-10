package licensing

import (
	"bytes"
	gos "os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/mod/semver"

	bib "github.com/engity-com/bifroest/internal/build"
	"github.com/engity-com/bifroest/internal/build/gotool"
	"github.com/engity-com/bifroest/pkg/sys"
)

func TestGoToolchainMetadataMatchesRepository(t *testing.T) {
	t.Setenv("BIFROEST_SKIP_TOOL_VERSION_CHECKS", "0")
	version := strings.TrimPrefix(goToolchainVersion, "go")
	root := filepath.Join("..", "..", "..")
	catalogRaw, err := gos.ReadFile(filepath.Join(root, "mise.tools.yaml"))
	require.NoError(t, err)
	require.Contains(t, string(catalogRaw), `tool_version_go: "`+version+`"`)
	for name, directive := range map[string]string{"go.mod": "go"} {
		t.Run(name, func(t *testing.T) {
			contents, err := gos.ReadFile(filepath.Join(root, name))
			require.NoError(t, err)
			for line := range strings.Lines(string(contents)) {
				if fields := strings.Fields(line); len(fields) == 2 && fields[0] == directive {
					require.GreaterOrEqual(t, semver.Compare("v"+version, "v"+fields[1]), 0,
						"the release compiler may be newer than the supported module minimum")
					return
				}
			}
			t.Fatalf("missing %s directive in %s", directive, name)
		})
	}
	source, label, err := GoLicense(t.Context(), root)
	require.NoError(t, err)
	require.Equal(t, "BSD-3-Clause-Go-"+version+".txt", label)
	require.Equal(t, filepath.Join(root, gotool.ReviewedLicensePath), source)
	license, err := gos.ReadFile(source)
	require.NoError(t, err)
	toolchainLicense, err := gos.ReadFile(filepath.Join(runtime.GOROOT(), "LICENSE"))
	require.NoError(t, err)
	// Git may check out text files with CRLF on Windows.
	require.Equal(t, normalizeNoticeText(string(toolchainLicense)), normalizeNoticeText(string(license)), "bundled license text must match the actual Go toolchain")
	reuse, err := gos.ReadFile(filepath.Join(root, "REUSE.toml"))
	require.NoError(t, err)
	require.Contains(t, string(reuse), `path = "`+gotool.ReviewedLicensePath+`"`)
}

func TestThirdPartyModulesRejectsOldGoToolchain(t *testing.T) {
	info := &debug.BuildInfo{Path: projectModule + "/cmd/bifroest", GoVersion: "go1.27.0"}
	_, err := thirdPartyModules(info, bib.Platform{}, thirdPartyLicensePolicy{})
	require.ErrorContains(t, err, `built binary uses Go "go1.27.0"`)
	require.ErrorContains(t, err, goToolchainVersion)
}

func TestReadThirdPartyLicensePolicy(t *testing.T) {
	policy, err := readThirdPartyLicensePolicy(thirdPartyLicensePolicyRaw)

	require.NoError(t, err)
	require.Equal(t, 2, policy.SchemaVersion)
	require.Equal(t, thirdPartyLicenseAllowed, policy.licenseDecision("MIT"))
	require.Equal(t, thirdPartyLicenseManualReview, policy.licenseDecision("GPL-3.0-only"))
	require.Equal(t, "github.com/moby/moby", canonicalModuleMap(policy)["github.com/moby/moby/client"])
}

func TestReadThirdPartyLicensePolicyRejectsOverlappingDecisions(t *testing.T) {
	_, err := readThirdPartyLicensePolicy([]byte(`{
		"schemaVersion": 2,
		"allowedLicenses": ["MIT"],
		"rejectedLicenses": ["MIT"],
		"manualReviewLicenses": [],
		"unclassifiedLicenseDecision": "manual-review",
		"canonicalComponents": []
	}`))

	require.ErrorContains(t, err, `license "MIT" is classified as both allowed and rejected`)
}

func TestReadThirdPartyLicensePolicyRequiresManualReviewByDefault(t *testing.T) {
	_, err := readThirdPartyLicensePolicy([]byte(`{
		"schemaVersion": 2,
		"allowedLicenses": ["MIT"],
		"rejectedLicenses": [],
		"manualReviewLicenses": [],
		"unclassifiedLicenseDecision": "allowed",
		"canonicalComponents": []
	}`))

	require.ErrorContains(t, err, `must classify unlisted licenses as "manual-review"`)
}

func TestParseThirdPartyLicenseRecords(t *testing.T) {
	raw := []byte("\n\"example.com/library\"\t\"v1.2.3\"\t\"MIT\"\t\"Copyright \\\"Example\\\"\\r\\n\"\n")

	records, err := parseThirdPartyLicenseRecords(raw)

	require.NoError(t, err)
	require.Equal(t, []thirdPartyLicenseRecord{{
		Library: "example.com/library",
		Version: "v1.2.3",
		License: "MIT",
		Text:    "Copyright \"Example\"\n",
	}}, records)
}

func TestEmptyLicenseReportIsNeverAccepted(t *testing.T) {
	for _, report := range []string{"", "\n\n"} {
		_, err := parseThirdPartyLicenseRecords([]byte(report))
		require.ErrorContains(t, err, "go-licenses report is empty")
	}
}

func TestLicenseToolEnvironmentSuppliesTheSelectedCompilerRoot(t *testing.T) {
	root, err := filepath.Abs("../../..")
	require.NoError(t, err)
	t.Setenv("GOROOT", "")
	compiler, err := gotool.ReadCompiler(t.Context(), root)
	require.NoError(t, err)
	for _, target := range []struct{ os, arch string }{{"linux", "amd64"}, {"js", "wasm"}} {
		base := sys.EnvVars{"GOROOT": "", "goroot": "/stale/compiler", "GOOS": target.os,
			"GOARCH": target.arch, "GOFLAGS": "-mod=vendor", "GOPROXY": "off", "GOSUMDB": "off"}
		raw, err := licenseToolEnvironment(t.Context(), root, base)
		require.NoError(t, err)
		var actual sys.EnvVars
		actual.Add(raw...)
		require.Equal(t, compiler.Root, actual["GOROOT"])
		require.NotContains(t, actual, "goroot")
		require.Equal(t, target.os, actual["GOOS"])
		require.Equal(t, target.arch, actual["GOARCH"])
		require.Equal(t, "-mod=vendor", actual["GOFLAGS"])
		require.Equal(t, "off", actual["GOPROXY"])
		require.Equal(t, "off", actual["GOSUMDB"])
		require.Empty(t, base["GOROOT"], "do not mutate the caller's environment")
	}
}

func TestReconcileThirdPartyComponentsCanonicalizesMoby(t *testing.T) {
	policy, err := readThirdPartyLicensePolicy(thirdPartyLicensePolicyRaw)
	require.NoError(t, err)
	modules := []*thirdPartyModule{
		{matches: []string{"github.com/moby/moby/client"}, component: "github.com/moby/moby", version: "v0.6.1"},
		{matches: []string{"github.com/moby/moby/api"}, component: "github.com/moby/moby", version: "v1.56.1"},
	}
	records := []thirdPartyLicenseRecord{
		{Library: "github.com/moby/moby/api/types", Version: "v1.56.1", License: "Apache-2.0", Text: "api license\n"},
		{Library: "github.com/moby/moby/client", Version: "v0.6.1", License: "Apache-2.0", Text: "moby license\n"},
	}
	saved := t.TempDir()
	testWriteFile(t, saved, "github.com/moby/moby/client/NOTICE", "moby notice\r\n")

	components, err := reconcileThirdPartyComponents(modules, records, saved, policy)

	require.NoError(t, err)
	require.Len(t, components, 1)
	require.Equal(t, "github.com/moby/moby", components[0].name)
	require.Contains(t, components[0].libraries, "github.com/moby/moby/client")
	notices := make([]thirdPartyNotice, 0, len(components[0].notices))
	for _, notice := range components[0].notices {
		notices = append(notices, notice)
	}
	require.Equal(t, "github.com/moby/moby/client/NOTICE", notices[0].name)
	require.Equal(t, "moby notice\n", notices[0].text)

	info := &debug.BuildInfo{GoVersion: goToolchainVersion}
	platform := bib.Platform{Os: sys.OsLinux, Arch: sys.ArchAmd64, Edition: sys.EditionGeneric}
	var first bytes.Buffer
	require.NoError(t, renderThirdPartyNotices(&first, platform, info, components))
	require.Contains(t, first.String(), "github.com/moby/moby/client")
	require.Contains(t, first.String(), "Component: github.com/moby/moby")
	require.Contains(t, first.String(), "Go standard library "+goToolchainVersion)
	require.Contains(t, first.String(), "license: LICENSES/BSD-3-Clause-Go-"+strings.TrimPrefix(info.GoVersion, "go")+".txt")

	slicesReversed := []thirdPartyComponent{components[0]}
	var second bytes.Buffer
	require.NoError(t, renderThirdPartyNotices(&second, platform, info, slicesReversed))
	require.Equal(t, first.Bytes(), second.Bytes())
}

func TestReconcileThirdPartyComponentsRejectsVersionMismatch(t *testing.T) {
	policy, err := readThirdPartyLicensePolicy(thirdPartyLicensePolicyRaw)
	require.NoError(t, err)
	modules := []*thirdPartyModule{{matches: []string{"example.com/library"}, component: "example.com/library", version: "v1.0.0"}}
	records := []thirdPartyLicenseRecord{{Library: "example.com/library", Version: "v2.0.0", License: "MIT", Text: "license\n"}}

	_, err = reconcileThirdPartyComponents(modules, records, t.TempDir(), policy)

	require.ErrorContains(t, err, "reports version")
}

func TestVendoredLicenseVersionsComeFromTheMatchingGoModule(t *testing.T) {
	modules := []*thirdPartyModule{
		{matches: []string{"example.com/library"}, component: "example.com/library", version: "v1.2.3"},
	}
	records := []thirdPartyLicenseRecord{
		{Library: "example.com/library/subpackage", Version: "Unknown", License: "MIT", Text: "license\n"},
	}
	resolved, err := resolveVendoredLicenseVersions(records, modules)
	require.NoError(t, err)
	require.Equal(t, "v1.2.3", resolved[0].Version)
	require.Equal(t, "Unknown", records[0].Version, "do not mutate the tool's original report")
	records[0].Library = "example.com/unlisted"
	_, err = resolveVendoredLicenseVersions(records, modules)
	require.ErrorContains(t, err, "no version in the Go module inventory")
	modules[0].version = ""
	records[0].Library = "example.com/library"
	_, err = resolveVendoredLicenseVersions(records, modules)
	require.ErrorContains(t, err, "no version in the Go module inventory")
}

func TestVendoredLicenseVersionResolutionDoesNotHideConflictsOrMissingLicenses(t *testing.T) {
	policy, err := readThirdPartyLicensePolicy(thirdPartyLicensePolicyRaw)
	require.NoError(t, err)
	for _, tt := range []struct {
		version, license, expected string
	}{
		{"v9.9.9", "MIT", "reports version"},
		{"", "MIT", "reports version"},
		{"Unknown", "", "incomplete"},
		{"Unknown", "GPL-3.0-only", "requires manual review"},
	} {
		modules := []*thirdPartyModule{
			{matches: []string{"example.com/library"}, component: "example.com/library", version: "v1.2.3"},
		}
		records, err := resolveVendoredLicenseVersions([]thirdPartyLicenseRecord{{
			Library: "example.com/library", Version: tt.version, License: tt.license, Text: "license\n",
		}}, modules)
		require.NoError(t, err)
		_, err = reconcileThirdPartyComponents(modules, records, t.TempDir(), policy)
		require.ErrorContains(t, err, tt.expected)
	}
}

func TestReconcileThirdPartyComponentsEnforcesLicenseDecision(t *testing.T) {
	policy := thirdPartyLicensePolicy{
		AllowedLicenses:             []string{"MIT"},
		RejectedLicenses:            []string{"GPL-3.0-only"},
		ManualReviewLicenses:        []string{"MPL-2.0"},
		UnclassifiedLicenseDecision: string(thirdPartyLicenseManualReview),
	}
	modules := []*thirdPartyModule{{matches: []string{"example.com/library"}, component: "example.com/library", version: "v1.0.0"}}

	tests := []struct {
		name    string
		license string
		error   string
	}{
		{name: "rejected", license: "GPL-3.0-only", error: "is rejected by policy"},
		{name: "explicit manual review", license: "MPL-2.0", error: "requires manual review"},
		{name: "unclassified", license: "EPL-2.0", error: "requires manual review"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			records := []thirdPartyLicenseRecord{{Library: "example.com/library", Version: "v1.0.0", License: test.license, Text: "license\n"}}

			_, err := reconcileThirdPartyComponents(modules, records, t.TempDir(), policy)

			require.ErrorContains(t, err, test.error)
		})
	}
}

func TestThirdPartyModulesGroupsMobyModules(t *testing.T) {
	policy, err := readThirdPartyLicensePolicy(thirdPartyLicensePolicyRaw)
	require.NoError(t, err)
	info := &debug.BuildInfo{
		Path:      projectModule + "/cmd/bifroest",
		GoVersion: goToolchainVersion,
		Settings: []debug.BuildSetting{
			{Key: "GOOS", Value: "linux"},
			{Key: "GOARCH", Value: "amd64"},
			{Key: "CGO_ENABLED", Value: "0"},
			{Key: "GOAMD64", Value: "v1"},
		},
		Deps: []*debug.Module{
			{Path: "github.com/moby/moby/api", Version: "v1.56.1"},
			{Path: "github.com/moby/moby/client", Version: "v0.6.1"},
		},
	}
	platform := bib.Platform{Os: sys.OsLinux, Arch: sys.ArchAmd64, Edition: sys.EditionGeneric}

	modules, err := thirdPartyModules(info, platform, policy)

	require.NoError(t, err)
	require.Len(t, modules, 2)
	require.Equal(t, "github.com/moby/moby", modules[0].component)
	require.Equal(t, "v1.56.1", modules[0].version)
	require.Equal(t, []string{"github.com/moby/moby/api"}, modules[0].matches)
	require.Equal(t, "github.com/moby/moby", modules[1].component)
	require.Equal(t, "v0.6.1", modules[1].version)
	require.Equal(t, []string{"github.com/moby/moby/client"}, modules[1].matches)
}

func TestThirdPartyModulesRejectsWrongArmVariant(t *testing.T) {
	policy, err := readThirdPartyLicensePolicy(thirdPartyLicensePolicyRaw)
	require.NoError(t, err)
	info := &debug.BuildInfo{
		Path:      projectModule + "/cmd/bifroest",
		GoVersion: goToolchainVersion,
		Settings: []debug.BuildSetting{
			{Key: "GOOS", Value: "linux"},
			{Key: "GOARCH", Value: "arm"},
			{Key: "CGO_ENABLED", Value: "0"},
			{Key: "GOARM", Value: "6"},
		},
	}
	platform := bib.Platform{Os: sys.OsLinux, Arch: sys.ArchArmV7, Edition: sys.EditionGeneric}

	_, err = thirdPartyModules(info, platform, policy)

	require.ErrorContains(t, err, "GOARM")
}

func TestThirdPartyModulesChecksNativePowerVariant(t *testing.T) {
	policy, err := readThirdPartyLicensePolicy(thirdPartyLicensePolicyRaw)
	require.NoError(t, err)
	info := &debug.BuildInfo{
		Path: projectModule + "/cmd/bifroest", GoVersion: goToolchainVersion,
		Settings: []debug.BuildSetting{
			{Key: "GOOS", Value: "linux"},
			{Key: "GOARCH", Value: "ppc64le"},
			{Key: "CGO_ENABLED", Value: "1"},
			{Key: "GOPPC64", Value: "power10"},
		},
	}
	platform := bib.Platform{Os: sys.OsLinux, Arch: sys.ArchPpc64le, Edition: sys.EditionExtended}
	_, err = thirdPartyModules(info, platform, policy)
	require.ErrorContains(t, err, "GOPPC64")
	info.Settings[3].Value = "power8"
	_, err = thirdPartyModules(info, platform, policy)
	require.NoError(t, err)
}

func TestReconcileThirdPartyComponentsCombinesLicenseNamesForSameText(t *testing.T) {
	policy, err := readThirdPartyLicensePolicy(thirdPartyLicensePolicyRaw)
	require.NoError(t, err)
	modules := []*thirdPartyModule{{matches: []string{"example.com/library"}, component: "example.com/library", version: "v1.0.0"}}
	records := []thirdPartyLicenseRecord{
		{Library: "example.com/library", Version: "v1.0.0", License: "Apache-2.0", Text: "combined license text\n"},
		{Library: "example.com/library", Version: "v1.0.0", License: "MIT", Text: "combined license text\n"},
	}

	components, err := reconcileThirdPartyComponents(modules, records, t.TempDir(), policy)

	require.NoError(t, err)
	require.Len(t, components, 1)
	require.Len(t, components[0].licenses, 1)
	for _, license := range components[0].licenses {
		require.Equal(t, []string{"Apache-2.0", "MIT"}, sortedSet(license.licenses))
	}
	inventory, err := newThirdPartyLicenseInventory(modules)
	require.NoError(t, err)
	require.Equal(t, "Apache-2.0 AND MIT", inventory.modules[0].licenseExpression)
}

func testWriteFile(t *testing.T, root, name, content string) {
	t.Helper()
	filename := filepath.Join(root, filepath.FromSlash(name))
	require.NoError(t, gos.MkdirAll(filepath.Dir(filename), 0755))
	require.NoError(t, gos.WriteFile(filename, []byte(content), 0644))
}
