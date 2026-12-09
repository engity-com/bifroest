package licensing

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	bib "github.com/engity-com/bifroest/internal/build"
	bbin "github.com/engity-com/bifroest/internal/build/binary"
	"github.com/engity-com/bifroest/internal/build/gotool"
	"github.com/engity-com/bifroest/pkg/sys"
	"github.com/stretchr/testify/require"
)

// This only builds the isolated license tool and scans a tiny synthetic module.
// No product or browser component is built.
func TestActualVendoredLicenseToolReportsAndSavesOffline(t *testing.T) {
	if os.Getenv("BIFROEST_TEST_GOTOOL_REPORT") != "1" {
		t.Skip("opt in to building and exercising the real vendored license tool")
	}
	// actions/setup-go puts Go on PATH without exporting GOROOT. A local
	// MISE session exports it and would otherwise conceal the regression.
	t.Setenv("GOROOT", "")
	root, err := filepath.Abs("../../..")
	require.NoError(t, err)
	tool, _, err := gotool.Ensure(t.Context(), root)
	require.NoError(t, err)
	license, err := os.ReadFile(filepath.Join(root, "LICENSES", "Apache-2.0.txt"))
	require.NoError(t, err)
	fixture := t.TempDir()
	files := map[string]string{
		"go.mod":                                "module " + projectModule + "\n\ngo 1.26.9\n\nrequire example.com/library v1.2.3\n",
		"main.go":                               "package main\nimport \"example.com/library\"\nfunc main(){library.Run()}\n",
		"vendor/modules.txt":                    "# example.com/library v1.2.3\n## explicit; go 1.26.9\nexample.com/library\n",
		"vendor/example.com/library/library.go": "package library\nfunc Run(){}\n",
		"vendor/example.com/library/LICENSE":    string(license),
		"vendor/example.com/library/NOTICE":     "Third-party fixture notice\n",
	}
	for name, content := range files {
		target := filepath.Join(fixture, filepath.FromSlash(name))
		require.NoError(t, os.MkdirAll(filepath.Dir(target), 0755))
		require.NoError(t, os.WriteFile(target, []byte(content), 0644))
	}
	for _, platform := range []struct{ os, arch string }{
		{"linux", "amd64"},
		{"js", "wasm"},
	} {
		t.Run(platform.os+"/"+platform.arch, func(t *testing.T) {
			environment := (bbin.BuildRequest{
				Platform:   bib.Platform{Os: sys.OsLinux, Arch: sys.ArchAmd64, Edition: sys.EditionGeneric},
				ModuleMode: "vendor",
			}).Environment()
			environment.SetCanonical("GOMODCACHE", filepath.Join(fixture, "empty-modules"),
				"GOOS", platform.os, "GOARCH", platform.arch, "CGO_ENABLED", "0", "GOROOT", "")
			scannerEnvironment, err := licenseToolEnvironment(t.Context(), root, environment)
			require.NoError(t, err)
			run := func(args ...string) []byte {
				command := exec.CommandContext(t.Context(), tool, args...)
				command.Dir, command.Env = fixture, scannerEnvironment
				var warnings bytes.Buffer
				command.Stderr = &warnings
				raw, err := command.Output()
				t.Logf("%s\n%s", command, warnings.String())
				require.NoError(t, err)
				return raw
			}
			report := run("report", "--ignore="+projectModule,
				"--template="+filepath.Join(root, goLicensesTemplate), ".")
			records, err := parseThirdPartyLicenseRecords(report)
			require.NoError(t, err)
			require.Len(t, records, 1)
			require.Equal(t, "example.com/library", records[0].Library)
			require.Equal(t, "Apache-2.0", records[0].License)
			require.Equal(t, normalizeNoticeText(string(license)), records[0].Text)
			modules := []*thirdPartyModule{{matches: []string{"example.com/library"},
				component: "example.com/library", version: "v1.2.3"}}
			records, err = resolveVendoredLicenseVersions(records, modules)
			require.NoError(t, err)
			require.Equal(t, "v1.2.3", records[0].Version)
			saved := filepath.Join(t.TempDir(), "licenses")
			run("save", "--ignore="+projectModule, "--save_path="+saved, ".")
			raw, err := os.ReadFile(filepath.Join(saved, "example.com/library/NOTICE"))
			require.NoError(t, err)
			require.Equal(t, files["vendor/example.com/library/NOTICE"], string(raw))
			policy, err := readThirdPartyLicensePolicy(thirdPartyLicensePolicyRaw)
			require.NoError(t, err)
			components, err := reconcileThirdPartyComponents(modules, records, saved, policy)
			require.NoError(t, err)
			require.Len(t, components, 1)
		})
	}
}
