package gotool

import (
	"crypto/sha256"
	"debug/buildinfo"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/engity-com/bifroest/internal/sourcebundle"
	"github.com/engity-com/bifroest/internal/toolcatalog"
)

func vendoredFixture(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	files := map[string]string{
		"go.mod":                                     "module fixture.test/product\n\ngo 1.26.9\n",
		"mise.tools.yaml":                            "tool_version_go: \"" + toolcatalog.GoRelease(runtime.Version()) + "\"\ntool_version_go_licenses: \"2.0.1\"\n",
		Directory + "/go.mod":                        "module bifroest.tools/go-licenses\n\ngo 1.26.9\n\ntool " + Module + "\n\nrequire " + Module + " v2.0.1\n",
		Directory + "/go.sum":                        "",
		Directory + "/vendor/modules.txt":            "# " + Module + " v2.0.1\n## explicit; go 1.23.0\n" + Module + "\n",
		Directory + "/vendor/" + Module + "/main.go": "package main\nimport(\"fmt\";\"os\")\nfunc main(){fmt.Println(\"vendored fixture\",os.Args[1:])}\n",
		Directory + "/vendor/" + Module + "/LICENSE": "fixture license evidence\n",
	}
	snapshot := sourcebundle.Manifest{SchemaVersion: 1, Revision: strings.Repeat("a", 40), Version: "v1.2.3"}
	for name, content := range files {
		target := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(target), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(target, []byte(content), 0644); err != nil {
			t.Fatal(err)
		}
		hash := sha256.Sum256([]byte(content))
		snapshot.Files = append(snapshot.Files, sourcebundle.File{Name: name, SHA256: hex.EncodeToString(hash[:]), Size: int64(len(content)), Mode: 0644})
	}
	slices.SortFunc(snapshot.Files, func(a, b sourcebundle.File) int { return strings.Compare(a.Name, b.Name) })
	raw, err := json.Marshal(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, sourcebundle.Filename), raw, 0644); err != nil {
		t.Fatal(err)
	}
	return root
}

func TestVendoredToolBuildIsOfflineHostNativeAndNeverUsesPATHBinary(t *testing.T) {
	root := vendoredFixture(t)
	external := filepath.Join(root, "external-tools")
	if err := os.Mkdir(external, 0755); err != nil {
		t.Fatal(err)
	}
	name := "go-licenses"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	if err := os.WriteFile(filepath.Join(external, name), []byte("must never execute an external tool"), 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", external+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("GOOS", "windows")
	t.Setenv("GOARCH", "arm64")
	t.Setenv("GOPPC64", "power10")
	t.Setenv("CGO_ENABLED", "1")
	t.Setenv("GOPROXY", "https://must-not-be-used.invalid")
	t.Setenv("GOMODCACHE", filepath.Join(root, "empty-modules"))
	binary, version, err := Ensure(t.Context(), root)
	if err != nil {
		t.Fatal(err)
	}
	if version != "v2.0.1" || !strings.HasPrefix(binary, root+string(filepath.Separator)) {
		t.Fatal(binary, version)
	}
	info, err := buildinfo.ReadFile(binary)
	if err != nil {
		t.Fatal(err)
	}
	if info.Main.Path != Module || info.Main.Version != version {
		t.Fatal(info.Main)
	}
	for _, setting := range info.Settings {
		if setting.Key == "GOOS" && setting.Value != runtime.GOOS ||
			setting.Key == "GOARCH" && setting.Value != runtime.GOARCH ||
			setting.Key == "CGO_ENABLED" && setting.Value != "0" {
			t.Fatal(setting)
		}
	}
	raw, err := exec.CommandContext(t.Context(), binary, "report").CombinedOutput()
	if err != nil || !strings.Contains(string(raw), "vendored fixture [report]") {
		t.Fatal(err, string(raw))
	}
	reused, _, err := Ensure(t.Context(), root)
	if err != nil || reused != binary {
		t.Fatal(err, reused)
	}
	license := filepath.Join(root, filepath.FromSlash(Directory+"/vendor/"+Module+"/LICENSE"))
	if err := os.Remove(license); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Ensure(t.Context(), root); err == nil {
		t.Fatal("a cached executable hid a missing source/license input")
	}
}

func TestToolEnvironmentDropsProductPowerVariant(t *testing.T) {
	env := Environment([]string{"GOARCH=ppc64le", "GOPPC64=power10"}, true)
	for _, entry := range env {
		if strings.HasPrefix(entry, "GOPPC64=") {
			t.Fatal("product CPU tuning leaked into a host tool", entry)
		}
	}
	if !slices.Contains(env, "GOARCH="+runtime.GOARCH) {
		t.Fatal("host tool did not use the running compiler's architecture", env)
	}
}

func TestVendoredToolRejectsChangedOrAdditionalInputs(t *testing.T) {
	for _, extra := range []bool{false, true} {
		root := vendoredFixture(t)
		name := Directory + "/vendor/" + Module + "/LICENSE"
		if extra {
			name += ".unlisted"
		}
		if err := os.WriteFile(filepath.Join(root, filepath.FromSlash(name)), []byte("changed"), 0644); err != nil {
			t.Fatal(err)
		}
		if _, _, err := Ensure(t.Context(), root); err == nil {
			t.Fatal("unverified tool source input was accepted")
		}
	}
}

func TestToolModuleVersionAndCrossTargetEnvironment(t *testing.T) {
	root := vendoredFixture(t)
	version, err := Version(filepath.Join(root, filepath.FromSlash(Directory)))
	if err != nil || version != "v2.0.1" {
		t.Fatal(version, err)
	}
	env := Environment([]string{"GOOS=windows", "goarch=arm64", "CGO_ENABLED=1", "GOFLAGS=-mod=mod", "GOTOOLCHAIN=auto", "GOPROXY=https://invalid"}, true)
	for _, required := range []string{"GOOS=" + runtime.GOOS, "GOARCH=" + runtime.GOARCH,
		"CGO_ENABLED=0", "GOPROXY=off", "GOSUMDB=off", "GOTOOLCHAIN=local"} {
		if !slices.Contains(env, required) {
			t.Fatal(env, required)
		}
	}
}

// Source acquisition only: no product, frontend or real licensing-tool build.
func TestPrepareActualVendoredToolSources(t *testing.T) {
	if os.Getenv("BIFROEST_TEST_GOTOOL_ACQUISITION") != "1" {
		t.Skip("opt in to upstream source acquisition")
	}
	root, err := filepath.Abs("../../..")
	if err != nil {
		t.Fatal(err)
	}
	destination := filepath.Join(t.TempDir(), "go-licenses-sources")
	if err := Prepare(t.Context(), root, destination, os.Environ()); err != nil {
		t.Fatal(err)
	}
	tools, err := toolcatalog.Read(root)
	if err != nil {
		t.Fatal(err)
	}
	if version, err := Version(destination); err != nil || version != "v"+strings.TrimPrefix(tools["go_licenses"], "v") {
		raw, _ := os.ReadFile(filepath.Join(destination, "go.mod"))
		t.Logf("prepared tool module:\n%s", raw)
		t.Fatal(version, err)
	}
	raw, err := command(t.Context(), destination, Environment(os.Environ(), true),
		"list", "-mod=vendor", "-deps", "-f", "{{.ImportPath}}", Module)
	if err != nil || !strings.Contains(string(raw), Module) {
		t.Fatal("prepared sources cannot resolve the tool offline", err, string(raw))
	}
	if _, err := os.Stat(filepath.Join(destination, "vendor", Module, "LICENSE")); err != nil {
		t.Fatal("upstream tool license is missing", err)
	}
}

func TestDistributionCompilerReportsItsActualVersionAndLicense(t *testing.T) {
	root := vendoredFixture(t)
	catalog := "tool_version_go: \"0.0.0\"\ntool_version_go_licenses: \"2.0.1\"\n"
	if err := os.WriteFile(filepath.Join(root, "mise.tools.yaml"), []byte(catalog), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadCompiler(t.Context(), root); err == nil {
		t.Fatal("release compiler pin was not enforced")
	}
	t.Setenv("BIFROEST_SKIP_TOOL_VERSION_CHECKS", "1")
	compiler, err := ReadCompiler(t.Context(), root)
	if err != nil || compiler.Version != runtime.Version() {
		t.Fatal("actual compiler provenance was replaced with the catalog pin", compiler, err)
	}
	source, err := compiler.licenseSource()
	if err != nil {
		t.Fatal(err)
	}
	standard, err := os.ReadFile(source)
	if err != nil {
		t.Fatal(err)
	}
	reviewed := filepath.Join(root, "cmd", "build", "third-party-licenses", "BSD-3-Clause-Go-0.0.0.txt")
	if err := os.MkdirAll(filepath.Dir(reviewed), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(reviewed, standard, 0644); err != nil {
		t.Fatal(err)
	}
	_, name, err := compiler.License(root)
	if err != nil || name != "BSD-3-Clause-Go-"+toolcatalog.GoRelease(compiler.Version)+".txt" {
		t.Fatal("Go license was labeled with an unrelated release version", name, err)
	}
	if err := os.WriteFile(reviewed, []byte("unreviewed license"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := compiler.License(root); err == nil {
		t.Fatal("version-check bypass must not approve changed license text")
	}
}
