package main

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/engity-com/bifroest"
	"github.com/engity-com/bifroest/internal/build/licensing"
	"github.com/engity-com/bifroest/internal/build/single"
)

const bootstrapTool = `package main
import ("encoding/json"; "fmt"; "os"; "path/filepath"; "strconv"; "strings")
func main() {
	name := strings.TrimSuffix(filepath.Base(os.Args[0]), ".exe")
	if marker := os.Getenv("BIFROEST_TEST_TOOL_CALLS"); marker != "" {
		f, _ := os.OpenFile(marker, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
		if f != nil { fmt.Fprintln(f, name); f.Close() }
	}
	if name == "go" && len(os.Args) > 1 && os.Args[1] == "run" {
		raw, _ := json.Marshal(struct {Args []string; Environment []string; Directory string}{
			os.Args[1:], os.Environ(), func() string {p,_:=os.Getwd(); return p}(),
		})
		if err := os.WriteFile(os.Getenv("BIFROEST_TEST_CAPTURE"), raw, 0600); err != nil { panic(err) }
		n, _ := strconv.Atoi(os.Getenv("BIFROEST_TEST_EXIT"))
		os.Exit(n)
	}
	if name == "go" { fmt.Println(os.Getenv("BIFROEST_TEST_GO_VERSION")) }
	if name == "bun" { fmt.Println(os.Getenv("BIFROEST_TEST_BUN_VERSION")) }
}`

func compileBootstrapTool(t *testing.T) string {
	t.Helper()
	directory := t.TempDir()
	source := filepath.Join(directory, "tool.go")
	if err := os.WriteFile(source, []byte(bootstrapTool), 0600); err != nil {
		t.Fatal(err)
	}
	output := filepath.Join(directory, "tool"+exeSuffix())
	command := exec.CommandContext(t.Context(), "go", "build", "-o", output, source)
	command.Env = environmentWith(map[string]string{
		"GOENV": "off", "GOWORK": "off", "GO111MODULE": "off", "GOTOOLCHAIN": "local",
		"GOFLAGS": "-buildvcs=false", "GOOS": runtime.GOOS, "GOARCH": runtime.GOARCH, "CGO_ENABLED": "0",
	})
	if raw, err := command.CombinedOutput(); err != nil {
		t.Fatalf("compile command fixture: %v\n%s", err, raw)
	}
	return output
}

func exeSuffix() string {
	if runtime.GOOS == "windows" {
		return ".exe"
	}
	return ""
}

func nativePowerShell(t *testing.T) string {
	t.Helper()
	names := []string{"pwsh"}
	if runtime.GOOS == "windows" {
		names = append(names, "powershell.exe")
	}
	for _, name := range names {
		path, err := exec.LookPath(name)
		if err != nil {
			continue
		}
		// A package-manager shim without an active installation is not an
		// available native runtime. Never install a runtime from a fixture.
		if raw, err := exec.CommandContext(t.Context(), path, "-NoLogo", "-NoProfile", "-Command", "exit 0").CombinedOutput(); err != nil {
			t.Logf("%s is not a usable native PowerShell: %v\n%s", path, err, raw)
			continue
		}
		return path
	}
	return ""
}

func environmentWith(values map[string]string) []string {
	result := make([]string, 0, len(os.Environ())+len(values))
	for _, entry := range os.Environ() {
		key, _, _ := strings.Cut(entry, "=")
		replaced := false
		for name := range values {
			if strings.EqualFold(name, key) {
				replaced = true
				break
			}
		}
		if !replaced {
			result = append(result, entry)
		}
	}
	for key, value := range values {
		result = append(result, key+"="+value)
	}
	return result
}

func bootstrapFixture(t *testing.T, tool, missing string) (root, bin, capture string) {
	t.Helper()
	root = filepath.Join(t.TempDir(), "snapshot with spaces")
	bin = filepath.Join(root, "provided tools")
	capture = filepath.Join(root, "capture.json")
	if err := os.MkdirAll(bin, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(root, "vendor"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "source-bundle.json"), []byte("{}"), 0644); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"build.sh", "build.cmd", "build.ps1"} {
		raw, err := os.ReadFile(filepath.Join("../source-bundle/templates", name))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, name), raw, 0755); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := os.ReadFile(tool)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"go", "bun"} {
		if name != missing {
			if err := os.WriteFile(filepath.Join(bin, name+exeSuffix()), raw, 0755); err != nil {
				t.Fatal(err)
			}
		}
	}
	return root, bin, capture
}

func TestOfflineBuildBootstraps(t *testing.T) {
	tool := compileBootstrapTool(t)
	type driver struct {
		name, script string
		command      func(context.Context, string, []string) *exec.Cmd
	}
	var drivers []driver
	if runtime.GOOS != "windows" {
		drivers = append(drivers, driver{"sh", "build.sh", func(ctx context.Context, script string, args []string) *exec.Cmd {
			return exec.CommandContext(ctx, script, args...)
		}})
	}
	if path := nativePowerShell(t); path != "" {
		drivers = append(drivers, driver{"powershell", "build.ps1", func(ctx context.Context, script string, args []string) *exec.Cmd {
			return exec.CommandContext(ctx, path, append([]string{"-NoLogo", "-NoProfile", "-ExecutionPolicy", "RemoteSigned", "-File", script}, args...)...)
		}})
	}
	if runtime.GOOS == "windows" {
		path, err := exec.LookPath("cmd.exe")
		if err != nil {
			t.Fatal(err)
		}
		drivers = append(drivers, driver{"cmd", "build.cmd", func(ctx context.Context, script string, args []string) *exec.Cmd {
			// CALL prevents CMD's /C quote stripping from splitting a script
			// path containing spaces before the batch file can run.
			return exec.CommandContext(ctx, path, append([]string{"/d", "/c", "call", script}, args...)...)
		}})
	}
	for _, d := range drivers {
		t.Run(d.name, func(t *testing.T) {
			for _, missing := range []string{"", "go", "bun", "bundle", "vendor"} {
				t.Run(missing, func(t *testing.T) {
					root, bin, capture := bootstrapFixture(t, tool, missing)
					if missing == "bundle" {
						if err := os.Remove(filepath.Join(root, "source-bundle.json")); err != nil {
							t.Fatal(err)
						}
					}
					if missing == "vendor" {
						if err := os.Remove(filepath.Join(root, "vendor")); err != nil {
							t.Fatal(err)
						}
					}
					args := []string{"--os", "linux", "--arch", "amd64", "--output", "output with spaces/bifroest"}
					command := d.command(t.Context(), filepath.Join(root, d.script), args)
					command.Dir = t.TempDir() // Never depend on the caller's working directory.
					path := bin
					if d.name == "cmd" {
						powershell, err := exec.LookPath("powershell.exe")
						if err != nil {
							t.Fatal(err)
						}
						path += string(os.PathListSeparator) + filepath.Dir(powershell)
					}
					command.Env = environmentWith(map[string]string{
						"PATH": path, "BIFROEST_TEST_CAPTURE": capture, "BIFROEST_TEST_EXIT": "23",
						"GOOS": "windows", "GOARCH": "arm64", "GOARM": "6", "GOAMD64": "v4",
						"BIFROEST_TARGET_GOOS": "", "BIFROEST_TARGET_GOARCH": "", "BIFROEST_TARGET_GOARM": "",
						"GOFLAGS": "-mod=mod", "GOPROXY": "https://must-not-be-used.invalid", "GOSUMDB": "sum.golang.org",
						"GOENV": "must-not-be-read", "GOWORK": "must-not-be-read", "GOTOOLCHAIN": "auto",
						"PSExecutionPolicyPreference": "RemoteSigned",
					})
					raw, err := command.CombinedOutput()
					if missing != "" {
						if err == nil {
							t.Fatal("missing prerequisite was accepted")
						}
						want := "Missing required tool: " + missing
						if missing == "bundle" || missing == "vendor" {
							want = "Extract a complete offline source bundle"
						}
						if !strings.Contains(string(raw), want) {
							t.Fatalf("%v\n%s", err, raw)
						}
						if _, err := os.Stat(capture); !os.IsNotExist(err) {
							t.Fatal("Go ran before prerequisites were checked", err)
						}
						return
					}
					if exit, ok := err.(*exec.ExitError); !ok || exit.ExitCode() != 23 {
						t.Fatalf("Go exit code was not propagated: %v\n%s", err, raw)
					}
					content, err := os.ReadFile(capture)
					if err != nil {
						t.Fatal(err)
					}
					var invocation struct {
						Args        []string
						Environment []string
						Directory   string
					}
					if err := json.Unmarshal(content, &invocation); err != nil {
						t.Fatal(err)
					}
					expected := append([]string{"run", "-mod=vendor", "-buildvcs=false", "./cmd/build-single"}, args...)
					if !slices.Equal(expected, invocation.Args) {
						t.Fatal(invocation.Args)
					}
					actualDirectory, err := os.Stat(invocation.Directory)
					if err != nil {
						t.Fatal(err)
					}
					expectedDirectory, err := os.Stat(root)
					if err != nil {
						t.Fatal(err)
					}
					// macOS /var symlinks and Windows 8.3 paths can name the
					// same directory differently in the child process.
					if !os.SameFile(actualDirectory, expectedDirectory) {
						t.Fatal(invocation.Directory, root)
					}
					environment := map[string]string{}
					for _, entry := range invocation.Environment {
						key, value, _ := strings.Cut(entry, "=")
						environment[strings.ToUpper(key)] = value
					}
					for key, value := range map[string]string{
						"GOENV": "off", "GOWORK": "off", "GOTOOLCHAIN": "local", "CGO_ENABLED": "0",
						"GOPROXY": "off", "GOSUMDB": "off", "GOFLAGS": "-mod=vendor -buildvcs=false",
						"BIFROEST_TARGET_GOOS": "windows", "BIFROEST_TARGET_GOARCH": "arm64", "BIFROEST_TARGET_GOARM": "6",
						"GOOS": "", "GOARCH": "", "GOARM": "", "GOAMD64": "",
					} {
						if environment[key] != value {
							t.Fatalf("%s=%q, expected %q", key, environment[key], value)
						}
					}
				})
			}
		})
	}
}

func TestPowerShellBootstrapRestoresCallerState(t *testing.T) {
	powershell := nativePowerShell(t)
	if powershell == "" {
		t.Skip("native PowerShell is required")
	}
	tool := compileBootstrapTool(t)
	root, bin, capture := bootstrapFixture(t, tool, "")
	caller := filepath.Join(root, "caller.ps1")
	if err := os.WriteFile(caller, []byte(`
$names = @('GOENV', 'GOFLAGS', 'GOOS', 'GOARCH', 'GOPROXY', 'BIFROEST_TARGET_GOOS', 'BIFROEST_TARGET_GOARCH')
$before = @{}
foreach ($name in $names) { $before[$name] = [Environment]::GetEnvironmentVariable($name, 'Process') }
$directory = (Get-Location).Path
& $env:BIFROEST_TEST_SCRIPT check-tools
$result = $LASTEXITCODE
foreach ($name in $names) {
    if ([Environment]::GetEnvironmentVariable($name, 'Process') -cne $before[$name]) { throw "Environment leaked: $name" }
}
if ((Get-Location).Path -cne $directory) { throw 'Working directory leaked' }
exit $result
`), 0600); err != nil {
		t.Fatal(err)
	}
	command := exec.CommandContext(t.Context(), powershell, "-NoLogo", "-NoProfile", "-ExecutionPolicy", "RemoteSigned", "-File", caller)
	command.Dir = t.TempDir()
	command.Env = environmentWith(map[string]string{
		"PATH": bin, "BIFROEST_TEST_SCRIPT": filepath.Join(root, "build.ps1"),
		"BIFROEST_TEST_CAPTURE": capture, "BIFROEST_TEST_EXIT": "23",
		"GOENV": "original", "GOFLAGS": "-mod=mod", "GOOS": "windows", "GOARCH": "arm64",
		"GOPROXY": "https://must-not-be-used.invalid", "BIFROEST_TARGET_GOOS": "", "BIFROEST_TARGET_GOARCH": "",
	})
	raw, err := command.CombinedOutput()
	if exit, ok := err.(*exec.ExitError); !ok || exit.ExitCode() != 23 {
		t.Fatalf("caller state/exit code was not preserved: %v\n%s", err, raw)
	}
}

func TestOfflineToolChecksRejectMissingAndWrongTools(t *testing.T) {
	tool := compileBootstrapTool(t)
	for _, test := range []struct{ name, missing, goVersion, bunVersion, want string }{
		{"missing Go", "go", licensing.GoToolchainVersion, bifroest.ToolVersion("bun"), `"go"`},
		{"missing Bun", "bun", licensing.GoToolchainVersion, bifroest.ToolVersion("bun"), `"bun"`},
		{"wrong Go", "", "go0.0.0", bifroest.ToolVersion("bun"), "go version mismatch"},
		{"wrong Bun", "", licensing.GoToolchainVersion, "0.0.0", "bun version mismatch"},
		{"missing vendored tool sources", "", licensing.GoToolchainVersion, bifroest.ToolVersion("bun"), "cannot build vendored go-licenses"},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, bin, _ := bootstrapFixture(t, tool, test.missing)
			t.Setenv("PATH", bin)
			t.Setenv("BIFROEST_TEST_GO_VERSION", test.goVersion)
			t.Setenv("BIFROEST_TEST_BUN_VERSION", test.bunVersion)
			err := single.CheckTools(t.Context())
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatal(err, test.want)
			}
		})
	}
}
