package binary

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/engity-com/bifroest/internal/build"
	"github.com/engity-com/bifroest/pkg/sys"
)

// Compile only the selected PAM dependency and a tiny caller, never Bifroest or
// its frontend. Package preparation uses signed distribution repositories; the
// actual Cgo build has neither network access nor a module download fallback.
func TestEL9PAMDependencyProbe(t *testing.T) {
	engine := os.Getenv("BIFROEST_TEST_PAM_EL9_RUNTIME")
	if engine == "" {
		t.Skip("set BIFROEST_TEST_PAM_EL9_RUNTIME=docker or podman for the EL9 PAM compiler probe")
	}
	if engine != "docker" && engine != "podman" {
		t.Fatal("unsupported container runtime")
	}
	if !slices.Contains([]string{"amd64", "arm64", "ppc64le", "s390x"}, runtime.GOARCH) {
		t.Skip("a native architecture supported by the pinned AlmaLinux image is required")
	}
	t.Setenv("CGO_CPPFLAGS", "")
	ctx, cancel := context.WithTimeout(t.Context(), 7*time.Minute)
	defer cancel()
	repo, err := filepath.Abs("../../..")
	if err != nil {
		t.Fatal(err)
	}
	run := func(program string, args ...string) []byte {
		t.Helper()
		command := exec.CommandContext(ctx, program, args...)
		command.Dir = repo
		raw, err := command.CombinedOutput()
		if err != nil {
			t.Fatalf("%s %v: %v\n%s", program, args, err, raw)
		}
		return raw
	}
	goroot := strings.TrimSpace(string(run("go", "env", "GOROOT")))
	moduleCommand := exec.CommandContext(ctx, "go", "list", "-m", "-json", "github.com/msteinert/pam/v2")
	moduleCommand.Dir = repo
	request := BuildRequest{
		Platform:   build.Platform{Os: build.Goos, Arch: build.Goarch, Edition: sys.EditionGeneric},
		ModuleMode: "vendor",
	}
	// A checkout uses its checksum-verified module cache; a source bundle uses
	// the verified vendor directory and must not consult the module proxy.
	pam := filepath.Join(repo, "vendor/github.com/msteinert/pam/v2")
	if _, err := os.Stat(pam); os.IsNotExist(err) {
		request.ModuleMode = "readonly"
	} else if err != nil {
		t.Fatal(err)
	}
	moduleEnv := request.Environment()
	moduleEnv.SetCanonical("GOPROXY", "off", "GOSUMDB", "off", "GOTOOLCHAIN", "local")
	moduleCommand.Env = moduleEnv.Strings()
	raw, err := moduleCommand.CombinedOutput()
	if err != nil {
		t.Fatalf("locate the selected PAM module (prepare dependencies first): %v\n%s", err, raw)
	}
	var module struct{ Path, Version, Dir string }
	if err := json.Unmarshal(raw, &module); err != nil {
		t.Fatal(err)
	}
	if module.Path != "github.com/msteinert/pam/v2" || module.Version == "" {
		t.Fatalf("unexpected PAM module metadata: %s", raw)
	}
	if module.Dir != "" {
		pam = module.Dir
	}
	root := t.TempDir()
	if err := os.CopyFS(filepath.Join(root, "pam"), os.DirFS(pam)); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		"go.mod": "module fixture.test/el9-pam\n\ngo 1.26.9\n\nrequire " + module.Path + " " + module.Version +
			"\n\nreplace " + module.Path + " => ./pam\n",
		// Vendor trees omit go.mod. This fixture needs only the PAM package,
		// not its upstream test dependencies; its C/Go sources stay unchanged.
		"pam/go.mod": "module " + module.Path + "\n\ngo 1.26.9\n",
		"main.go": `package main
import (
    "fmt"
    "github.com/msteinert/pam/v2"
)
func main() {
    fmt.Printf("PAM dependency probe passed; pam_start_confdir available: %t\n", pam.CheckPamHasStartConfdir())
}
`,
		"rtld-next.c": "#include <dlfcn.h>\nvoid *handle = RTLD_NEXT;\n",
		"check.sh": `set -eu
test "$(getconf GNU_LIBC_VERSION)" = 'glibc 2.34'
cp -R /fixture /workdir
cd /workdir
if gcc -std=c99 -fsyntax-only rtld-next.c > c99.log 2>&1; then
    echo 'EL9 negative control unexpectedly exposes RTLD_NEXT without GNU features' >&2
    exit 1
fi
grep -q RTLD_NEXT c99.log
rm rtld-next.c
go build -p=1 -trimpath -o pam-probe .
./pam-probe
`,
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(root, name), []byte(content), 0644); err != nil {
			t.Fatal(err)
		}
	}
	name := fmt.Sprintf("bifroest-el9-pam-%x", sha256.Sum256([]byte(root)))[:42]
	image := "localhost/" + name
	t.Cleanup(func() {
		cleanup, stop := context.WithTimeout(context.Background(), 45*time.Second)
		defer stop()
		for _, container := range []string{name, name + "-probe"} {
			_ = exec.CommandContext(cleanup, engine, "rm", "--force", container).Run()
		}
		_ = exec.CommandContext(cleanup, engine, "image", "rm", image).Run()
	})
	base := "docker.io/library/almalinux@sha256:02df05719ef287ebd0df0a1eedb9172a00bd70703aed7b25660e426b8e0d6047"
	run(engine, "run", "--name", name, "--memory=256m", "--memory-swap=256m", "--pids-limit=64",
		base, "sh", "-ec", "dnf -y --setopt=install_weak_deps=False install gcc pam-devel && dnf clean all")
	run(engine, "commit", name, image)
	request.Platform.Edition = sys.EditionExtended
	environment := request.Environment()
	raw = run(engine, "run", "--rm", "--name", name+"-probe", "--network=none",
		"--memory=256m", "--memory-swap=256m", "--pids-limit=64", "--security-opt=label=disable",
		"-v", root+":/fixture:ro", "-v", goroot+":/opt/go:ro",
		"-e", "PATH=/opt/go/bin:/usr/bin:/bin", "-e", "GOROOT=/opt/go",
		"-e", "GOENV=off", "-e", "GOWORK=off", "-e", "GOTOOLCHAIN=local",
		"-e", "GOPROXY=off", "-e", "GOSUMDB=off", "-e", "GOFLAGS=-mod=readonly",
		"-e", "GOMAXPROCS=1", "-e", "GOMEMLIMIT=96MiB", "-e", "GOGC=20",
		"-e", "GOCACHE=/workdir/cache", "-e", "CGO_ENABLED=1",
		"-e", "CGO_CPPFLAGS="+environment["CGO_CPPFLAGS"], image, "sh", "/fixture/check.sh")
	if !strings.Contains(string(raw), "PAM dependency probe passed;") {
		t.Fatalf("PAM probe did not run: %s", raw)
	}
	t.Logf("%s", raw)
}
