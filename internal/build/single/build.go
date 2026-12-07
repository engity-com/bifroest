// Package single builds one unsigned product without importing the release,
// GitHub, OCI, installer or signing command trees.
package single

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/anmitsu/go-shlex"

	bib "github.com/engity-com/bifroest/internal/build"
	"github.com/engity-com/bifroest/internal/build/binary"
	"github.com/engity-com/bifroest/internal/build/browser"
	"github.com/engity-com/bifroest/internal/build/fileutil"
	"github.com/engity-com/bifroest/internal/build/licensing"
	"github.com/engity-com/bifroest/internal/build/resources"
	"github.com/engity-com/bifroest/internal/sourcebundle"
	"github.com/engity-com/bifroest/pkg/sys"
)

type Options struct {
	OS, Arch, ARM, Edition, Version, Revision, Vendor, Output string
	SkipWebInstall                                            bool
}

func Platform(options Options, hostOS sys.Os, hostArch sys.Arch) (bib.Platform, error) {
	var p bib.Platform
	if options.OS == "" {
		options.OS = hostOS.String()
	}
	if options.Arch == "" {
		options.Arch = hostArch.Bare()
	}
	if err := p.Os.Set(options.OS); err != nil {
		return p, err
	}
	arch := options.Arch
	if arch == "arm" {
		switch options.ARM {
		case "6":
			arch = "armv6"
		case "":
			arch = "armv7"
			if hostOS == p.Os && hostArch == sys.ArchArmV6 {
				arch = "armv6"
			}
		case "7":
			arch = "armv7"
		default:
			return p, fmt.Errorf("unsupported GOARM %q: use 6 or 7", options.ARM)
		}
	}
	if err := p.Arch.Set(arch); err != nil {
		return p, err
	}
	if err := p.Edition.Set(options.Edition); err != nil {
		return p, err
	}
	if err := p.AssertBinarySupported(hostOS, hostArch); err != nil {
		return p, err
	}
	return p, nil
}

func ModuleMode(flags string) (string, error) {
	args, err := shlex.Split(flags, true)
	if err != nil {
		return "", fmt.Errorf("invalid GOFLAGS: %w", err)
	}
	mode := "readonly"
	if _, err := os.Stat(sourcebundle.Filename); err == nil {
		mode = "vendor"
	}
	for i := 0; i < len(args); i++ {
		if value, ok := strings.CutPrefix(args[i], "-mod="); ok {
			mode = value
		} else if args[i] == "-mod" {
			i++
			if i == len(args) {
				return "", fmt.Errorf("GOFLAGS -mod requires a value")
			}
			mode = args[i]
		}
	}
	if mode != "readonly" && mode != "vendor" {
		return "", fmt.Errorf("single builds require -mod=readonly or -mod=vendor, not %q", mode)
	}
	if _, err := os.Stat(sourcebundle.Filename); err == nil && mode != "vendor" {
		return "", fmt.Errorf("source bundle builds require -mod=vendor")
	}
	return mode, nil
}

var revisionPattern = regexp.MustCompile(`^[0-9a-f]{40}$`)
var versionPattern = regexp.MustCompile(`^\w[\w.-]{0,127}$`)

func Revision(ctx context.Context, revision string) (string, error) {
	if _, err := os.Stat(sourcebundle.Filename); err == nil {
		snapshot, err := sourcebundle.Read(os.DirFS("."))
		if err != nil {
			return "", err
		}
		if revision != "" && revision != snapshot.Revision {
			return "", fmt.Errorf("source revision differs from source bundle")
		}
		revision = snapshot.Revision
	}
	if revision == "" {
		raw, err := exec.CommandContext(ctx, "git", "rev-parse", "HEAD").Output()
		if err != nil {
			return "", fmt.Errorf("provide --revision when building without a Git checkout: %w", err)
		}
		revision = strings.TrimSpace(string(raw))
	}
	if !revisionPattern.MatchString(revision) {
		return "", fmt.Errorf("invalid source revision %q: expected 40 lowercase hex digits", revision)
	}
	return revision, nil
}

func BuildTime() (time.Time, error) {
	result := time.Now()
	if _, err := os.Stat(sourcebundle.Filename); err == nil {
		snapshot, err := sourcebundle.Read(os.DirFS("."))
		if err != nil {
			return time.Time{}, err
		}
		result = time.Unix(snapshot.SourceDateEpoch, 0).UTC()
	}
	if raw := os.Getenv("SOURCE_DATE_EPOCH"); raw != "" {
		seconds, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || seconds < 0 {
			return time.Time{}, fmt.Errorf("invalid SOURCE_DATE_EPOCH %q", raw)
		}
		result = time.Unix(seconds, 0).UTC()
	}
	return result, nil
}

func CleanEnvironment() {
	for _, line := range os.Environ() {
		name, _, _ := strings.Cut(line, "=")
		upper := strings.ToUpper(name)
		if upper == "GITHUB_TOKEN" || upper == "GH_TOKEN" || upper == "MISE_GITHUB_TOKEN" ||
			strings.HasPrefix(upper, "BIFROEST_DARWIN_") || strings.HasPrefix(upper, "BIFROEST_AZURE_") {
			_ = os.Unsetenv(name)
		}
	}
}

func Run(ctx context.Context, options Options) error {
	CleanEnvironment()
	platform, err := Platform(options, bib.Goos, bib.Goarch)
	if err != nil {
		return err
	}
	if options.Version == "" || options.Version == "development" {
		if snapshot, err := sourcebundle.Read(os.DirFS(".")); err == nil {
			options.Version = snapshot.Version
		}
	}
	if options.Version == "" {
		options.Version = "development"
	}
	if !versionPattern.MatchString(options.Version) {
		return fmt.Errorf("invalid version: %s", options.Version)
	}
	revision, err := Revision(ctx, options.Revision)
	if err != nil {
		return err
	}
	mode, err := ModuleMode(os.Getenv("GOFLAGS"))
	if err != nil {
		return err
	}
	buildTime, err := BuildTime()
	if err != nil {
		return err
	}
	if err := CheckTools(ctx); err != nil {
		return err
	}
	output := options.Output
	if output == "" {
		output = filepath.Join("var", "dist", platform.Os.AppendExtToFilename("bifroest"))
	}
	output, err = filepath.Abs(output)
	if err != nil {
		return err
	}
	if !options.SkipWebInstall {
		if err := web(ctx, revision, mode, "--no-install", "scripts/install.ts"); err != nil {
			return err
		}
	}
	if err := web(ctx, revision, mode, "run", "build:app"); err != nil {
		return err
	}
	_, browserRaw, err := browser.ReadVerified(os.DirFS("."), revision, false)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(output), 0755); err != nil {
		return err
	}
	temporary, err := os.MkdirTemp(filepath.Dir(output), ".bifroest-single-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(temporary) }()
	target := filepath.Join(temporary, filepath.Base(output))
	req := binary.BuildRequest{Platform: platform, Time: buildTime, Version: options.Version, Vendor: options.Vendor, Revision: revision, TargetFile: target, ModuleMode: mode}
	if err := binary.Build(ctx, req); err != nil {
		return err
	}
	_, current, err := browser.ReadVerified(os.DirFS("."), revision, false)
	if err != nil {
		return err
	}
	if !bytes.Equal(browserRaw, current) {
		return fmt.Errorf("browser inputs changed during binary compilation")
	}
	if platform.Os == sys.OsWindows {
		icon, err := os.ReadFile("cmd/build/bifroest.ico")
		if err != nil {
			return err
		}
		if err := resources.AddWindows(target, icon, options.Version, options.Vendor, revision, buildTime); err != nil {
			return err
		}
	}
	notice := target + ".third-party-notices.txt"
	if err := licensing.CreateThirdPartyNotices(ctx, req, target, notice, nil); err != nil {
		return err
	}
	file, err := os.OpenFile(notice, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	if platform.Os == sys.OsWindows {
		policy, err := licensing.ReadPolicy(licensing.PolicyRaw)
		if err != nil {
			return err
		}
		if err := licensing.AppendConpty(file, target, os.DirFS("internal/conpty"), policy); err != nil {
			return err
		}
	}
	if err := licensing.AppendBrowser(file, os.DirFS(".")); err != nil {
		return err
	}
	if err := licensing.AppendLocal(file, "."); err != nil {
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	if err := fileutil.Replace(notice, output+".third-party-notices.txt"); err != nil {
		return err
	}
	if err := fileutil.Replace(target, output); err != nil {
		return err
	}
	fmt.Fprintf(os.Stdout, "single binary built (no release signing or publishing): %s\n", output)
	return nil
}

func web(ctx context.Context, revision, mode string, args ...string) error {
	command := exec.CommandContext(ctx, "bun", args...)
	command.Dir = "web"
	env := sys.EnvVars{}
	env.Add(os.Environ()...)
	env.SetCanonical("GOOS", bib.Goos.String(), "GOARCH", bib.Goarch.Bare(),
		"GOARM", "", "GOARM64", "", "GOAMD64", "", "GO386", "", "GORISCV64", "",
		"CGO_ENABLED", "0", "GOENV", "off", "GOWORK", "off", "GOFLAGS", "-mod="+mode+" -buildvcs=false",
		"GOTOOLCHAIN", "local", "BIFROEST_SINGLE_BUILD_REVISION", revision)
	if mode == "vendor" {
		env.SetCanonical("GOPROXY", "off", "GOSUMDB", "off")
	}
	command.Env = env.Strings()
	command.Stdout, command.Stderr = os.Stdout, os.Stderr
	if err := command.Run(); err != nil {
		return fmt.Errorf("single binary frontend build: %w", err)
	}
	return nil
}

func Web(ctx context.Context, revision, mode string, args ...string) error {
	return web(ctx, revision, mode, args...)
}
