package main

import (
	"bytes"
	"context"
	"fmt"
	"os"
	osexec "os/exec"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/alecthomas/kingpin/v2"
	"github.com/anmitsu/go-shlex"
	"github.com/echocat/slf4g"

	bib "github.com/engity-com/bifroest/internal/build"
	"github.com/engity-com/bifroest/internal/build/binary"
	"github.com/engity-com/bifroest/pkg/sys"
)

type singleBinaryOptions struct {
	os, arch, arm, edition, version, revision, vendor, output string
	skipWebInstall                                            bool
}

func initSingleBinary(ctx context.Context, app *kingpin.Application, b *build) {
	options := singleBinaryOptions{
		os: bib.Goos.String(), arch: bib.Goarch.Bare(),
		edition: "generic", version: "development", vendor: "unknown",
	}
	cmd := app.Command("build-binary-single", "Build one complete unsigned binary, without GitHub or release operations.")
	cmd.Flag("os", "One target GOOS; defaults to the build host.").Default(bib.Goos.String()).StringVar(&options.os)
	cmd.Flag("arch", "One target GOARCH; defaults to the build host.").Default(bib.Goarch.Bare()).StringVar(&options.arch)
	cmd.Flag("arm", "GOARM variant for GOARCH=arm: 6 or 7 (default 7).").StringVar(&options.arm)
	cmd.Flag("edition", "One edition, never an edition matrix.").Default("generic").EnumVar(&options.edition, "generic", "extended")
	cmd.Flag("version", "Local version metadata; never queries GitHub.").Default("development").StringVar(&options.version)
	cmd.Flag("revision", "Source commit (40 lowercase hex digits); required outside a Git checkout.").StringVar(&options.revision)
	cmd.Flag("vendor", "Vendor metadata.").Default("unknown").StringVar(&options.vendor)
	cmd.Flag("output", "Output binary path (default var/dist/bifroest[.exe]).").StringVar(&options.output)
	cmd.Flag("skip-web-install", "Use dependencies already supplied in web/node_modules (e.g. by Nix).").BoolVar(&options.skipWebInstall)
	cmd.Action(func(*kingpin.ParseContext) error {
		return b.runSingleBinary(ctx, options)
	})
}

func singleBinaryPlatform(options singleBinaryOptions, hostOS sys.Os, hostArch sys.Arch) (bib.Platform, error) {
	var p bib.Platform
	if err := p.Os.Set(options.os); err != nil {
		return p, err
	}
	arch := options.arch
	if arch == "arm" {
		switch options.arm {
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
			return p, fmt.Errorf("unsupported GOARM %q: use 6 or 7", options.arm)
		}
	}
	if err := p.Arch.Set(arch); err != nil {
		return p, err
	}
	if err := p.Edition.Set(options.edition); err != nil {
		return p, err
	}
	if err := p.AssertBinarySupported(hostOS, hostArch); err != nil {
		return p, err
	}
	return p, nil
}

func singleBinaryModuleMode(flags string) (string, error) {
	args, err := shlex.Split(flags, true)
	if err != nil {
		return "", fmt.Errorf("invalid GOFLAGS: %w", err)
	}
	mode := "readonly"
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
	return mode, nil
}

var singleRevisionPattern = regexp.MustCompile(`^[0-9a-f]{40}$`)

func singleBinaryRevision(ctx context.Context, revision string) (string, error) {
	if revision == "" {
		raw, err := osexec.CommandContext(ctx, "git", "rev-parse", "HEAD").Output()
		if err != nil {
			return "", fmt.Errorf("provide --revision when building without a Git checkout: %w", err)
		}
		revision = strings.TrimSpace(string(raw))
	}
	if !singleRevisionPattern.MatchString(revision) {
		return "", fmt.Errorf("invalid source revision %q: expected 40 lowercase hex digits", revision)
	}
	return revision, nil
}

func (this *build) runSingleBinary(ctx context.Context, options singleBinaryOptions) error {
	// Resolve and validate exactly one platform before installing/building assets.
	platform, err := singleBinaryPlatform(options, this.assumedBuildOs(), this.assumedBuildArch())
	if err != nil {
		return err
	}
	var version version
	if err := version.Set(options.version); err != nil {
		return err
	}
	revision, err := singleBinaryRevision(ctx, options.revision)
	if err != nil {
		return err
	}
	moduleMode, err := singleBinaryModuleMode(os.Getenv("GOFLAGS"))
	if err != nil {
		return err
	}
	buildTime, err := this.resolveTime()
	if err != nil {
		return err
	}
	output := options.output
	if output == "" {
		output = filepath.Join("var", "dist", platform.Os.AppendExtToFilename("bifroest"))
	}
	output, err = filepath.Abs(output)
	if err != nil {
		return err
	}

	// No release initializer, version lookup, stage selector or signing method
	// is reachable from this path, even when release/CI secrets are present.
	if !options.skipWebInstall {
		if err := runSingleWebCommand(ctx, revision, moduleMode, "install", "--frozen-lockfile", "--ignore-scripts"); err != nil {
			return err
		}
	}
	if err := runSingleWebCommand(ctx, revision, moduleMode, "run", "build:app"); err != nil {
		return err
	}
	manifest, browserRaw, err := readBrowserBuildWithCleanliness(os.DirFS("."), revision, false)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(output), 0755); err != nil {
		return err
	}
	temporary, err := os.MkdirTemp(filepath.Dir(output), ".bifroest-single-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(temporary) }()
	target := filepath.Join(temporary, filepath.Base(output))
	bc := &buildContext{this, version, buildTime, options.vendor, revision}
	artifact := &buildArtifact{
		Platform: &platform, buildContext: bc, t: buildArtifactTypeBinary,
		filepath: target, browserManifest: manifest, browserManifestRaw: browserRaw,
	}
	req := binary.BuildRequest{
		Platform: platform, Time: buildTime, Version: version.String(),
		Vendor: options.vendor, Revision: revision, TargetFile: target, ModuleMode: moduleMode,
	}
	if err := binary.Build(ctx, req); err != nil {
		return err
	}
	_, currentBrowserRaw, err := readBrowserBuildWithCleanliness(os.DirFS("."), revision, false)
	if err != nil {
		return err
	}
	if !bytes.Equal(browserRaw, currentBrowserRaw) {
		return fmt.Errorf("browser inputs changed during binary compilation")
	}
	if platform.Os == sys.OsWindows {
		if err := this.binary.addWindowsResources(artifact); err != nil {
			return err
		}
	}
	notice := target + ".third-party-notices.txt"
	if err := this.binary.createThirdPartyNotices(ctx, req, artifact, notice); err != nil {
		return err
	}
	if err := appendSingleBinaryLicenses(notice); err != nil {
		return err
	}
	if err := replaceFileAtomically(notice, output+".third-party-notices.txt"); err != nil {
		return err
	}
	if err := replaceFileAtomically(target, output); err != nil {
		return err
	}
	log.With("platform", platform).With("file", output).Info("single binary built (no release signing or publishing)")
	return nil
}

func runSingleWebCommand(ctx context.Context, revision, moduleMode string, args ...string) error {
	command := osexec.CommandContext(ctx, "bun", args...)
	command.Dir = "web"
	environment := sys.EnvVars{}
	environment.Add(os.Environ()...)
	environment.SetCanonical(
		"CGO_ENABLED", "0", "GOENV", "off", "GOWORK", "off", "GOFLAGS", "-mod="+moduleMode,
		"BIFROEST_SINGLE_BUILD_REVISION", revision,
	)
	command.Env = environment.Strings()
	command.Stdout, command.Stderr = os.Stdout, os.Stderr
	if err := command.Run(); err != nil {
		return fmt.Errorf("single binary frontend build: %w", err)
	}
	return nil
}

// Make the adjacent notice self-contained, rather than shipping an archive or
// making the installed binary's legal texts depend on the source checkout.
func appendSingleBinaryLicenses(notice string) (resultErr error) {
	licenses, err := releaseLicenseFiles(".")
	if err != nil {
		return err
	}
	target, err := os.OpenFile(notice, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	defer func() {
		if err := target.Close(); resultErr == nil {
			resultErr = err
		}
	}()
	for _, license := range licenses {
		raw, err := os.ReadFile(license.source)
		if err != nil {
			return err
		}
		if _, err := fmt.Fprintf(target, "\n================================================================================\n%s\n\n%s\n", license.name, raw); err != nil {
			return err
		}
	}
	return nil
}
