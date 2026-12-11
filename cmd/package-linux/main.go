// package-linux stages an RPM payload using the release packager's file policy.
// It neither compiles the product nor imports the release command tree.
package main

import (
	"context"
	"debug/buildinfo"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/engity-com/bifroest/internal/build/browser"
	"github.com/engity-com/bifroest/internal/build/gotool"
	linuxpackage "github.com/engity-com/bifroest/internal/build/linux"
	"github.com/engity-com/bifroest/internal/sourcebundle"
	"github.com/engity-com/bifroest/internal/toolcatalog"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return
		}
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(args []string) error {
	flags := flag.NewFlagSet("package-linux", flag.ContinueOnError)
	root := flags.String("root", ".", "Extracted source bundle.")
	binary := flags.String("binary", "", "Newly compiled executable.")
	architecture := flags.String("arch", "", "Go architecture.")
	edition := flags.String("edition", "", "generic or extended.")
	pamFamily := flags.String("pam-family", "redhat", "Native RPM PAM policy: redhat or suse.")
	output := flags.String("output", "", "Fresh payload directory.")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 || *binary == "" || *output == "" || !linuxpackage.SupportedNativeRPM(*architecture, *edition) {
		return fmt.Errorf("binary, arch, edition and output are required")
	}
	profile, err := linuxpackage.RPMPAMProfileContent(*pamFamily, *root)
	if err != nil {
		return err
	}
	snapshot, err := sourcebundle.Read(os.DirFS(*root))
	if err != nil {
		return err
	}
	if snapshot.Dirty {
		return fmt.Errorf("COPR packaging requires a clean release source bundle")
	}
	tools, err := toolcatalog.Read(*root)
	if err != nil {
		return err
	}
	if err := linuxpackage.ValidateNativeELF(*binary, *architecture, *edition); err != nil {
		return err
	}
	info, err := buildinfo.ReadFile(*binary)
	if err != nil {
		return err
	}
	if info.Path != "github.com/engity-com/bifroest/cmd/bifroest" || !toolcatalog.SkipVersionChecks() && info.GoVersion != "go"+tools["go"] {
		return fmt.Errorf("executable is not Bifroest built with the pinned Go toolchain")
	}
	// -trimpath deliberately omits -ldflags from Go's build settings.
	// Check the linked values themselves, not the compiler's argument history.
	if err := verifyNativeMetadata(context.Background(), *binary, map[string]string{
		"Version": snapshot.Version, "Revision": snapshot.Revision, "Edition": *edition,
		"Platform": "linux/" + *architecture, "Go": strings.TrimPrefix(info.GoVersion, "go"),
	}); err != nil {
		return err
	}
	browserManifest, _, err := browser.ReadVerified(os.DirFS(*root), snapshot.Revision, true)
	if err != nil {
		return err
	}
	if browserManifest.Go != info.GoVersion {
		return fmt.Errorf("native binary and browser Go compiler inventories disagree")
	}
	compiler, err := gotool.ReadCompiler(context.Background(), *root)
	if err != nil {
		return err
	}
	if compiler.Version != info.GoVersion {
		return fmt.Errorf("staged binary and selected compiler disagree")
	}
	goLicenseSource, goLicense, err := compiler.License(*root)
	if err != nil {
		return err
	}
	contents, err := (linuxpackage.Payload{Root: *root, Binary: *binary,
		Notices:         *binary + ".third-party-notices.txt",
		BrowserManifest: filepath.Join(*root, "pkg/webui/assets/browser-build.json"),
		GoLicense:       goLicense, GoLicenseSource: goLicenseSource}).Contents()
	if err != nil {
		return err
	}
	if *edition == "extended" {
		contents = append(contents, profile)
	}
	return linuxpackage.StageRPM(contents, *output, time.Unix(snapshot.SourceDateEpoch, 0).UTC())
}
