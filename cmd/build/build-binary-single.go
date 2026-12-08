package main

import (
	"context"
	"os"

	bib "github.com/engity-com/bifroest/internal/build"
	"github.com/engity-com/bifroest/internal/build/licensing"
	"github.com/engity-com/bifroest/internal/build/single"
	"github.com/engity-com/bifroest/pkg/sys"
)

// Keep the historic command as a compatibility adapter. MISE and the browser
// helpers use cmd/build-single directly and never compile this release tree.
type singleBinaryOptions struct {
	os, arch, arm, edition, version, revision, vendor, output string
	skipWebInstall                                            bool
}

func (o singleBinaryOptions) shared() single.Options {
	return single.Options{OS: o.os, Arch: o.arch, ARM: o.arm, Edition: o.edition, Version: o.version,
		Revision: o.revision, Vendor: o.vendor, Output: o.output, SkipWebInstall: o.skipWebInstall}
}
func (this *build) runSingleBinary(ctx context.Context, o singleBinaryOptions) error {
	return single.Run(ctx, o.shared())
}
func singleBinaryPlatform(o singleBinaryOptions, os sys.Os, arch sys.Arch) (bib.Platform, error) {
	return single.Platform(o.shared(), os, arch)
}
func singleBinaryModuleMode(flags string) (string, error) { return single.ModuleMode(flags) }
func singleBinaryRevision(ctx context.Context, revision string) (string, error) {
	return single.Revision(ctx, revision)
}
func runSingleWebCommand(ctx context.Context, revision, mode string, args ...string) error {
	return single.Web(ctx, revision, mode, args...)
}
func appendSingleBinaryLicenses(filename string) error {
	f, err := os.OpenFile(filename, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	if err := licensing.AppendLocal(f, "."); err != nil {
		return err
	}
	return f.Close()
}
