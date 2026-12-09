package main

import (
	"context"
	"fmt"
	"path/filepath"
	"runtime"

	"github.com/echocat/slf4g"
	"github.com/engity-com/bifroest"
	bib "github.com/engity-com/bifroest/internal/build"
	"github.com/engity-com/bifroest/internal/build/gotool"
	linuxpackage "github.com/engity-com/bifroest/internal/build/linux"
	"github.com/engity-com/bifroest/internal/toolcatalog"
	"github.com/engity-com/bifroest/pkg/sys"
)

func supportsLinuxPackage(p *bib.Platform) bool {
	return p.Os == sys.OsLinux && !p.Testing && linuxpackage.Supported(p.Arch.String(), p.Edition.String())
}

type linuxPackageFormat struct {
	stage  buildStage
	kind   buildArtifactType
	format string
}

var linuxPackageFormats = []linuxPackageFormat{
	{buildStageDEB, buildArtifactTypeDEB, "deb"},
	{buildStageRPM, buildArtifactTypeRPM, "rpm"},
	{buildStageArchLinux, buildArtifactTypeArchLinux, "archlinux"},
	{buildStageAPK, buildArtifactTypeAPK, "apk"},
}

func supportsLinuxPackageFormat(p *bib.Platform, format string) bool {
	return supportsLinuxPackage(p) && linuxpackage.SupportedFormat(format, p.Arch.String(), p.Edition.String())
}

func nativeLinuxPackage(kind buildArtifactType) (linuxPackageFormat, bool) {
	for _, entry := range linuxPackageFormats {
		if entry.kind == kind {
			return entry, true
		}
	}
	return linuxPackageFormat{}, false
}

func linuxPackageExtension(format string) string { return linuxpackage.Extension(format) }

func nativeStage(stage buildStage) (linuxPackageFormat, bool) {
	for _, entry := range linuxPackageFormats {
		if entry.stage == stage {
			return entry, true
		}
	}
	return linuxPackageFormat{}, false
}

func (this *build) createLinuxPackage(ctx context.Context, binary *buildArtifact, format string) (*buildArtifact, error) {
	tool, err := verifiedGoTool("nfpm", "github.com/goreleaser/nfpm/v2", "v"+bifroest.ToolVersion("nfpm"))
	if err != nil {
		if this.local {
			log.WithError(err).Warn("Linux native packaging skipped: pinned nFPM unavailable")
			return nil, nil
		}
		return nil, err
	}
	if runtime.GOOS != "linux" {
		if this.local {
			log.Warn("Linux native packaging skipped: use the Linux packaging host")
			return nil, nil
		}
		return nil, fmt.Errorf("native Linux packages require a Linux packaging host")
	}
	if err := linuxpackage.ValidateELF(binary.filepath, binary.Arch.String(), binary.Edition.String()); err != nil {
		return nil, err
	}
	if binary.thirdPartyLicenseInventory == nil || binary.thirdPartyNoticesFilepath == "" || binary.browserManifest == nil {
		return nil, fmt.Errorf("native Linux package requires verified binary, license, notice and browser inventories")
	}
	var kind buildArtifactType
	for _, entry := range linuxPackageFormats {
		if entry.format == format {
			kind = entry.kind
		}
	}
	if !supportsLinuxPackageFormat(binary.Platform, format) {
		return nil, fmt.Errorf("unsupported Linux package format %s for %s", format, binary.Platform)
	}
	a, err := this.newBuildFileArtifact(ctx, binary.Platform, kind, binary.Platform.FilenamePrefix(this.prefix)+linuxpackage.Extension(format))
	if err != nil {
		return nil, err
	}
	a.thirdPartyLicenseInventory = binary.thirdPartyLicenseInventory
	root, err := filepath.Abs(".")
	if err != nil {
		return nil, err
	}
	goSource, goName := "", goToolchainLicenseFile
	if toolcatalog.SkipVersionChecks() {
		compiler, err := gotool.ReadCompiler(ctx, root)
		if err != nil {
			return nil, err
		}
		goSource, goName, err = compiler.License(root)
		if err != nil {
			return nil, err
		}
	}
	contents, err := (linuxpackage.Payload{Root: root, Binary: binary.filepath,
		Notices: binary.thirdPartyNoticesFilepath, BrowserManifest: browserBuildPath(binary),
		GoLicense: goName, GoLicenseSource: goSource}).Contents()
	if err != nil {
		return nil, err
	}
	if err := linuxpackage.Build(ctx, tool, linuxpackage.Request{
		Format: format, Architecture: binary.Arch.String(), Edition: binary.Edition.String(),
		Version: binary.version.String(), Vendor: binary.vendor, Time: binary.time,
		SourceRoot: root, Output: a.filepath, Contents: contents,
	}); err != nil {
		return nil, err
	}
	log.With("platform", a.Platform).With("file", a.filepath).Info("Linux native package built")
	return a, nil
}
