package main

import (
	"context"
	"os"
	osexec "os/exec"

	"github.com/echocat/slf4g"
	"github.com/engity-com/bifroest/internal/build/licensing"
)

// Local builds use the normal artifact pipeline, without initializing GitHub,
// resolving release aliases or inferring publication from a version string.

func localBuildStages(packageOnly bool) buildStages {
	return allBuildStageVariants.filter(func(stage buildStage) bool {
		return stage != buildStagePublish && (!packageOnly || stage != buildStageBinary)
	})
}

func (this *build) prepareLocalCompilation(ctx context.Context, revision string) error {
	if _, err := osexec.LookPath("go"); err != nil {
		log.With("stage", buildStageBinary).Warn("compilation skipped: Go unavailable; attempting existing binaries instead")
		this.binaryMode = binaryUseExisting
		return nil
	}
	if _, err := licensing.VerifyGoLicenses(ctx); err != nil {
		log.With("stage", buildStageBinary).WithError(err).Warn("compilation skipped: pinned licensing tool unavailable; attempting existing binaries instead")
		this.binaryMode = binaryUseExisting
		return nil
	}
	if _, err := osexec.LookPath("bun"); err != nil {
		if _, _, err := readBrowserBuild(os.DirFS("."), revision); err != nil {
			log.With("stage", buildStageBinary).Warn("compilation skipped: Bun and matching browser assets unavailable; attempting existing binaries instead")
			this.binaryMode = binaryUseExisting
		} else {
			log.With("stage", buildStageBinary).Warn("frontend build skipped: Bun unavailable; reusing verified browser assets")
		}
		return nil
	}
	mode, err := singleBinaryModuleMode(os.Getenv("GOFLAGS"))
	if err != nil {
		return err
	}
	if err := runSingleWebCommand(ctx, revision, mode, "--no-install", "scripts/install.ts"); err != nil {
		return err
	}
	return runSingleWebCommand(ctx, revision, mode, "run", "build:app")
}
