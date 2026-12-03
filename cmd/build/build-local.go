package main

import (
	"context"
	"fmt"
	"os"
	osexec "os/exec"

	"github.com/alecthomas/kingpin/v2"
	"github.com/echocat/slf4g"
)

// Local builds use the normal artifact pipeline, without initializing GitHub,
// resolving release aliases or inferring publication from a version string.
func (this *build) initLocal(ctx context.Context, app *kingpin.Application) {
	this.local = true
	this.repo.owner, this.repo.name = owner(defaultOwner), repoName(defaultRepo)
	this.initLocalCommand(ctx, app, false)
	this.initLocalCommand(ctx, app, true)
}

func (this *build) initLocalCommand(ctx context.Context, app *kingpin.Application, packageOnly bool) {
	var releaseVersion, revision string
	name := "build"
	if packageOnly {
		name = "package"
	}
	cmd := app.Command(name, "Build all available artifacts without publication; package reuses existing binaries.")
	this.attach(cmd)
	cmd.Flag("owner", "Project owner used in local manifests; no GitHub access.").Default(defaultOwner).SetValue(&this.repo.owner)
	cmd.Flag("repo", "Project name used in local manifests; no GitHub access.").Default(defaultRepo).SetValue(&this.repo.name)
	cmd.Flag("version", "Local artifact version; does not query GitHub.").Default("development").StringVar(&releaseVersion)
	cmd.Flag("revision", "Source revision; defaults to the checkout commit.").StringVar(&revision)
	cmd.Action(func(*kingpin.ParseContext) error {
		if len(this.rawStages) == 0 {
			this.rawStages = localBuildStages(packageOnly)
		}
		if this.rawStages.contains(buildStagePublish) {
			return fmt.Errorf("%s never publishes artifacts", name)
		}
		if packageOnly && this.rawStages.contains(buildStageBinary) {
			return fmt.Errorf("package never compiles binaries")
		}
		if !this.rawStages.contains(buildStageBinary) {
			this.binaryMode = binaryUseExisting
		}
		var v version
		if err := v.Set(releaseVersion); err != nil {
			return err
		}
		commit, err := singleBinaryRevision(ctx, revision)
		if err != nil {
			return err
		}
		this.versionP.Store(&v)
		this.commitP.Store(&commit)
		if this.rawStages.contains(buildStageBinary) {
			if err := this.prepareLocalCompilation(ctx, commit); err != nil {
				return err
			}
		}
		return this.runBuild(ctx)
	})
}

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
	if _, err := verifiedGoTool("go-licenses", "github.com/google/go-licenses/v2", goLicensesVersion); err != nil {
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
	if err := runSingleWebCommand(ctx, revision, mode, "install", "--frozen-lockfile", "--ignore-scripts"); err != nil {
		return err
	}
	return runSingleWebCommand(ctx, revision, mode, "run", "build:app")
}
