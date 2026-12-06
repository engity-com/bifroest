package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"iter"
	gos "os"
	osexec "os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/alecthomas/kingpin/v2"
	"github.com/echocat/slf4g"

	bib "github.com/engity-com/bifroest/internal/build"
	buildbinary "github.com/engity-com/bifroest/internal/build/binary"
	"github.com/engity-com/bifroest/internal/build/signing"
	"github.com/engity-com/bifroest/pkg/common"
	"github.com/engity-com/bifroest/pkg/sys"
)

func newBuild(b *base) *build {
	result := &build{
		base: b,

		vendor:    "unknown",
		dest:      "var/dist",
		prefix:    "bifroest",
		rawStages: nil,
		oses:      sys.AllOsVariants(),
		archs:     sys.AllArchVariants(),
		editions:  sys.AllEditionVariants(),
		testing:   false,

		wslBuildDistribution: "",
	}
	result.binary = newBuildBinary(result)
	result.archive = newBuildArchive(result)
	result.msi = newBuildMSI(result)
	result.pkg = newBuildPKG(result)
	result.image = newBuildImage(result)
	result.chart = newBuildChart(result)
	result.sbom = newBuildSbom(result)
	result.releaseManifest = newBuildReleaseManifest(result)
	result.digest = newBuildDigest(result)
	return result
}

type build struct {
	*base
	binary          *buildBinary
	archive         *buildArchive
	msi             *buildMSI
	pkg             *buildPKG
	image           *buildImage
	chart           *buildChart
	sbom            *buildSbom
	releaseManifest *buildReleaseManifest
	digest          *buildDigest

	vendor               string
	dest                 string
	prefix               string
	rawStages            buildStages
	oses                 sys.Oses
	archs                sys.Archs
	editions             sys.Editions
	testing              bool
	wslBuildDistribution string
	binaryMode           binaryBuildMode
	preparePackages      bool
	local                bool

	timeP         atomic.Pointer[time.Time]
	buildContextP atomic.Pointer[buildContext]
	stagesP       atomic.Pointer[buildStages]
}

type binaryBuildMode uint8

const (
	binaryBuildAndPackage binaryBuildMode = iota
	binaryBuildOnly
	binaryUseExisting
)

func (this *build) attach(cmd *kingpin.CmdClause) {
	cmd.Flag("vendor", "").
		Envar("BIFROEST_VENDOR").
		PlaceHolder("<name>").
		StringVar(&this.vendor)
	cmd.Flag("dest", "").
		Default(this.dest).
		PlaceHolder("<path>").
		StringVar(&this.dest)
	cmd.Flag("prefix", "").
		PlaceHolder("<prefix>").
		Default(this.prefix).
		StringVar(&this.prefix)
	cmd.Flag("stages", "").
		PlaceHolder("<" + strings.Join(allBuildStageVariants.Strings(), "|") + ">[,...]").
		SetValue(&this.rawStages)
	cmd.Flag("os", "").
		PlaceHolder("<" + strings.Join(sys.AllOsVariants().Strings(), "|") + ">[,...]").
		Default(this.oses.String()).
		SetValue(&this.oses)
	cmd.Flag("arch", "").
		PlaceHolder("<" + strings.Join(sys.AllArchVariants().Strings(), "|") + ">[,...]").
		Default(this.archs.String()).
		SetValue(&this.archs)
	cmd.Flag("edition", "").
		PlaceHolder("<" + strings.Join(sys.AllEditionVariants().Strings(), "|") + ">[,...]").
		Default(this.editions.String()).
		SetValue(&this.editions)
	cmd.Flag("testing", "").
		BoolVar(&this.testing)
	cmd.Flag("wslBuildDistribution", "").
		PlaceHolder("<distroName>").
		Default(this.wslBuildDistribution).
		StringVar(&this.wslBuildDistribution)

	this.binary.attach(cmd)
	this.archive.attach(cmd)
	this.msi.attach(cmd)
	this.pkg.attach(cmd)
	this.image.attach(cmd)
	this.sbom.attach(cmd)
	this.digest.attach(cmd)
}

func (this *build) init(ctx context.Context, app *kingpin.Application) {
	attach := this.attach
	attach(app.Command("evaluate-environment", "").
		Action(func(*kingpin.ParseContext) error {
			return this.evaluateEnvironment(ctx)
		}))

	attach(app.Command("build-binary", "").
		Action(func(*kingpin.ParseContext) error {
			if len(this.rawStages) > 0 {
				return errors.New("build-binary does not accept --stages")
			}
			this.binaryMode = binaryBuildOnly
			this.rawStages = this.binaryBuildStages()
			return this.runBuild(ctx)
		}))

	attach(app.Command("package-binaries", "").
		Action(func(*kingpin.ParseContext) error {
			this.binaryMode = binaryUseExisting
			return this.runBuild(ctx)
		}))

	attach(app.Command("prepare-packages", "Package existing binaries without publishing").
		Action(func(*kingpin.ParseContext) error {
			this.binaryMode = binaryUseExisting
			this.preparePackages = true
			return this.runBuild(ctx)
		}))

	attach(app.Command("publish-packages", "Verify and publish previously prepared packages without rebuilding").
		Action(func(*kingpin.ParseContext) error {
			return this.publishPreparedPackages(ctx)
		}))
}

func (this *build) runBuild(ctx context.Context) (rErr error) {
	if this.packageSigning() {
		if err := signing.ValidateCI(); err != nil {
			return err
		}
	}
	this.binary.clearSecretsFromEnvironment()
	as, err := this.buildAll(ctx, this.testing)
	if err != nil {
		return err
	}
	defer common.KeepCloseError(&rErr, as)
	return nil
}

func (this *build) allPlatforms(forTesting bool) iter.Seq[*bib.Platform] {
	if this.binaryMode == binaryUseExisting || this.local {
		return this.distributablePlatforms(forTesting)
	}
	return this.platforms(forTesting, this.assumedBuildOs(), this.assumedBuildArch())
}

func (this *build) distributablePlatforms(forTesting bool) iter.Seq[*bib.Platform] {
	return func(yield func(*bib.Platform) bool) {
		hosts := []struct {
			os   sys.Os
			arch sys.Arch
		}{
			{sys.OsLinux, sys.ArchAmd64},
			{sys.OsDarwin, sys.ArchAmd64},
			{sys.OsDarwin, sys.ArchArm64},
		}
		seen := make(map[string]struct{})
		for _, host := range hosts {
			for platform := range this.platforms(forTesting, host.os, host.arch) {
				key := platform.String()
				if _, exists := seen[key]; exists {
					continue
				}
				seen[key] = struct{}{}
				if !yield(platform) {
					return
				}
			}
		}
	}
}

func (this *build) platforms(forTesting bool, assumedOs sys.Os, assumedArch sys.Arch) iter.Seq[*bib.Platform] {
	return func(yield func(*bib.Platform) bool) {
		var platforms []*bib.Platform
		for p := range bib.AllBinaryPlatforms(forTesting, assumedOs, assumedArch) {
			if slices.Contains(this.oses, p.Os) &&
				slices.Contains(this.archs, p.Arch) && slices.Contains(this.editions, p.Edition) {
				platforms = append(platforms, p)
			}
		}
		slices.SortFunc(platforms, func(a, b *bib.Platform) int {
			return strings.Compare(a.FilenamePrefix(this.prefix), b.FilenamePrefix(this.prefix))
		})
		for _, platform := range platforms {
			if !yield(platform) {
				return
			}
		}
	}
}

func (this *build) evaluateEnvironment(ctx context.Context) error {
	commit, err := this.commit(ctx)
	if err != nil {
		return err
	}
	ref, err := this.ref(ctx)
	if err != nil {
		return err
	}
	ver, err := this.version(ctx)
	if err != nil {
		return err
	}
	pr := this.pr()
	stages, err := this.stages(ctx)
	if err != nil {
		return err
	}

	log.With("commit", commit).
		With("version", ver).
		With("ref", ref).
		With("pr", pr).
		With("stages", stages).
		Info()
	prStr := strconv.FormatUint(uint64(pr), 10)
	matrices, err := this.buildMatrices()
	if err != nil {
		return err
	}
	packageSign, err := signing.CIRequest()
	if err != nil {
		return err
	}

	if fn := this.optionsOutputFilename; fn != "" {
		f, err := gos.OpenFile(fn, gos.O_CREATE|gos.O_APPEND|gos.O_WRONLY, 0644)
		if err != nil {
			return err
		}
		defer common.IgnoreCloseError(f)

		if _, err = fmt.Fprint(f, ""+
			"commit="+commit+"\n"+
			"version="+ver.String()+"\n"+
			"ref="+ref+"\n"+
			"pr="+prStr+"\n"+
			"package-sign="+strconv.FormatBool(packageSign)+"\n",
		); err != nil {
			return err
		}

		for _, stage := range allBuildStageVariants {
			if _, err = fmt.Fprintf(f, "stage-%v=%v\n", stage, stages.contains(stage)); err != nil {
				return err
			}
		}
		for _, matrix := range []struct {
			name  string
			value any
		}{
			{"test-host-matrix", matrices.TestHost},
			{"test-container-matrix", matrices.TestContainer},
			{"binary-host-matrix", matrices.Host},
			{"binary-container-matrix", matrices.Container},
		} {
			raw, err := json.Marshal(matrix.value)
			if err != nil {
				return err
			}
			if _, err := fmt.Fprintf(f, "%s=%s\n", matrix.name, raw); err != nil {
				return err
			}
		}

		log.With("file", fn).
			Info("options output created")
	}

	if fn := this.summaryOutputFilename; fn != "" {
		f, err := gos.OpenFile(fn, gos.O_CREATE|gos.O_APPEND|gos.O_WRONLY, 0644)
		if err != nil {
			return err
		}
		defer common.IgnoreCloseError(f)

		baseUrl := "https://" + this.repo.fullName()

		if _, err = fmt.Fprint(f, "## Build environment\n"+
			"| Name | Value |\n"+
			"| ---- | ----- |\n"+
			"| Commit | [`"+commit+"`]("+baseUrl+"/commit/"+commit+") |\n"+
			"| Version | `"+ver.String()+"` |\n"+
			"| Ref | [`"+ref+"`]("+baseUrl+"/tree/"+ref+") |\n"+
			"| PR | [`"+prStr+"`]("+baseUrl+"/pull/"+prStr+") |\n"+
			"\n",
			"## Available stages\n"+
				"| Name | Enabled |\n"+
				"| ---- | ------- |\n",
		); err != nil {
			return err
		}

		for _, stage := range allBuildStageVariants {
			if _, err = fmt.Fprintf(f, "| `%v` | `%v` |\n", stage, stages.contains(stage)); err != nil {
				return err
			}
		}

		log.With("file", fn).
			Info("summary output created")
	}

	return nil
}

func (this *build) buildAll(ctx context.Context, forTesting bool) (_ buildArtifacts, _ error) {
	stages, err := this.stages(ctx)
	if err != nil {
		return nil, err
	}

	success := false
	var artifacts buildArtifacts
	defer func() { common.IgnoreCloseErrorIfFalse(&success, artifacts) }()

	platformCount := 0
	for a := range this.allPlatforms(forTesting) {
		platformCount++
		vs, err := this.buildSingle(ctx, a)
		if err != nil {
			return nil, err
		}
		artifacts = append(artifacts, vs...)
	}
	if platformCount == 0 && this.binaryMode != binaryBuildAndPackage {
		return nil, errors.New("no binary platforms match the selected OS, architecture and edition")
	}

	if this.binaryMode == binaryUseExisting && stages.contains(buildStageArchive) {
		updated, err := this.archive.createAll(ctx, artifacts)
		if err != nil {
			return nil, err
		}
		artifacts = updated
	}

	if stages.contains(buildStageChart) {
		chart, err := this.chart.create(ctx, forTesting)
		if err != nil {
			return nil, err
		}
		if chart != nil {
			artifacts = append(artifacts, chart)
		}
	}

	if stages.contains(buildStageSbom) {
		updated, err := this.sbom.create(ctx, artifacts)
		if err != nil {
			return nil, err
		}
		artifacts = updated
	}

	if stages.contains(buildStageImage) {
		updated, err := this.image.merge(ctx, artifacts)
		if err != nil {
			return nil, err
		}
		artifacts = updated
	}

	if stages.contains(buildStageDigest) {
		updated, err := this.releaseManifest.create(ctx, artifacts, stages.contains(buildStagePublish))
		if err != nil {
			return nil, err
		}
		artifacts = updated
	}

	if stages.contains(buildStageDigest) {
		updated, err := this.digest.create(ctx, artifacts)
		if err != nil {
			return nil, err
		}
		artifacts = updated
	}

	if this.preparePackages {
		if err := this.savePreparedPackages(ctx, artifacts); err != nil {
			return nil, err
		}
	} else if stages.contains(buildStagePublish) {
		if err := this.publish(ctx, artifacts); err != nil {
			return nil, err
		}
	}

	success = true
	return artifacts, nil
}

func (this *build) buildSingle(ctx context.Context, p *bib.Platform) (_ buildArtifacts, _ error) {
	fail := func(err error) ([]*buildArtifact, error) {
		return nil, fmt.Errorf("cannot build %v: %w", *p, err)
	}

	stages, err := this.stages(ctx)
	if err != nil {
		return nil, err
	}

	l := log.With("platform", p)
	if this.local && this.binaryMode != binaryUseExisting {
		if !p.IsBinarySupported(this.assumedBuildOs(), this.assumedBuildArch()) {
			l.With("stage", buildStageBinary).Warn("binary skipped: target requires a different build host")
			return nil, nil
		}
		env := (buildbinary.BuildRequest{Platform: *p, AssumedBuildOs: this.assumedBuildOs(), AssumedBuildArch: this.assumedBuildArch()}).Environment()
		if env["CGO_ENABLED"] == "1" {
			compiler := env["CC"]
			if compiler == "" {
				compiler = "gcc"
			}
			if _, err := osexec.LookPath(strings.Fields(compiler)[0]); err != nil {
				l.With("stage", buildStageBinary).With("compiler", compiler).Warn("binary skipped: required C compiler unavailable")
				return nil, nil
			}
		}
	}

	success := false
	var artifacts buildArtifacts
	defer func() { common.IgnoreCloseErrorIfFalse(&success, artifacts) }()

	var ba *buildArtifact
	var notice *buildArtifact
	if this.binaryMode == binaryUseExisting {
		if this.local {
			bc, err := this.getBuildContext(ctx)
			if err != nil {
				return fail(err)
			}
			metadata := bc.filepath(p.FilenamePrefix(this.prefix) + ".binary-build.json")
			if _, err := gos.Stat(metadata); gos.IsNotExist(err) {
				l.With("stage", buildStageBinary).With("file", metadata).Warn("packaging skipped: no existing binary build metadata")
				return nil, nil
			}
		}
		ba, notice, err = this.binary.load(ctx, p)
		if err != nil {
			return fail(err)
		}
		artifacts = append(artifacts, ba, notice)
	} else if stages.contains(buildStageBinary) && p.IsBinarySupported(this.assumedBuildOs(), this.assumedBuildArch()) {
		ba, notice, err = this.binary.compile(ctx, p)
		if err != nil {
			return fail(err)
		}
		artifacts = append(artifacts, ba, notice)
	} else {
		l.With("stage", buildStageBinary).Info("build binary skipped")
	}

	// Both native platforms sign here, after compilation and before any package
	// consumes the executable. Metadata records the final signed binary bytes.
	signExisting := this.binary.sign && !this.reuseCIPackages()
	resignedDarwin := false
	if ba != nil && p.Os == sys.OsDarwin && !this.reuseCIPackages() &&
		(this.binaryMode != binaryUseExisting || signExisting && runtime.GOOS == "darwin") {
		if err := this.binary.prepareDarwinBinary(ctx, ba); err != nil {
			return fail(err)
		}
		resignedDarwin = signExisting
	} else if ba != nil && p.Os == sys.OsDarwin && signExisting {
		l.Warn("Darwin signing skipped: requires a native macOS host")
	}
	if ba != nil && p.Os == sys.OsWindows && !this.reuseCIPackages() {
		if this.binary.sign {
			if err := validateWindowsPE(ba); err != nil {
				return fail(err)
			}
		}
		if err := this.binary.signWindowsFile(ctx, ba.filepath); err != nil {
			return fail(err)
		}
	}
	if ba != nil && (this.binaryMode != binaryUseExisting || (signExisting && p.Os == sys.OsWindows) || resignedDarwin) {
		if err := this.binary.save(ba, notice); err != nil {
			return fail(err)
		}
	}
	if ba != nil && stages.contains(buildStageMSI) && supportsMSI(p) {
		installer, err := this.msi.create(ctx, ba)
		if err != nil {
			return fail(err)
		}
		if installer != nil {
			artifacts = append(artifacts, installer)
		}
	} else {
		if this.local && stages.contains(buildStageMSI) && ba != nil {
			l.With("stage", buildStageMSI).Warn("MSI packaging skipped: target has no native MSI package")
		} else {
			l.With("stage", buildStageMSI).Info("build MSI skipped")
		}
	}

	// Like MSI, construct/sign the native PKG before archives and inventories.
	if ba != nil && stages.contains(buildStagePKG) && supportsPKG(p) {
		installer, err := this.pkg.create(ctx, ba)
		if err != nil {
			return fail(err)
		}
		if installer != nil {
			artifacts = append(artifacts, installer)
		}
	}

	if ba != nil && stages.contains(buildStageArchive) {
		// Packaging existing binaries defers compression to the bounded batch
		// after loading binaries and creating images. Compilation stays serial.
		if this.binaryMode != binaryUseExisting {
			aa, err := this.archive.create(ctx, ba)
			if err != nil {
				return fail(err)
			}
			artifacts = append(artifacts, aa)
		}
	} else {
		l.With("stage", buildStageArchive).Info("build archive skipped")
	}
	if ba != nil && stages.contains(buildStageImage) && ba.IsImageSupported() {
		aas, err := this.image.create(ctx, ba)
		if err != nil {
			return fail(err)
		}
		artifacts = append(artifacts, aas...)
	} else {
		if this.local && stages.contains(buildStageImage) && ba != nil {
			l.With("stage", buildStageImage).Warn("image build skipped: target has no supported OCI base image")
		} else {
			l.With("stage", buildStageImage).Info("build image skipped")
		}
	}

	success = true
	return artifacts, nil
}

func (this *build) publish(ctx context.Context, as buildArtifacts) error {
	fail := func(err error) error {
		return fmt.Errorf("cannot publish: %w", err)
	}

	release, err := this.repo.releases.findCurrent(ctx)
	if err != nil {
		return fail(err)
	}

	if release == nil {
		return fail(errors.New("GitHub release for current ref does not exist"))
	}
	ver, err := this.version(ctx)
	if err != nil {
		return fail(err)
	}
	if release.GetDraft() || ver.semver != nil && release.GetPrerelease() != (ver.semver.Prerelease() != "") {
		return fail(fmt.Errorf("GitHub release for %s has incorrect draft or prerelease status", ver))
	}

	if err := this.image.publish(ctx, as); err != nil {
		return fail(err)
	}

	l := log.With("release", release)

	start := time.Now()
	l.Debug("publish release...")

	for a := range as.filter(func(candidate *buildArtifact) bool {
		return candidate.t.canBePublished()
	}) {
		if _, err := release.uploadAsset(ctx, a.name(), a.mediaType(), "", a.filepath); err != nil {
			return fail(err)
		}
	}

	ll := l.With("duration", time.Since(start).Truncate(time.Millisecond))
	if l.IsDebugEnabled() {
		ll.Info("publish release...DONE!")
	} else {
		ll.Info("release published")
	}

	return nil
}

func (this *build) time() time.Time {
	result, err := this.resolveTime()
	common.Must(err)
	return result
}

func (this *build) resolveTime() (time.Time, error) {
	for {
		if v := this.timeP.Load(); v != nil {
			return *v, nil
		}
		v := time.Now()
		if raw := gos.Getenv("SOURCE_DATE_EPOCH"); raw != "" {
			seconds, err := strconv.ParseInt(raw, 10, 64)
			if err != nil || seconds < 0 {
				return time.Time{}, fmt.Errorf("invalid SOURCE_DATE_EPOCH %q", raw)
			}
			v = time.Unix(seconds, 0).UTC()
		}
		if this.timeP.CompareAndSwap(nil, &v) {
			return v, nil
		}
		runtime.Gosched()
	}
}

func (this *build) getBuildContext(ctx context.Context) (*buildContext, error) {
	for {
		if v := this.buildContextP.Load(); v != nil {
			return v, nil
		}
		versions, err := this.version(ctx)
		if err != nil {
			return nil, err
		}
		revision, err := this.commit(ctx)
		if err != nil {
			return nil, err
		}

		buildTime, err := this.resolveTime()
		if err != nil {
			return nil, err
		}
		v := &buildContext{
			this,
			versions,
			buildTime,
			this.vendor,
			revision,
		}
		if this.buildContextP.CompareAndSwap(nil, v) {
			return v, nil
		}
		runtime.Gosched()
	}
}

func (this *build) newBuildFileArtifact(ctx context.Context, p *bib.Platform, t buildArtifactType, fn string) (*buildArtifact, error) {
	success := false
	result, err := this.newBuildArtifact(ctx, p, t)
	if err != nil {
		return nil, err
	}
	defer common.IgnoreCloseErrorIfFalse(&success, result)

	result.filepath = result.buildContext.filepath(fn)

	success = true
	return result, nil
}

func (this *build) newBuildArtifact(ctx context.Context, p *bib.Platform, t buildArtifactType) (*buildArtifact, error) {
	bc, err := this.getBuildContext(ctx)
	if err != nil {
		return nil, err
	}

	return &buildArtifact{
		Platform:     p,
		buildContext: bc,
		t:            t,
	}, nil
}

func (this *build) assumedBuildOs() sys.Os {
	if bib.Goos == sys.OsWindows && this.wslBuildDistribution != "" {
		return sys.OsLinux
	}
	return bib.Goos
}

func (this *build) assumedBuildArch() sys.Arch {
	return bib.Goarch
}

func (this *build) stages(ctx context.Context) (buildStages, error) {
	for {
		v := this.stagesP.Load()
		if v != nil {
			return *v, nil
		}
		nv, err := this.resolveStages(ctx)
		if err != nil {
			return nil, err
		}
		if this.stagesP.CompareAndSwap(nil, &nv) {
			return nv, nil
		}
		runtime.Gosched()
	}
}

func (this *build) resolveStages(ctx context.Context) (buildStages, error) {
	if v := this.rawStages; len(v) > 0 {
		return v, nil
	}
	defaultStages := allBuildStageVariants.filter(func(stage buildStage) bool {
		if stage == buildStagePKG {
			return this.pkg.enabled || this.packageSigning()
		}
		return stage != buildStageMSI || this.msi.enabled || this.packageSigning()
	})

	ver, err := this.version(ctx)
	if err != nil {
		return nil, err
	}

	// Assume release...
	if ver.semver != nil {
		log.With("version", ver).
			Infof("as this is a release version; stage %v was implicitly enabled", buildStagePublish)
		return defaultStages, nil
	}

	// Check if the PR is allowed to have images...
	if v := this.pr(); v > 0 {
		pr, err := this.repo.prs.byId(ctx, v)
		if err != nil {
			return nil, err
		}
		// Ok, in this case allow images...
		if pr.isOpen() && pr.hasLabel(this.repo.prs.testPublishLabel) {
			log.With("pr", v).
				Infof("as this is a PR and it was the label %v; stage %v was implicitly enabled", this.repo.prs.testPublishLabel, buildStagePublish)
			return defaultStages, nil
		}
	}

	// Never publish this states...
	return defaultStages.filter(func(v buildStage) bool {
		return v != buildStagePublish
	}), nil

}

type buildContext struct {
	build *build

	version  version
	time     time.Time
	vendor   string
	revision string
}

func (this buildContext) filepath(fn string) string {
	dir := filepath.Join(this.build.dest, this.version.String())
	_ = gos.MkdirAll(dir, 0755)
	return filepath.Join(dir, fn)
}
