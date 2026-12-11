package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	cli "github.com/echocat/cli4g"
	"github.com/echocat/slf4g/level"
	"github.com/echocat/slf4g/native"
	"github.com/echocat/slf4g/native/consumer"
	"github.com/echocat/slf4g/native/facade/value"

	bib "github.com/engity-com/bifroest/internal/build"
	"github.com/engity-com/bifroest/internal/build/copr"
	"github.com/engity-com/bifroest/internal/build/licensing"
	"github.com/engity-com/bifroest/internal/build/single"
	windowspackage "github.com/engity-com/bifroest/internal/build/windows"
)

// Keep the build CLI's input schema separate from mutable build/release state.
// Small standalone commands use flag; this command tree uses cli4g directly.
type rootCLIOptions struct {
	loggingCLIOptions
	WaitTimeout time.Duration `flag:"waitTimeout"`
	Actor       string        `flag:"actor" env:"GITHUB_ACTOR"`
	Title       string        `flag:"title"`
	Commit      string        `flag:"commit" env:"GITHUB_SHA"`
	Ref         string        `flag:"ref" env:"GITHUB_REF_NAME"`
	HeadRef     string        `flag:"headRef" env:"GITHUB_HEAD_REF"`
	PR          uint          `flag:"pr"`
	Output      string        `flag:"optionsOutputFilename" env:"GITHUB_OUTPUT"`
	Summary     string        `flag:"summaryOutputFilename" env:"GITHUB_STEP_SUMMARY"`
	Token       string        `flag:"githubToken" env:"GITHUB_TOKEN|GH_TOKEN"`
	Owner       string        `flag:"owner"`
	Repo        string        `flag:"repo"`
	Label       string        `flag:"label-test-publish"`
	Workflow    string        `flag:"workflow-filename-ci"`
}

type loggingCLIOptions struct {
	LogLevel string `flag:"log.level"`
	LogColor string `flag:"log.colorMode"`
}

func (o loggingCLIOptions) initializeLogging() error {
	native.DefaultProvider.Consumer = consumer.NewWriter(os.Stdout)
	if os.Getenv("RUNNER_DEBUG") == "1" {
		native.DefaultProvider.SetLevel(level.Debug)
	}
	logging := value.NewProvider(native.DefaultProvider)
	if o.LogLevel != "" {
		if err := logging.Level.Set(o.LogLevel); err != nil {
			return err
		}
	}
	if o.LogColor != "" {
		if err := logging.Consumer.Formatter.ColorMode.Set(o.LogColor); err != nil {
			return err
		}
	}
	return nil
}

func (o rootCLIOptions) githubToken() string {
	if o.Token != "" {
		return o.Token
	}
	// GitHub workflows commonly export an empty GITHUB_TOKEN. Preserve the
	// release-description command's fallback to GH_TOKEN in that case as well.
	return os.Getenv("GH_TOKEN")
}

type buildCLIOptions struct {
	Vendor               string   `flag:"vendor" env:"BIFROEST_VENDOR"`
	Dest                 string   `flag:"dest"`
	Prefix               string   `flag:"prefix"`
	Stages               string   `flag:"stages"`
	OS                   string   `flag:"os"`
	Arch                 string   `flag:"arch"`
	Edition              string   `flag:"edition"`
	Testing              bool     `flag:"testing"`
	WSL                  string   `flag:"wslBuildDistribution"`
	Resources            []string `flag:"includedResource"`
	Docker               bool     `flag:"pushToDockerDaemon"`
	Sign                 bool     `flag:"sign" env:"BIFROEST_SIGN"`
	NoSign               bool     `flag:"no-sign" description:"Disable signing even when enabled by the environment."`
	DarwinIdentity       string   `flag:"darwinSigningIdentity" env:"BIFROEST_DARWIN_SIGNING_IDENTITY"`
	DarwinCertificate    string   `flag:"darwin.certificate" env:"BIFROEST_DARWIN_CERTIFICATE"`
	DarwinPassword       string   `flag:"darwin.certificate.password" env:"BIFROEST_DARWIN_CERTIFICATE_PASSWORD"`
	NotaryKey            string   `flag:"darwin.notary.key" env:"BIFROEST_DARWIN_NOTARY_KEY"`
	NotaryKeyID          string   `flag:"darwin.notary.keyId" env:"BIFROEST_DARWIN_NOTARY_KEY_ID"`
	NotaryIssuer         string   `flag:"darwin.notary.issuer" env:"BIFROEST_DARWIN_NOTARY_ISSUER_ID"`
	DarwinRequired       bool     `flag:"darwin.release.required" env:"BIFROEST_DARWIN_RELEASE_REQUIRED"`
	MSI                  bool     `flag:"windows.msi" env:"BIFROEST_WINDOWS_MSI"`
	ExistingMSI          bool     `flag:"windows.msi.use-existing" env:"BIFROEST_WINDOWS_MSI_USE_EXISTING"`
	PKG                  bool     `flag:"darwin.pkg" env:"BIFROEST_DARWIN_PKG"`
	InstallerIdentity    string   `flag:"darwin.installer.identity" env:"BIFROEST_DARWIN_INSTALLER_SIGNING_IDENTITY"`
	InstallerCertificate string   `flag:"darwin.installer.certificate" env:"BIFROEST_DARWIN_INSTALLER_CERTIFICATE"`
	InstallerPassword    string   `flag:"darwin.installer.password" env:"BIFROEST_DARWIN_INSTALLER_CERTIFICATE_PASSWORD"`
}

func (o *buildCLIOptions) apply(b *build) error {
	for _, entry := range []struct {
		value interface{ Set(string) error }
		raw   string
	}{{&b.oses, o.OS}, {&b.archs, o.Arch}, {&b.editions, o.Edition}} {
		if err := entry.value.Set(entry.raw); err != nil {
			return err
		}
	}
	if o.Stages != "" {
		if err := b.rawStages.Set(o.Stages); err != nil {
			return err
		}
	}
	b.vendor, b.dest, b.prefix, b.testing, b.wslBuildDistribution = o.Vendor, o.Dest, o.Prefix, o.Testing, o.WSL
	b.archive.includedResources = append([]string(nil), o.Resources...)
	b.image.pushToDockerDaemon = o.Docker
	b.binary.sign = o.Sign && !o.NoSign
	b.binary.darwinSigningIdentity = o.DarwinIdentity
	b.binary.darwinCertificate, b.binary.darwinCertificatePass = o.DarwinCertificate, o.DarwinPassword
	b.binary.darwinNotaryKey, b.binary.darwinNotaryKeyId, b.binary.darwinNotaryIssuer = o.NotaryKey, o.NotaryKeyID, o.NotaryIssuer
	b.binary.darwinReleaseRequired = o.DarwinRequired
	b.msi.enabled, b.msi.useExisting = o.MSI, o.ExistingMSI
	b.pkg.enabled, b.pkg.identity, b.pkg.certificate, b.pkg.password = o.PKG, o.InstallerIdentity, o.InstallerCertificate, o.InstallerPassword
	return nil
}

func buildOptions(b *build) buildCLIOptions {
	return buildCLIOptions{Vendor: b.vendor, Dest: b.dest, Prefix: b.prefix, OS: b.oses.String(),
		Arch: b.archs.String(), Edition: b.editions.String(), Resources: append([]string(nil), b.archive.includedResources...)}
}

func buildCommand(name, description string, b *build, run func(context.Context) error) *cli.CommandRequirement[*buildCLIOptions] {
	return cli.NewCommand[*buildCLIOptions](name, description).
		WithCreateOptionsHandler(func(context.Context) (*buildCLIOptions, error) { o := buildOptions(b); return &o, nil }).
		WithHandler(func(ctx context.Context, o *buildCLIOptions) error {
			if err := o.apply(b); err != nil {
				return err
			}
			return run(ctx)
		})
}

type localCLIOptions struct {
	buildCLIOptions
	Version  string `flag:"version" default:"development"`
	Revision string `flag:"revision"`
}

func localCommand(name string, b *build, packageOnly bool) cli.CommandRequirementLike {
	return cli.NewCommand[*localCLIOptions](name, "Build local artifacts without publishing.").
		WithCreateOptionsHandler(func(context.Context) (*localCLIOptions, error) {
			return &localCLIOptions{buildCLIOptions: buildOptions(b)}, nil
		}).
		WithHandler(func(ctx context.Context, o *localCLIOptions) error {
			if err := o.apply(b); err != nil {
				return err
			}
			b.local = true
			if len(b.rawStages) == 0 {
				b.rawStages = localBuildStages(packageOnly)
			}
			if b.rawStages.contains(buildStagePublish) {
				return fmt.Errorf("%s never publishes artifacts", name)
			}
			if packageOnly && b.rawStages.contains(buildStageBinary) {
				return fmt.Errorf("package never compiles binaries")
			}
			if !b.rawStages.contains(buildStageBinary) {
				b.binaryMode = binaryUseExisting
			}
			var version version
			if err := version.Set(o.Version); err != nil {
				return err
			}
			revision, err := singleBinaryRevision(ctx, o.Revision)
			if err != nil {
				return err
			}
			b.versionP.Store(&version)
			b.commitP.Store(&revision)
			if b.rawStages.contains(buildStageBinary) {
				if err := b.prepareLocalCompilation(ctx, revision); err != nil {
					return err
				}
			}
			return b.runBuild(ctx)
		})
}

type singleCLIOptions struct {
	loggingCLIOptions
	OS          string `flag:"os"`
	Arch        string `flag:"arch"`
	ARM         string `flag:"arm"`
	Edition     string `flag:"edition" default:"generic" enum:"generic|extended"`
	Version     string `flag:"version" default:"development"`
	Revision    string `flag:"revision"`
	Vendor      string `flag:"vendor" default:"unknown"`
	Output      string `flag:"output"`
	SkipInstall bool   `flag:"skip-web-install"`
}

func runBuildCLI(ctx context.Context, b *base, args []string) error {
	mode := ""
	if len(args) > 0 {
		mode = args[0]
	}
	if mode == "build-binary-single" {
		single.CleanEnvironment()
		return cli.NewSimpleApplication("build").
			WithErrorHandlerEnabled(false).
			WithCommand(cli.NewCommand[*singleCLIOptions]("build-binary-single", "Build one unsigned executable.").
				WithCreateOptionsHandler(func(context.Context) (*singleCLIOptions, error) {
					return &singleCLIOptions{OS: bib.Goos.String(), Arch: bib.Goarch.Bare()}, nil
				}).
				WithInitializeHandler(func(_ context.Context, o *singleCLIOptions) error {
					return o.initializeLogging()
				}).
				WithHandler(func(ctx context.Context, o *singleCLIOptions) error {
					return single.Run(ctx, single.Options{OS: o.OS, Arch: o.Arch, ARM: o.ARM, Edition: o.Edition,
						Version: o.Version, Revision: o.Revision, Vendor: o.Vendor, Output: o.Output, SkipWebInstall: o.SkipInstall})
				})).CreateParseAndExecute(ctx, nil, args...)
	}
	local := mode == "build" || mode == "package"
	special := local || mode == "release-description" || mode == "copr" || mode == "winget" || mode == "inspect-msi" || mode == "browser-licenses"
	app := cli.NewApplication[*rootCLIOptions]("build", "Build and release Bifröst.").
		WithErrorHandlerEnabled(false).
		WithCreateOptionsHandler(func(context.Context) (*rootCLIOptions, error) {
			return &rootCLIOptions{WaitTimeout: b.waitTimeout, Actor: b.actor, Title: b.title, Owner: defaultOwner, Repo: defaultRepo,
				Label: b.repo.prs.testPublishLabel, Workflow: b.repo.actions.workflowFilenameCi}, nil
		}).
		WithValidateHandler(func(_ context.Context, o *rootCLIOptions) error {
			if !special && o.githubToken() == "" {
				return cli.NewValidationErrorf("required flag --githubToken not provided")
			}
			return nil
		}).
		WithInitializeHandler(func(_ context.Context, o *rootCLIOptions) error {
			b.waitTimeout, b.actor, b.title = o.WaitTimeout, o.Actor, o.Title
			b.rawCommit, b.rawRef, b.rawHeadRef, b.rawPr = o.Commit, o.Ref, o.HeadRef, o.PR
			b.optionsOutputFilename, b.summaryOutputFilename = o.Output, o.Summary
			b.repo.githubToken = o.githubToken()
			if err := b.repo.owner.Set(o.Owner); err != nil {
				return err
			}
			if err := b.repo.name.Set(o.Repo); err != nil {
				return err
			}
			b.repo.prs.testPublishLabel, b.repo.actions.workflowFilenameCi = o.Label, o.Workflow
			return o.initializeLogging()
		})
	switch {
	case local:
		app.WithCommand(localCommand("build", b.build, false), localCommand("package", b.build, true))
	case mode == "release-description":
		app.WithCommand(releaseDescriptionCommand(b.repo))
	case mode == "copr":
		app.WithCommand(coprCommand())
	case mode == "winget":
		app.WithCommand(wingetCommand(b.repo))
	case mode == "browser-licenses":
		type options struct {
			Package string `flag:"package" required:"true"`
		}
		app.WithCommand(cli.NewCommand[options]("browser-licenses", "Collect Go/WASM license evidence.").
			WithHandler(func(ctx context.Context, o options) error {
				modules, err := licensing.CollectBrowserLicenses(ctx, o.Package)
				if err != nil {
					return err
				}
				return json.NewEncoder(os.Stdout).Encode(modules)
			}))
	case mode == "inspect-msi":
		type options struct {
			File string `argument:"file" required:"true"`
		}
		app.WithCommand(cli.NewCommand[options]("inspect-msi", "Inspect an MSI without installation.").
			WithHandler(func(_ context.Context, o options) error {
				work, err := os.MkdirTemp("", "bifroest-msi-inspect-")
				if err != nil {
					return err
				}
				defer func() { _ = os.RemoveAll(work) }()
				target := filepath.Join(work, "package.msi")
				if err := copyMSIFile(o.File, target); err != nil {
					return err
				}
				if err := windowspackage.Inspect(target, ""); err != nil {
					return err
				}
				fmt.Println("MSI structure, artwork, wizard, PATH and scope/path checks passed (no installation).")
				return nil
			}))
	default:
		app.WithCommand(
			cli.NewSimpleCommand("status", "Show build metadata.").WithHandler(func(ctx context.Context, _ cli.NoOptions) error { return b.status(ctx) }),
			cli.NewSimpleCommand("write-build-epoch", "Write the reproducible build epoch.").WithHandler(func(ctx context.Context, _ cli.NoOptions) error { return b.writeBuildEpoch(ctx) }),
			buildCommand("evaluate-environment", "Evaluate build matrices and gates.", b.build, b.build.evaluateEnvironment),
			buildCommand("build-binary", "Compile the selected targets.", b.build, func(ctx context.Context) error {
				if len(b.build.rawStages) > 0 {
					return fmt.Errorf("build-binary does not accept --stages")
				}
				b.build.binaryMode = binaryBuildOnly
				b.build.rawStages = b.build.binaryBuildStages()
				return b.build.runBuild(ctx)
			}),
			buildCommand("package-binaries", "Package existing binaries.", b.build, func(ctx context.Context) error {
				b.build.binaryMode = binaryUseExisting
				return b.build.runBuild(ctx)
			}),
			buildCommand("prepare-packages", "Prepare existing binaries without publishing.", b.build, func(ctx context.Context) error {
				b.build.binaryMode = binaryUseExisting
				b.build.preparePackages = true
				return b.build.runBuild(ctx)
			}),
			buildCommand("publish-packages", "Verify and publish prepared packages.", b.build, b.build.publishPreparedPackages),
		)
		type prOptions struct {
			Action string `argument:"eventAction" required:"true"`
			Number uint   `argument:"prNumber" required:"true"`
			Label  string `argument:"label"`
		}
		app.WithCommand(cli.NewCommand[prOptions]("inspect-pr-action", "Inspect a PR event.").WithHandler(func(ctx context.Context, o prOptions) error {
			return b.repo.prs.inspectAction(ctx, o.Action, o.Number, o.Label)
		}))
		app.WithCommand(cli.NewSimpleCommand("dependencies", "Manage build dependencies.").WithCommand(
			cli.NewSimpleCommand("update-pr", "Create a dependency-update PR.").WithHandler(func(ctx context.Context, _ cli.NoOptions) error { return b.dependencies.updatePr(ctx) }),
			cli.NewSimpleCommand("tools", "Manage pinned tools.").WithCommand(
				cli.NewSimpleCommand("check", "Preview tool updates.").WithHandler(func(ctx context.Context, _ cli.NoOptions) error { return b.dependencies.checkToolUpdates(ctx) })),
		))
		type caOptions struct {
			Target string `flag:"targetPemFile"`
		}
		app.WithCommand(cli.NewCommand[*caOptions]("ca-certs", "Manage the Mozilla CA bundle.").
			WithCreateOptionsHandler(func(context.Context) (*caOptions, error) {
				return &caOptions{Target: b.dependencies.caCerts.targetFile}, nil
			}).
			WithInitializeHandler(func(_ context.Context, o *caOptions) error { b.dependencies.caCerts.targetFile = o.Target; return nil }).
			WithCommand(cli.NewSimpleCommand("update", "Update the CA bundle.").WithHandler(func(ctx context.Context, _ cli.NoOptions) error { return b.dependencies.caCerts.update(ctx) })))
	}
	return app.CreateParseAndExecute(ctx, nil, args...)
}

func coprCommand() cli.CommandRequirementLike {
	return cli.NewSimpleCommand("copr", "Manage the native COPR release handoff.").
		WithCommand(cli.NewCommand[coprSubmitOptions]("submit", "Submit verified release sources to COPR.").
			WithHandler(func(ctx context.Context, o coprSubmitOptions) error {
				return o.run(ctx, copr.Client{}, os.Stdout, os.Getenv("GITHUB_STEP_SUMMARY"))
			}))
}

func releaseDescriptionCommand(repository *repo) cli.CommandRequirementLike {
	type options struct {
		Version  string `argument:"version" required:"true"`
		Output   string `flag:"output"`
		Snapshot string `flag:"snapshot"`
		Body     string `flag:"body-file"`
	}
	command := cli.NewSimpleCommand("release-description", "Preview or update release descriptions.")
	for _, name := range []string{"preview", "update"} {
		command.WithCommand(cli.NewCommand[options](name, "Manage the release artifact section.").
			WithHandler(func(ctx context.Context, o options) error {
				if name == "update" && (o.Output != "" || o.Snapshot != "" || o.Body != "") {
					return fmt.Errorf("snapshot, body-file and output are preview-only options")
				}
				value := releaseDescriptionOptions{repository: repository, tag: o.Version, output: o.Output, snapshot: o.Snapshot, bodyFile: o.Body}
				return value.run(ctx, name == "update")
			}))
	}
	return command
}
