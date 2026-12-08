package main

import (
	"bytes"
	"context"
	"fmt"
	gos "os"
	"time"

	"github.com/echocat/slf4g"

	bib "github.com/engity-com/bifroest/internal/build"
	"github.com/engity-com/bifroest/internal/build/binary"
	"github.com/engity-com/bifroest/pkg/common"
	"github.com/engity-com/bifroest/pkg/sys"
)

const (
	darwinCertificateEnvironment          = "BIFROEST_DARWIN_CERTIFICATE"
	darwinCertificatePasswordEnvironment  = "BIFROEST_DARWIN_CERTIFICATE_PASSWORD"
	darwinNotaryKeyEnvironment            = "BIFROEST_DARWIN_NOTARY_KEY"
	darwinInstallerCertificateEnvironment = "BIFROEST_DARWIN_INSTALLER_CERTIFICATE"
	darwinInstallerPasswordEnvironment    = "BIFROEST_DARWIN_INSTALLER_CERTIFICATE_PASSWORD"
)

var secretEnvironmentNames = []string{
	darwinCertificateEnvironment,
	darwinCertificatePasswordEnvironment,
	darwinNotaryKeyEnvironment,
	darwinInstallerCertificateEnvironment,
	darwinInstallerPasswordEnvironment,
}

func newBuildBinary(b *build) *buildBinary {
	return &buildBinary{
		build: b,
	}
}

type buildBinary struct {
	*build

	darwinSigningIdentity string
	darwinCertificate     string
	darwinCertificatePass string
	darwinNotaryKey       string
	darwinNotaryKeyId     string
	darwinNotaryIssuer    string
	darwinReleaseRequired bool
	sign                  bool
}

func (this *buildBinary) compile(ctx context.Context, p *bib.Platform) (*buildArtifact, *buildArtifact, error) {
	fail := func(err error) (*buildArtifact, *buildArtifact, error) {
		return nil, nil, fmt.Errorf("cannot build %v: %w", *p, err)
	}

	assumedBuildOs := this.assumedBuildOs()
	assumedBuildArch := this.assumedBuildArch()
	if err := p.AssertBinarySupported(assumedBuildOs, assumedBuildArch); err != nil {
		return fail(err)
	}

	fn := p.Os.AppendExtToFilename(p.FilenamePrefix(this.prefix))

	success := false
	a, err := this.newBuildFileArtifact(ctx, p, buildArtifactTypeBinary, fn)
	if err != nil {
		return fail(err)
	}
	defer common.IgnoreCloseErrorIfFalse(&success, a)
	manifest, browserRaw, err := readBrowserBuild(gos.DirFS("."), a.revision)
	if err != nil {
		return fail(err)
	}
	if err := stageBrowserBuild(a, manifest, browserRaw); err != nil {
		return fail(err)
	}

	l := log.With("platform", p).
		With("stage", buildStageBinary).
		With("file", a.filepath)

	req := binary.BuildRequest{
		Platform:             *a.Platform,
		Time:                 a.time,
		Version:              a.version.String(),
		Vendor:               a.vendor,
		Revision:             a.revision,
		TargetFile:           a.filepath,
		WslBuildDistribution: this.wslBuildDistribution,
		AssumedBuildOs:       assumedBuildOs,
		AssumedBuildArch:     assumedBuildArch,
	}

	start := time.Now()
	l.Debug("building binary...")

	if err := binary.Build(ctx, req); err != nil {
		return fail(err)
	}
	_, currentBrowserRaw, err := readBrowserBuild(gos.DirFS("."), a.revision)
	if err != nil {
		return fail(err)
	}
	if !bytes.Equal(browserRaw, currentBrowserRaw) {
		return fail(fmt.Errorf("browser inputs changed during binary compilation"))
	}
	if p.Os == sys.OsWindows {
		if err := this.addWindowsResources(a); err != nil {
			return fail(err)
		}
	}
	notice, err := this.newBuildFileArtifact(ctx, p, buildArtifactTypeNotice, p.FilenamePrefix(this.prefix)+".third-party-notices.txt")
	if err != nil {
		return fail(err)
	}
	defer common.IgnoreCloseErrorIfFalse(&success, notice)
	if err := this.createThirdPartyNotices(ctx, req, a, notice.filepath); err != nil {
		return fail(err)
	}
	a.thirdPartyNoticesFilepath = notice.filepath
	ld := l.With("duration", time.Since(start).Truncate(time.Millisecond))
	if l.IsDebugEnabled() {
		ld.Debug("building binary... DONE!")
	} else {
		ld.Info("binary built")
	}

	success = true
	return a, notice, nil
}

func (this *buildBinary) clearSecretsFromEnvironment() {
	for _, name := range secretEnvironmentNames {
		_ = gos.Unsetenv(name)
	}
}
