package main

import (
	"context"
	"fmt"
	"os"

	bbin "github.com/engity-com/bifroest/internal/build/binary"
	"github.com/engity-com/bifroest/internal/build/browser"
	"github.com/engity-com/bifroest/internal/build/licensing"
	"github.com/engity-com/bifroest/pkg/sys"
)

const (
	thirdPartyNoticesFilename = "THIRD_PARTY_NOTICES.txt"
	goToolchainLicenseFile    = licensing.GoToolchainLicenseFile
	modifiedGoSourcesVersion  = licensing.ModifiedGoSourcesVersion
	projectModule             = licensing.ProjectModule
	goLicensesTemplate        = licensing.GoLicensesTemplate
	thirdPartyLicenseAllowed  = "allowed"
)

var (
	goLicensesVersion          = licensing.GoLicensesVersion
	thirdPartyLicensePolicyRaw = licensing.PolicyRaw
)

type thirdPartyLicensePolicy struct{ licensing.Policy }

func readThirdPartyLicensePolicy(raw []byte) (thirdPartyLicensePolicy, error) {
	p, err := licensing.ReadPolicy(raw)
	return thirdPartyLicensePolicy{p}, err
}

type thirdPartyLicenseInventory struct {
	modules       []thirdPartyLicenseModule
	browser       *browser.Manifest
	browserDigest string
	conPTY        bool
}
type thirdPartyLicenseModule struct {
	names             []string
	version           string
	licenseExpression string
}

func (this *buildBinary) createThirdPartyNotices(ctx context.Context, req bbin.BuildRequest, artifact *buildArtifact, targetName string) error {
	inventory := &thirdPartyLicenseInventory{
		browser: artifact.browserManifest, browserDigest: browserManifestDigest(artifact.browserManifestRaw),
		conPTY: artifact.Os == sys.OsWindows,
	}
	if err := licensing.CreateThirdPartyNotices(ctx, req, artifact.filepath, targetName, func(modules []licensing.ModuleLicense) {
		for _, module := range modules {
			inventory.modules = append(inventory.modules, thirdPartyLicenseModule{module.Names, module.Version, module.Expression})
		}
	}); err != nil {
		return err
	}
	policy, err := readThirdPartyLicensePolicy(thirdPartyLicensePolicyRaw)
	if err != nil {
		return err
	}
	target, err := os.OpenFile(targetName, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	defer func() { _ = target.Close() }()
	if err := appendConptyNotices(artifact, os.DirFS("internal/conpty"), target, policy); err != nil {
		return err
	}
	if err := appendBrowserNotices(artifact, os.DirFS("."), target); err != nil {
		return err
	}
	if err := target.Close(); err != nil {
		return fmt.Errorf("close notices: %w", err)
	}
	artifact.thirdPartyLicenseInventory = inventory
	return nil
}
