package service

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestDarwinServiceInstallPlan(t *testing.T) {
	for _, test := range []struct {
		name                  string
		mode                  darwinServiceInstallMode
		marked, serviceExists bool
		action                darwinServiceInstallAction
		errorContains         string
	}{
		{"explicit-fresh", darwinServiceExplicitInstall, false, false, darwinServiceInstallActionInstall, ""},
		{"explicit-manual", darwinServiceExplicitInstall, false, true, darwinServiceInstallActionInstall, ""},
		{"explicit-package", darwinServiceExplicitInstall, true, true, darwinServiceInstallActionInstall, ""},
		{"explicit-stale-marker", darwinServiceExplicitInstall, true, false, darwinServiceInstallActionInstall, ""},
		{"package-fresh", darwinServicePackageInstall, false, false, darwinServiceInstallActionInstall, ""},
		{"package-reinstall", darwinServicePackageInstall, true, true, darwinServiceInstallActionInstall, ""},
		{"package-stale-marker", darwinServicePackageInstall, true, false, darwinServiceInstallActionInstall, ""},
		{"package-refuses-manual-service", darwinServicePackageInstall, false, true, 0, "refusing to adopt a manually managed service"},
		{"update-after-service-remove", darwinServicePackageRefresh, false, false, darwinServiceInstallActionSkip, ""},
		{"update-leaves-manual-service", darwinServicePackageRefresh, false, true, darwinServiceInstallActionSkip, ""},
		{"update-package-service", darwinServicePackageRefresh, true, true, darwinServiceInstallActionInstall, ""},
		{"update-forgets-stale-marker", darwinServicePackageRefresh, true, false, darwinServiceInstallActionForgetStaleMarker, ""},
		{"invalid-mode", darwinServiceInstallMode(255), false, false, 0, "unknown Darwin service installation mode"},
	} {
		t.Run(test.name, func(t *testing.T) {
			action, err := planDarwinServiceInstall(test.mode, test.marked, test.serviceExists)
			if test.errorContains != "" {
				require.ErrorContains(t, err, test.errorContains)
			} else {
				require.NoError(t, err)
				require.Equal(t, test.action, action)
			}
		})
	}
}

func TestDarwinServiceAssociationFollowsExplicitInstallSource(t *testing.T) {
	const packageBinary = "/Library/Engity/Bifroest/bifroest"
	const serviceBinary = "/Library/PrivilegedHelperTools/com.engity.bifroest"
	for _, test := range []struct {
		name, source              string
		previouslyManaged, marked bool
	}{
		{"package-first-install", packageBinary, false, true},
		{"package-reinstall", packageBinary, true, true},
		{"package-service-copy-retains-association", serviceBinary, true, true},
		{"manual-service-copy-stays-manual", serviceBinary, false, false},
		{"tgz-stays-manual", "/usr/local/bin/bifroest", false, false},
		{"tgz-replaces-package-service", "/usr/local/bin/bifroest", true, false},
		{"homebrew-replaces-package-service", "/opt/homebrew/bin/bifroest", true, false},
		{"user-package-is-not-system-package", "/Users/test/Library/Engity/Bifroest/bifroest", false, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			require.Equal(t, test.marked, darwinServiceUsesPackageSource(test.source, packageBinary, serviceBinary, test.previouslyManaged))
		})
	}
}
