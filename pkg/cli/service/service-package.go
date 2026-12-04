package service

import "fmt"

const darwinPackageMarkerContents = "com.engity.bifroest.pkg.core\n"

type darwinServiceInstallMode uint8

const (
	darwinServiceExplicitInstall darwinServiceInstallMode = iota
	darwinServicePackageInstall
	darwinServicePackageRefresh
)

type darwinServiceInstallAction uint8

const (
	darwinServiceInstallActionInstall darwinServiceInstallAction = iota
	darwinServiceInstallActionSkip
	darwinServiceInstallActionForgetStaleMarker
)

func planDarwinServiceInstall(mode darwinServiceInstallMode, marked, serviceExists bool) (darwinServiceInstallAction, error) {
	switch mode {
	case darwinServiceExplicitInstall:
		// An explicit administrator command may replace either kind of service.
		return darwinServiceInstallActionInstall, nil
	case darwinServicePackageInstall:
		if serviceExists && !marked {
			return 0, fmt.Errorf("refusing to adopt a manually managed service")
		}
		return darwinServiceInstallActionInstall, nil
	case darwinServicePackageRefresh:
		if !marked {
			return darwinServiceInstallActionSkip, nil
		}
		if !serviceExists {
			return darwinServiceInstallActionForgetStaleMarker, nil
		}
		return darwinServiceInstallActionInstall, nil
	default:
		return 0, fmt.Errorf("unknown Darwin service installation mode")
	}
}

func darwinServiceUsesPackageSource(source, packageBinary, serviceBinary string, previouslyManaged bool) bool {
	return source == packageBinary || previouslyManaged && source == serviceBinary
}
