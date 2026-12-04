// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"os"
	"runtime"

	"github.com/echocat/slf4g"
	windowspackage "github.com/engity-com/bifroest/internal/build/windows"
)

func (this *build) packageSigning() bool {
	return os.Getenv("GITHUB_ACTIONS") == "true" && this.binary.sign
}

// CI signs/packages once on the native builder; assembly only verifies and loads.
func (this *build) reuseCIPackages() bool {
	return !this.local && this.packageSigning() && this.binaryMode == binaryUseExisting
}

func (this *build) binaryBuildStages() buildStages {
	stages := buildStages{buildStageBinary}
	if this.packageSigning() && runtime.GOOS == "windows" {
		stages = append(stages, buildStageMSI)
	}
	if this.packageSigning() && runtime.GOOS == "darwin" {
		// Native pkgutil extraction and Syft run here, never in Linux assembly.
		stages = append(stages, buildStagePKG, buildStageSbom)
	}
	return stages
}

func (this *buildBinary) signWindowsFile(ctx context.Context, file string) error {
	if !this.sign {
		log.With("file", file).Warn("Signing skipped: disabled (--sign / BIFROEST_SIGN)")
		return nil
	}
	err := windowspackage.SigningFromEnvironment().Sign(ctx, file)
	if errors.Is(err, windowspackage.ErrUnavailable) {
		log.With("file", file).WithError(err).Warn("Signing skipped")
		return nil
	}
	return err
}
