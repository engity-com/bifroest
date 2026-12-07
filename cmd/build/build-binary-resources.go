package main

import (
	_ "embed"

	"github.com/engity-com/bifroest/internal/build/resources"
)

// Generated from docs/assets/favicon.svg with transparent square padding.
//
//go:embed bifroest.ico
var windowsIcon []byte

func (this *buildBinary) addWindowsResources(binary *buildArtifact) error {
	return resources.AddWindows(binary.filepath, windowsIcon, binary.version.String(), binary.vendor, binary.revision, binary.time)
}
