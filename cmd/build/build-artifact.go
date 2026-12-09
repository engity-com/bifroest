package main

import (
	"fmt"
	"iter"
	gos "os"
	"path"
	"path/filepath"
	"strings"
	"sync"

	v1 "github.com/google/go-containerregistry/pkg/v1"

	bbi "github.com/engity-com/bifroest/internal/build"
	"github.com/engity-com/bifroest/internal/build/browser"
	"github.com/engity-com/bifroest/pkg/common"
)

type buildArtifactCloser func() error

type buildArtifact struct {
	*bbi.Platform
	*buildContext

	t                          buildArtifactType
	filepath                   string
	thirdPartyNoticesFilepath  string
	thirdPartyLicenseInventory *thirdPartyLicenseInventory
	browserManifest            *browser.Manifest
	browserManifestRaw         []byte
	sbom                       *buildArtifactSbom
	ociImage                   v1.Image
	ociIndex                   v1.ImageIndex
	chartVersion               string

	onClose []buildArtifactCloser
	lock    sync.Mutex
}

func (this *buildArtifact) String() string {
	return this.Platform.String() + "/" + this.t.String() + ":" + this.name()
}

func (this *buildArtifact) mediaType() string {
	switch this.t {
	case buildArtifactTypeNotice, buildArtifactTypeDigest:
		return "text/plain; charset=utf-8"
	case buildArtifactTypeManifest:
		return "application/json"
	case buildArtifactTypeMSI:
		return "application/x-msi"
	case buildArtifactTypePKG:
		return "application/vnd.apple.installer+xml"
	case buildArtifactTypeDEB:
		return "application/vnd.debian.binary-package"
	case buildArtifactTypeRPM:
		return "application/x-rpm"
	case buildArtifactTypeArchLinux:
		return "application/tar+zstd"
	case buildArtifactTypeAPK:
		return "application/vnd.alpine.apk"
	case buildArtifactTypeSourceBundle:
		return "application/tar+zstd"
	case buildArtifactTypeArchive, buildArtifactTypeChart:
		switch strings.ToLower(path.Ext(this.name())) {
		case ".tgz":
			return "application/tar+gzip"
		case ".zip":
			return "application/zip"
		default:
			return "application/octet-stream"
		}
	case buildArtifactTypeSbom:
		if strings.HasSuffix(this.name(), ".spdx.json") {
			return "application/spdx+json"
		}
		if strings.HasSuffix(this.name(), ".cdx.json") {
			return "application/vnd.cyclonedx+json; version=1.6"
		}
		return "application/json"
	default:
		return "application/octet-stream"
	}
}

func (this *buildArtifact) name() string {
	return filepath.Base(this.filepath)
}

func (this *buildArtifact) Close() (rErr error) {
	this.lock.Lock()
	defer this.lock.Unlock()

	for _, closer := range this.onClose {
		//goland:noinspection GoDeferInLoop
		defer common.KeepError(&rErr, closer)
	}

	return nil
}

func (this *buildArtifact) addCloser(v buildArtifactCloser) {
	this.lock.Lock()
	defer this.lock.Unlock()

	this.onClose = append(this.onClose, v)
}

type buildArtifactType uint8

const (
	buildArtifactTypeBinary buildArtifactType = iota
	buildArtifactTypeArchive
	buildArtifactTypeImagePlatform
	buildArtifactTypeImage
	buildArtifactTypeSbom
	buildArtifactTypeNotice
	buildArtifactTypeManifest
	buildArtifactTypeDigest
	buildArtifactTypeChart
	buildArtifactTypeMSI
	buildArtifactTypePKG
	buildArtifactTypeSourceBundle
	buildArtifactTypeDEB
	buildArtifactTypeRPM
	buildArtifactTypeArchLinux
	buildArtifactTypeAPK
)

func (this buildArtifactType) String() string {
	v, ok := buildArtifactTypeToString[this]
	if !ok {
		return fmt.Sprintf("illegal-build-artifact-type-%d", this)
	}
	return v
}

func (this buildArtifactType) canBePublished() bool {
	switch this {
	case buildArtifactTypeArchive, buildArtifactTypeSbom, buildArtifactTypeManifest, buildArtifactTypeDigest, buildArtifactTypeChart, buildArtifactTypeMSI, buildArtifactTypePKG, buildArtifactTypeSourceBundle, buildArtifactTypeDEB, buildArtifactTypeRPM, buildArtifactTypeArchLinux, buildArtifactTypeAPK:
		return true
	default:
		return false
	}
}

var (
	buildArtifactTypeToString = map[buildArtifactType]string{
		buildArtifactTypeBinary:        "binary",
		buildArtifactTypeArchive:       "archive",
		buildArtifactTypeImagePlatform: "imagePlatform",
		buildArtifactTypeImage:         "image",
		buildArtifactTypeSbom:          "sbom",
		buildArtifactTypeNotice:        "notice",
		buildArtifactTypeManifest:      "manifest",
		buildArtifactTypeDigest:        "digest",
		buildArtifactTypeChart:         "chart",
		buildArtifactTypeMSI:           "msi",
		buildArtifactTypePKG:           "pkg",
		buildArtifactTypeSourceBundle:  "sourceBundle",
		buildArtifactTypeDEB:           "deb",
		buildArtifactTypeRPM:           "rpm",
		buildArtifactTypeArchLinux:     "archlinux",
		buildArtifactTypeAPK:           "apk",
	}
)

type buildArtifacts []*buildArtifact

func (this buildArtifacts) Close() (rErr error) {
	for _, v := range this {
		//goland:noinspection GoDeferInLoop
		defer common.KeepCloseError(&rErr, v)
	}
	return nil
}

func (this buildArtifacts) onlyOfType(t buildArtifactType) iter.Seq[*buildArtifact] {
	return this.filter(func(candidate *buildArtifact) bool {
		return candidate.t == t
	})
}

func (this buildArtifacts) withoutType(t buildArtifactType) iter.Seq[*buildArtifact] {
	return this.filter(func(candidate *buildArtifact) bool {
		return candidate.t != t
	})
}

func (this buildArtifacts) filter(predicate func(*buildArtifact) bool) iter.Seq[*buildArtifact] {
	return func(yield func(*buildArtifact) bool) {
		for _, candidate := range this {
			if predicate(candidate) && !yield(candidate) {
				return
			}
		}
	}
}

func (this *buildArtifact) createFile() (*gos.File, error) {
	if this.filepath == "" {
		return nil, fmt.Errorf("cannot create file of non-file artifact: %v", this)
	}

	return gos.OpenFile(this.filepath, gos.O_CREATE|gos.O_TRUNC|gos.O_WRONLY, 0644)
}
