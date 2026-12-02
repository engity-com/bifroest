package main

import (
	"context"
	"crypto/sha256"
	"debug/pe"
	"encoding/xml"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/alecthomas/kingpin/v2"
	"github.com/echocat/slf4g"

	bib "github.com/engity-com/bifroest/internal/build"
	windowspackage "github.com/engity-com/bifroest/internal/build/windows"
	"github.com/engity-com/bifroest/pkg/sys"
)

func newBuildMSI(b *build) *buildMSI { return &buildMSI{build: b} }

type buildMSI struct {
	*build
	enabled, useExisting bool
}

func (this *buildMSI) attach(cmd *kingpin.CmdClause) {
	cmd.Flag("windows.msi", "Include native Windows MSI artifacts.").
		Envar("BIFROEST_WINDOWS_MSI").BoolVar(&this.enabled)
	cmd.Flag("windows.msi.use-existing", "Load MSI artifacts from the same-run Windows packaging handoff instead of compiling them.").
		Envar("BIFROEST_WINDOWS_MSI_USE_EXISTING").BoolVar(&this.useExisting)
}

func supportsMSI(p *bib.Platform) bool {
	return p.Os == sys.OsWindows && p.Edition == sys.EditionGeneric &&
		(p.Arch == sys.ArchAmd64 || p.Arch == sys.ArchArm64) && !p.Testing
}

func (this *buildMSI) create(ctx context.Context, binary *buildArtifact) (*buildArtifact, error) {
	artifact, err := this.newBuildFileArtifact(ctx, binary.Platform, buildArtifactTypeMSI, binary.Platform.FilenamePrefix(this.prefix)+".msi")
	if err != nil {
		return nil, err
	}
	artifact.thirdPartyLicenseInventory = binary.thirdPartyLicenseInventory
	if this.useExisting || this.reuseCIPackages() {
		info, err := os.Stat(artifact.filepath)
		if err != nil {
			return nil, fmt.Errorf("cannot load MSI handoff: %w", err)
		}
		if !info.Mode().IsRegular() {
			return nil, fmt.Errorf("MSI handoff is not a regular file: %s", artifact.filepath)
		}
		return artifact, nil
	}
	if _, err := windowspackage.Wix(); err != nil {
		log.With("platform", binary.Platform).With("stage", buildStageMSI).WithError(err).Warn("MSI packaging skipped")
		return nil, nil
	}
	if err := validateWindowsPE(binary); err != nil {
		return nil, err
	}
	displayVersion := binary.version.String()
	productVersion := displayVersion
	if binary.version.semver == nil {
		// Non-release builds retain their original metadata; MSI needs numbers.
		productVersion = "v0.0.0-alpha1"
	}
	productVersion, err = installerVersion(productVersion)
	if err != nil {
		return nil, err
	}
	stage, err := os.MkdirTemp(filepath.Dir(artifact.filepath), ".msi-stage-")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(stage) }()
	for source, target := range map[string]string{
		binary.filepath:                       "payload/bifroest.exe",
		binary.thirdPartyNoticesFilepath:      "payload/THIRD_PARTY_NOTICES.txt",
		"cmd/build/bifroest.ico":              "payload/bifroest.ico",
		"contrib/configurations/on-host.yaml": "payload/configuration.yaml",
		"contrib/packages/msi/Package.wxs":    "Package.wxs",
		"contrib/packages/msi/Dialogs.wxs":    "Dialogs.wxs",
		"contrib/packages/msi/Branding.wxl":   "Branding.wxl",
		"contrib/packages/msi/Banner.png":     "Banner.png",
		"contrib/packages/msi/Welcome.png":    "Welcome.png",
	} {
		if err := copyMSIFile(source, filepath.Join(stage, filepath.FromSlash(target))); err != nil {
			return nil, err
		}
	}
	if err := stageMSILicenses(stage); err != nil {
		return nil, err
	}
	license, err := os.ReadFile(filepath.Join(stage, "payload", "LICENSE"))
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(stage, "payload", "LICENSE.rtf"), msiLicenseRTF(string(license)), 0644); err != nil {
		return nil, err
	}
	architecture := binary.Arch.Bare()
	if binary.Arch == sys.ArchAmd64 {
		architecture = "x64"
	}
	if err := windowspackage.Compile(ctx, windowspackage.BuildRequest{
		Stage: stage, Output: artifact.filepath, Architecture: architecture,
		ProductVersion: productVersion, DisplayVersion: displayVersion,
	}); err != nil {
		return nil, err
	}
	if err := this.binary.signWindowsFile(ctx, artifact.filepath); err != nil {
		return nil, err
	}
	log.With("platform", artifact.Platform).With("stage", buildStageMSI).With("file", artifact.filepath).Info("MSI built")
	return artifact, nil
}

// Convert the canonical LICENSE to read-only RTF for MSI's ScrollableText control.
// Escape text rather than maintaining a second, independently edited license.
func msiLicenseRTF(text string) []byte {
	return windowspackage.LicenseRTF(text)
}

var installerVersionPattern = regexp.MustCompile(`^v?(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-(alpha|beta)([1-9][0-9]*))?$`)

// MSI compares three numeric fields; reserve ranks so alpha < beta < stable.
func installerVersion(version string) (string, error) {
	m := installerVersionPattern.FindStringSubmatch(version)
	if m == nil {
		return "", fmt.Errorf("invalid MSI release version %q", version)
	}
	n := [3]uint64{}
	for i := range n {
		value, err := strconv.ParseUint(m[i+1], 10, 8)
		if err != nil {
			return "", fmt.Errorf("MSI requires major, minor and patch in 0..255: %q", version)
		}
		n[i] = value
	}
	rank := uint64(255)
	if m[4] != "" {
		value, err := strconv.ParseUint(m[5], 10, 8)
		if err != nil || value > 63 {
			return "", fmt.Errorf("MSI supports alpha1..63 and beta1..63: %q", version)
		}
		rank = value
		if m[4] == "beta" {
			rank += 64
		}
	}
	return fmt.Sprintf("%d.%d.%d", n[0], n[1], n[2]*256+rank), nil
}

func validateWindowsPE(binary *buildArtifact) error {
	f, err := pe.Open(binary.filepath)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	expected := uint16(pe.IMAGE_FILE_MACHINE_AMD64)
	if binary.Arch == sys.ArchArm64 {
		expected = pe.IMAGE_FILE_MACHINE_ARM64
	}
	if f.Machine != expected {
		return fmt.Errorf("%s has PE machine %#x, expected %#x", binary.filepath, f.Machine, expected)
	}
	return nil
}

func stageMSILicenses(stage string) error {
	licenses, err := releaseLicenseFiles(".")
	if err != nil {
		return err
	}
	var fragment strings.Builder
	fragment.WriteString(`<Wix xmlns="http://wixtoolset.org/schemas/v4/wxs"><Fragment><ComponentGroup Id="LicenseFiles" Directory="LICENSEDIR">`)
	for _, license := range licenses {
		if err := copyMSIFile(license.source, filepath.Join(stage, "payload", filepath.FromSlash(license.name))); err != nil {
			return err
		}
		if license.name == "LICENSE" {
			continue // The package's ProjectLicense component owns this file.
		}
		id := sha256.Sum256([]byte(license.name))
		fmt.Fprintf(&fragment, `<Component Id="License_%x" Guid="*"><File Source="payload\`, id[:8])
		if err := xml.EscapeText(&fragment, []byte(strings.ReplaceAll(license.name, "/", `\`))); err != nil {
			return err
		}
		fragment.WriteString(`" /></Component>`)
	}
	fragment.WriteString(`</ComponentGroup></Fragment></Wix>`)
	return os.WriteFile(filepath.Join(stage, "Licenses.wxs"), []byte(fragment.String()), 0644)
}

func copyMSIFile(source, target string) error {
	in, err := os.Open(source)
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()
	if err := os.MkdirAll(filepath.Dir(target), 0755); err != nil {
		return err
	}
	out, err := os.Create(target)
	if err != nil {
		return err
	}
	_, err = io.Copy(out, in)
	closeErr := out.Close()
	if err != nil {
		return err
	}
	return closeErr
}
