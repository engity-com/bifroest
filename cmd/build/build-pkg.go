// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"debug/macho"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/alecthomas/kingpin/v2"
	"github.com/echocat/slf4g"

	bib "github.com/engity-com/bifroest/internal/build"
	"github.com/engity-com/bifroest/internal/build/browser"
	macpackage "github.com/engity-com/bifroest/internal/build/macos"
	"github.com/engity-com/bifroest/pkg/sys"
)

func newBuildPKG(b *build) *buildPKG { return &buildPKG{build: b} }

type buildPKG struct {
	*build
	enabled                         bool
	identity, certificate, password string
}

func (this *buildPKG) attach(cmd *kingpin.CmdClause) {
	cmd.Flag("darwin.pkg", "Include native macOS PKG installers.").
		Envar("BIFROEST_DARWIN_PKG").BoolVar(&this.enabled)
	cmd.Flag("darwin.installer.identity", "Developer ID Installer identity.").
		Envar("BIFROEST_DARWIN_INSTALLER_SIGNING_IDENTITY").StringVar(&this.identity)
	cmd.Flag("darwin.installer.certificate", "Base64-encoded Developer ID Installer PKCS#12.").
		Envar(darwinInstallerCertificateEnvironment).StringVar(&this.certificate)
	cmd.Flag("darwin.installer.password", "Password of the Developer ID Installer PKCS#12.").
		Envar(darwinInstallerPasswordEnvironment).StringVar(&this.password)
}

func supportsPKG(p *bib.Platform) bool {
	return p.Os == sys.OsDarwin && p.Edition == sys.EditionGeneric &&
		(p.Arch == sys.ArchAmd64 || p.Arch == sys.ArchArm64) && !p.Testing
}

func (this *buildPKG) create(ctx context.Context, binary *buildArtifact) (*buildArtifact, error) {
	if !supportsPKG(binary.Platform) {
		return nil, fmt.Errorf("PKG is not supported for %s", binary.Platform)
	}
	a, err := this.newBuildFileArtifact(ctx, binary.Platform, buildArtifactTypePKG, binary.Platform.FilenamePrefix(this.prefix)+".pkg")
	if err != nil {
		return nil, err
	}
	a.thirdPartyLicenseInventory = binary.thirdPartyLicenseInventory
	a.buildContext = binary.buildContext
	if this.reuseCIPackages() {
		if err := verifyPKGHandoff(a); err != nil {
			return nil, err
		}
		return a, nil
	}
	if err := macpackage.Available(); err != nil {
		if !this.local {
			return nil, err
		}
		log.WithError(err).Warn("PKG packaging skipped")
		return nil, nil
	}
	if err := validateDarwinMachO(binary); err != nil {
		return nil, err
	}
	if this.binary.sign {
		if this.identity == "" || this.certificate == "" || this.password == "" ||
			this.binary.darwinSigningIdentity == "" || this.binary.darwinNotaryKey == "" ||
			this.binary.darwinNotaryKeyId == "" || this.binary.darwinNotaryIssuer == "" {
			return nil, fmt.Errorf("signed PKGs require Application and Installer identities, Installer certificate/password and complete notarization credentials")
		}
		if err := validateDarwinSignature(ctx, binary); err != nil {
			return nil, err
		}
	}
	stage, err := os.MkdirTemp(filepath.Dir(a.filepath), ".pkg-stage-")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(stage) }()
	payload := filepath.Join(stage, "payload", filepath.FromSlash(macpackage.ProgramDirectory))
	if err := stagePKGPayload(binary, ".", payload); err != nil {
		return nil, err
	}
	version := "0.0.0.1"
	if binary.version.semver != nil {
		version, err = installerVersion(binary.version.String())
		if err != nil {
			return nil, err
		}
	}
	if err := macpackage.Compile(ctx, macpackage.BuildRequest{
		Stage: stage, Output: a.filepath, Version: version, DisplayVersion: binary.version.String(),
		Architecture: binary.Arch.Oci(), Source: "contrib/packages/macos",
	}); err != nil {
		return nil, err
	}
	if this.binary.sign {
		if err := this.sign(ctx, a, stage); err != nil {
			return nil, err
		}
	}
	log.With("file", a.filepath).Info("PKG built")
	return a, nil
}

func stagePKGPayload(binary *buildArtifact, sourceRoot, payload string) error {
	if binary.thirdPartyLicenseInventory == nil || binary.thirdPartyNoticesFilepath == "" || binary.browserManifest == nil {
		return fmt.Errorf("PKG binary has no complete license, notice and browser build inventory")
	}
	for source, target := range map[string]string{
		binary.filepath:                                                  "bifroest",
		binary.thirdPartyNoticesFilepath:                                 "THIRD_PARTY_NOTICES.txt",
		browserBuildPath(binary):                                         browser.ArchiveFilename,
		filepath.Join(sourceRoot, "README.md"):                           "README.md",
		filepath.Join(sourceRoot, "SECURITY.md"):                         "SECURITY.md",
		filepath.Join(sourceRoot, "contrib/configurations/on-host.yaml"): "configuration.example.yaml",
		filepath.Join(sourceRoot, "contrib/packages/macos/uninstall"):    "uninstall",
	} {
		if err := copyMSIFile(source, filepath.Join(payload, target)); err != nil {
			return err
		}
	}
	for _, file := range []string{"bifroest", "uninstall"} {
		if err := os.Chmod(filepath.Join(payload, file), 0755); err != nil {
			return err
		}
	}
	licenses, err := releaseLicenseFiles(sourceRoot)
	if err != nil {
		return err
	}
	for _, license := range licenses {
		if err := copyMSIFile(license.source, filepath.Join(payload, filepath.FromSlash(license.name))); err != nil {
			return err
		}
	}
	var files []string
	if err := filepath.WalkDir(payload, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !entry.IsDir() {
			relative, err := filepath.Rel(payload, path)
			if err != nil {
				return err
			}
			files = append(files, filepath.ToSlash(relative))
		}
		return nil
	}); err != nil {
		return err
	}
	// Only these package-owned files may be removed by the uninstaller.
	raw, err := json.Marshal(files)
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(payload, "package-files.json"), raw, 0644)
}

func (this *buildPKG) sign(ctx context.Context, a *buildArtifact, stage string) error {
	err := this.binary.withDarwinCertificate(ctx, this.certificate, this.password, this.identity, false, func(_ string) error {
		signed := filepath.Join(stage, "signed.pkg")
		if _, err := runDarwinBuildCommand(ctx, "productsign", "--sign", this.identity, "--timestamp", a.filepath, signed); err != nil {
			return err
		}
		if err := os.Rename(signed, a.filepath); err != nil {
			return err
		}
		output, err := runDarwinBuildCommand(ctx, "pkgutil", "--check-signature", a.filepath)
		if err != nil {
			return err
		}
		if !containsDarwinInstallerIdentity(output, this.identity) {
			return fmt.Errorf("PKG signer does not match configured Developer ID Installer identity")
		}
		return nil
	})
	if err != nil {
		return err
	}
	if err := this.binary.notarizeDarwinFile(ctx, a.filepath, stage); err != nil {
		return err
	}
	for _, action := range []string{"staple", "validate"} {
		if _, err := runDarwinBuildCommand(ctx, "xcrun", "stapler", action, a.filepath); err != nil {
			return err
		}
	}
	status, err := runDarwinBuildCommand(ctx, "spctl", "--status")
	if err != nil {
		return err
	}
	if !strings.Contains(status, "assessments enabled") {
		return fmt.Errorf("gatekeeper assessments must be enabled for PKG verification")
	}
	assessment, err := runDarwinBuildCommand(ctx, "spctl", "--assess", "--type", "install", "--verbose=4", a.filepath)
	if err != nil {
		return err
	}
	if !strings.Contains(assessment, "source=Notarized Developer ID") {
		return fmt.Errorf("gatekeeper did not report a notarized Developer ID for the PKG")
	}
	return nil
}

// Handoff metadata covers the final stapled bytes and both native-scanned SBOMs.
// Linux assembly verifies these; it must never rebuild, re-sign or re-scan a PKG.
type pkgHandoff struct {
	SchemaVersion int               `json:"schemaVersion"`
	Version       string            `json:"version"`
	Revision      string            `json:"revision"`
	Vendor        string            `json:"vendor"`
	BuildTime     time.Time         `json:"buildTime"`
	Platform      string            `json:"platform"`
	Files         map[string]string `json:"files"`
}

func pkgHandoffFiles(a *buildArtifact) []string {
	return []string{a.filepath, a.filepath + ".spdx.json", a.filepath + ".cdx.json"}
}

func savePKGHandoff(a *buildArtifact) error {
	m := pkgHandoff{SchemaVersion: 1, Version: a.version.String(), Revision: a.revision, Vendor: a.vendor, BuildTime: a.time, Platform: a.Platform.String(), Files: map[string]string{}}
	for _, file := range pkgHandoffFiles(a) {
		digest, err := sha256File(file)
		if err != nil {
			return err
		}
		m.Files[filepath.Base(file)] = digest
	}
	raw, err := json.Marshal(m)
	if err != nil {
		return err
	}
	return os.WriteFile(a.filepath+".build.json", raw, 0644)
}

func verifyPKGHandoff(a *buildArtifact) error {
	raw, err := os.ReadFile(a.filepath + ".build.json")
	if err != nil {
		return fmt.Errorf("cannot load PKG handoff: %w", err)
	}
	var m pkgHandoff
	if err := json.Unmarshal(raw, &m); err != nil {
		return err
	}
	if m.SchemaVersion != 1 || m.Version != a.version.String() || m.Revision != a.revision || m.Vendor != a.vendor || !m.BuildTime.Equal(a.time) || m.Platform != a.Platform.String() || len(m.Files) != 3 {
		return fmt.Errorf("PKG handoff does not match build")
	}
	for _, file := range pkgHandoffFiles(a) {
		info, err := os.Lstat(file)
		if err != nil || !info.Mode().IsRegular() {
			return fmt.Errorf("PKG handoff is not a regular file: %s", file)
		}
		digest, err := sha256File(file)
		if err != nil || m.Files[filepath.Base(file)] != digest {
			return fmt.Errorf("PKG handoff digest mismatch: %s", file)
		}
	}
	return nil
}

func validateDarwinMachO(a *buildArtifact) error {
	f, err := macho.Open(a.filepath)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	var expected macho.Cpu
	switch a.Arch {
	case sys.ArchArm64:
		expected = macho.CpuArm64
	case sys.ArchAmd64:
		expected = macho.CpuAmd64
	default:
		return fmt.Errorf("unsupported PKG Mach-O architecture: %s", a.Arch)
	}
	if f.Type != macho.TypeExec || f.Cpu != expected {
		return fmt.Errorf("PKG payload has wrong Mach-O type or architecture")
	}
	return nil
}
