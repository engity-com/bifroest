// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	bib "github.com/engity-com/bifroest/internal/build"
	"github.com/engity-com/bifroest/internal/build/browser"
	"github.com/engity-com/bifroest/pkg/sys"
	"github.com/stretchr/testify/require"
)

func testPKGArtifacts(t *testing.T) (*build, buildArtifacts) {
	t.Helper()
	b, bc := testReleaseManifestBuild(t)
	p := &bib.Platform{Os: sys.OsDarwin, Arch: sys.ArchArm64, Edition: sys.EditionGeneric}
	pkg := testReleaseManifestFile(t, bc, p, buildArtifactTypePKG, p.FilenamePrefix(b.prefix)+".pkg", "final signed and stapled PKG", nil)
	digest, err := sha256File(pkg.filepath)
	require.NoError(t, err)
	result := buildArtifacts{pkg}
	for _, format := range []struct{ name, suffix string }{{"spdx-2.3", ".spdx.json"}, {"cyclonedx-1.6", ".cdx.json"}} {
		result = append(result, testReleaseManifestFile(t, bc, p, buildArtifactTypeSbom, pkg.name()+format.suffix, format.name, &buildArtifactSbom{
			format: format.name, subjectType: buildArtifactTypePKG, subjectName: pkg.name(), subjectMediaType: pkg.mediaType(), subjectDigest: digest,
		}))
	}
	return b, result
}

func TestPKGManifestAndSbomsUseFinalStapledDigest(t *testing.T) {
	b, artifacts := testPKGArtifacts(t)
	result, err := b.releaseManifest.create(t.Context(), artifacts, false)
	require.NoError(t, err)
	raw, err := os.ReadFile(result[len(result)-1].filepath)
	require.NoError(t, err)
	var m releaseManifest
	require.NoError(t, json.Unmarshal(raw, &m))
	require.Equal(t, artifacts[0].name(), m.Variants[0].Installer)
	require.Equal(t, "application/vnd.apple.installer+xml", artifacts[0].mediaType())
	require.Equal(t, artifacts[1].name(), m.Variants[0].Sboms.Installer.Spdx)
	require.NoError(t, os.WriteFile(artifacts[0].filepath, []byte("changed staple"), 0600))
	_, err = b.releaseManifest.create(t.Context(), artifacts, false)
	require.ErrorContains(t, err, "installer digest and SBOM subject digest differ")
}

func TestPKGHandoffRejectsMutationOfEveryTransferredFile(t *testing.T) {
	for _, suffix := range []string{"", ".spdx.json", ".cdx.json"} {
		t.Run(suffix, func(t *testing.T) {
			_, artifacts := testPKGArtifacts(t)
			a := artifacts[0]
			require.NoError(t, savePKGHandoff(a))
			require.NoError(t, verifyPKGHandoff(a))
			require.NoError(t, os.WriteFile(a.filepath+suffix, []byte("changed"), 0600))
			require.ErrorContains(t, verifyPKGHandoff(a), "digest mismatch")
		})
	}
}

func TestPKGAssemblyReusesNativePackagesAndSbomsWithoutTools(t *testing.T) {
	t.Setenv("GITHUB_ACTIONS", "true")
	t.Setenv("PATH", t.TempDir())
	b, artifacts := testPKGArtifacts(t)
	b.binary.sign, b.binaryMode = true, binaryUseExisting
	a := artifacts[0]
	b.buildContextP.Store(a.buildContext)
	require.NoError(t, savePKGHandoff(a))
	binary := &buildArtifact{Platform: a.Platform, buildContext: a.buildContext, thirdPartyLicenseInventory: testThirdPartyLicenseInventory()}
	loaded, err := b.pkg.create(t.Context(), binary)
	require.NoError(t, err)
	require.Equal(t, a.filepath, loaded.filepath)
	sboms, err := b.sbom.createForArtifact(t.Context(), loaded)
	require.NoError(t, err)
	require.Len(t, sboms, 2)
	for _, sbom := range sboms {
		require.Equal(t, buildArtifactTypePKG, sbom.sbom.subjectType)
	}
	require.NoError(t, os.Remove(a.filepath+".build.json"))
	_, err = b.pkg.create(t.Context(), binary)
	require.ErrorContains(t, err, "cannot load PKG handoff")
}

func TestPKGPreparedHandoffRequiresBothSbomFormats(t *testing.T) {
	b, artifacts := testPKGArtifacts(t)
	b.oses, b.archs, b.editions = sys.Oses{sys.OsDarwin}, sys.Archs{sys.ArchArm64}, sys.Editions{sys.EditionGeneric}
	plan := preparedPackages{Stages: buildStages{buildStagePKG, buildStageSbom}}
	for _, a := range artifacts {
		plan.Artifacts = append(plan.Artifacts, preparedPackageArtifact{Type: a.t, Platform: preparedPackagePlatform(*a.Platform), Filename: a.name()})
	}
	require.NoError(t, b.validatePreparedPackageArtifacts(plan))
	plan.Artifacts = plan.Artifacts[:2]
	require.ErrorContains(t, b.validatePreparedPackageArtifacts(plan), "PKG SBOM")
}

func TestPKGOnlySupportsNativeGenericMacArchitectures(t *testing.T) {
	for _, os := range sys.AllOsVariants() {
		for _, arch := range sys.AllArchVariants() {
			p := &bib.Platform{Os: os, Arch: arch, Edition: sys.EditionGeneric}
			require.Equal(t, os == sys.OsDarwin && (arch == sys.ArchAmd64 || arch == sys.ArchArm64), supportsPKG(p))
			p.Testing = true
			require.False(t, supportsPKG(p))
		}
	}
}

func TestPKGSecretsAreScopedToTheExistingNativeJob(t *testing.T) {
	raw, err := os.ReadFile("../../.github/workflows/build.yml")
	require.NoError(t, err)
	for _, entry := range []string{
		"BIFROEST_DARWIN_INSTALLER_CERTIFICATE: ${{ secrets.MACOS_DEVELOPER_ID_INSTALLER_CERTIFICATE }}",
		"BIFROEST_DARWIN_INSTALLER_CERTIFICATE_PASSWORD: ${{ secrets.MACOS_DEVELOPER_ID_INSTALLER_CERTIFICATE_PASSWORD }}",
		"BIFROEST_DARWIN_INSTALLER_SIGNING_IDENTITY: ${{ vars.MACOS_INSTALLER_SIGNING_IDENTITY }}",
	} {
		require.Contains(t, string(raw), entry)
	}
	require.NotContains(t, string(raw), "macos-packages:")
	require.Contains(t, secretEnvironmentNames, darwinInstallerCertificateEnvironment)
	require.Contains(t, secretEnvironmentNames, darwinInstallerPasswordEnvironment)
}

func TestDarwinSignerFailureNeverLeaksImportPassword(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX fixture")
	}
	directory := t.TempDir()
	t.Setenv("PATH", directory+string(os.PathListSeparator)+os.Getenv("PATH"))
	require.NoError(t, os.WriteFile(filepath.Join(directory, "security"), []byte("#!/bin/sh\nprintf '%s\\n' \"$*\" >&2\nexit 1\n"), 0755))
	_, err := runDarwinBuildCommand(t.Context(), "security", "import", "certificate", "-P", "DO-NOT-LOG-ME")
	require.Error(t, err)
	require.NotContains(t, err.Error(), "DO-NOT-LOG-ME")
}

func TestInstallerIdentityComparisonIsExact(t *testing.T) {
	identity := "Developer ID Installer: Engity GmbH (TEAMID)"
	require.True(t, containsDarwinInstallerIdentity("   1. "+identity+"\n", identity))
	require.False(t, containsDarwinInstallerIdentity("   1. "+identity+" impostor\n", identity))
	require.False(t, containsDarwinInstallerIdentity("   2. "+identity+"\n", identity))
	require.False(t, containsDarwinInstallerIdentity("   1. "+identity+"\n", strings.Replace(identity, "Installer", "Application", 1)))
}

func TestPKGSigningNotarizationAndStaplingOrderWithoutAppleCredentials(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX fixtures")
	}
	for _, status := range []string{"Accepted", "Invalid"} {
		t.Run(status, func(t *testing.T) {
			tools := t.TempDir()
			logFile := filepath.Join(tools, "commands.log")
			t.Setenv("PATH", tools+string(os.PathListSeparator)+os.Getenv("PATH"))
			t.Setenv("DARWIN_COMMAND_LOG", logFile)
			writeDarwinTestCommand(t, tools, "security", `if test "$1" = list-keychains && test "$#" -eq 3; then echo '"/Users/fixture/login.keychain-db"'; elif test "$1" = find-identity; then echo '"Developer ID Installer: Engity GmbH (TEAMID)"'; fi`)
			writeDarwinTestCommand(t, tools, "productsign", `cp "$4" "$5"; printf '|signed' >> "$5"`)
			writeDarwinTestCommand(t, tools, "pkgutil", `echo '    1. Developer ID Installer: Engity GmbH (TEAMID)'`)
			writeDarwinTestCommand(t, tools, "xcrun", `if test "$1" = notarytool; then printf '{"id":"fixture","status":"`+status+`"}\n'; elif test "$2" = staple; then printf '|stapled' >> "$3"; fi`)
			writeDarwinTestCommand(t, tools, "spctl", `if test "$1" = --status; then echo 'assessments enabled'; else echo 'source=Notarized Developer ID'; fi`)
			b, artifacts := testPKGArtifacts(t)
			b.pkg.identity = "Developer ID Installer: Engity GmbH (TEAMID)"
			b.pkg.certificate = base64.StdEncoding.EncodeToString([]byte("fixture, not a certificate"))
			b.pkg.password = "fixture-password"
			b.binary.darwinNotaryKey = "fixture, not a key"
			b.binary.darwinNotaryKeyId, b.binary.darwinNotaryIssuer = "KEYID", "ISSUER"
			stage := t.TempDir()
			err := b.pkg.sign(t.Context(), artifacts[0], stage)
			log, readErr := os.ReadFile(logFile)
			require.NoError(t, readErr)
			commands := string(log)
			require.Contains(t, commands, "security list-keychains -d user -s /Users/fixture/login.keychain-db")
			require.Contains(t, commands, "security delete-keychain")
			require.NoFileExists(t, filepath.Join(stage, "notary-api-key.p8"))
			if status == "Invalid" {
				require.ErrorContains(t, err, `notarization "fixture" finished with status "Invalid"`)
				require.NotContains(t, commands, "stapler")
				return
			}
			require.NoError(t, err)
			previous := -1
			for _, command := range []string{"productsign --sign", "pkgutil --check-signature", "xcrun notarytool submit", "xcrun stapler staple", "xcrun stapler validate", "spctl --assess --type install"} {
				index := strings.Index(commands, command)
				require.Greater(t, index, previous, command)
				previous = index
			}
			raw, err := os.ReadFile(artifacts[0].filepath)
			require.NoError(t, err)
			require.True(t, strings.HasSuffix(string(raw), "|signed|stapled"))
			require.NoError(t, savePKGHandoff(artifacts[0]))
			require.NoError(t, verifyPKGHandoff(artifacts[0]))
		})
	}
}

func TestPKGPayloadContainsTheOriginalBinaryAndItsBrowserInventoryWithoutRebuilding(t *testing.T) {
	_, bc := testReleaseManifestBuild(t)
	p := &bib.Platform{Os: sys.OsDarwin, Arch: sys.ArchArm64, Edition: sys.EditionGeneric}
	binary := testReleaseManifestFile(t, bc, p, buildArtifactTypeBinary, "bifroest", "original signed binary fixture", nil)
	notice := testReleaseManifestFile(t, bc, p, buildArtifactTypeNotice, "notices.txt", "original notices fixture", nil)
	binary.thirdPartyNoticesFilepath = notice.filepath
	binary.thirdPartyLicenseInventory = testThirdPartyLicenseInventory()
	testBrowserManifest(t, binary)
	// No command, compiler, frontend or native packaging tool is available.
	t.Setenv("PATH", t.TempDir())
	payload := filepath.Join(t.TempDir(), "payload")
	require.NoError(t, stagePKGPayload(binary, "../..", payload))
	for name, content := range map[string]string{
		"bifroest":                "original signed binary fixture",
		"THIRD_PARTY_NOTICES.txt": "original notices fixture",
		browser.ArchiveFilename:   string(binary.browserManifestRaw),
	} {
		raw, err := os.ReadFile(filepath.Join(payload, name))
		require.NoError(t, err)
		require.Equal(t, content, string(raw))
	}
	raw, err := os.ReadFile(filepath.Join(payload, "package-files.json"))
	require.NoError(t, err)
	var inventory []string
	require.NoError(t, json.Unmarshal(raw, &inventory))
	for _, name := range []string{"bifroest", "uninstall", "README.md", "SECURITY.md", "LICENSE", "THIRD_PARTY_NOTICES.txt", browser.ArchiveFilename, "configuration.example.yaml"} {
		require.Contains(t, inventory, name)
	}
	require.NotContains(t, inventory, "package-files.json")
	binary.browserManifest = nil
	require.ErrorContains(t, stagePKGPayload(binary, "../..", t.TempDir()), "no complete")
}
