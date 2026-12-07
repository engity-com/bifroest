// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	cli "github.com/echocat/cli4g"
	"github.com/stretchr/testify/require"

	bib "github.com/engity-com/bifroest/internal/build"
	"github.com/engity-com/bifroest/internal/build/signing"
	"github.com/engity-com/bifroest/pkg/sys"
)

func TestSigningIsOneExplicitPlatformIndependentSwitch(t *testing.T) {
	for _, test := range []struct {
		name, environment string
		flags             []string
		want              bool
	}{
		{name: "default"},
		{name: "flag", flags: []string{"--sign"}, want: true},
		{name: "environment", environment: "true", want: true},
		{name: "explicit disable", environment: "true", flags: []string{"--no-sign"}},
		{name: "explicit false", environment: "true", flags: []string{"--sign=false"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Setenv("BIFROEST_SIGN", test.environment)
			t.Setenv("BIFROEST_AZURE_SIGNING_ACCOUNT", "configured")
			t.Setenv("BIFROEST_DARWIN_SIGNING_IDENTITY", "configured")
			b := newBase().build
			app := cli.NewSimpleApplication("build").WithErrorHandlerEnabled(false).
				WithCommand(buildCommand("check", "Parse only; never build or sign", b, func(context.Context) error { return nil }))
			err := app.CreateParseAndExecute(t.Context(), nil, append([]string{"check"}, test.flags...)...)
			require.NoError(t, err)
			require.Equal(t, test.want, b.binary.sign)
			if !test.want {
				require.NoError(t, b.binary.signWindowsFile(t.Context(), "not-an-executable"))
			}
		})
	}
}

func TestCIBinaryBuildSelectsNativeMSIAndAssemblyReusesPackages(t *testing.T) {
	for _, ci := range []string{"", "true"} {
		for _, sign := range []bool{false, true} {
			t.Setenv("GITHUB_ACTIONS", ci)
			b, context := testReleaseManifestBuild(t)
			b.binary.sign = sign
			b.versionP.Store(&context.version)
			stages := b.binaryBuildStages()
			require.True(t, stages.contains(buildStageBinary))
			require.Equal(t, ci == "true" && sign && runtime.GOOS == "windows", stages.contains(buildStageMSI))
			require.Equal(t, ci == "true" && sign && runtime.GOOS == "darwin", stages.contains(buildStagePKG))
			require.Equal(t, stages.contains(buildStagePKG), stages.contains(buildStageSbom))
			require.False(t, stages.contains(buildStageArchive), "only assemble creates archives")
			require.False(t, b.reuseCIPackages())
			b.binaryMode = binaryUseExisting
			require.Equal(t, ci == "true" && sign, b.reuseCIPackages())
			stages, err := b.resolveStages(t.Context())
			require.NoError(t, err)
			require.Equal(t, ci == "true" && sign, stages.contains(buildStageMSI))
		}
	}
}

func TestCIRejectsUnauthorizedSigningBeforeBuilding(t *testing.T) {
	t.Setenv("GITHUB_ACTIONS", "true")
	t.Setenv("GITHUB_EVENT_NAME", "pull_request")
	t.Setenv("GITHUB_REPOSITORY", "engity-com/bifroest")
	file := filepath.Join(t.TempDir(), "event.json")
	require.NoError(t, os.WriteFile(file, []byte(`{"pull_request":{"head":{"repo":{"full_name":"someone/fork"}}}}`), 0600))
	t.Setenv("GITHUB_EVENT_PATH", file)
	b := newBase().build
	b.binary.sign = true
	require.ErrorIs(t, b.runBuild(t.Context()), signing.ErrNotAllowed)
}

func TestCIAssemblyDoesNotResignOrRebuildNativePackages(t *testing.T) {
	t.Setenv("GITHUB_ACTIONS", "true")
	t.Setenv("PATH", t.TempDir()) // no compiler, Azure CLI, SignTool or WiX
	b, bc := testReleaseManifestBuild(t)
	b.binaryMode, b.binary.sign = binaryUseExisting, true
	b.rawStages = buildStages{buildStageMSI}
	b.buildContextP.Store(bc)
	p := &bib.Platform{Os: sys.OsWindows, Arch: sys.ArchAmd64, Edition: sys.EditionGeneric}
	prefix := p.FilenamePrefix(b.prefix)
	binary := testReleaseManifestFile(t, bc, p, buildArtifactTypeBinary, prefix+".exe", "final EXE from native job", nil)
	notice := testReleaseManifestFile(t, bc, p, buildArtifactTypeNotice, prefix+".third-party-notices.txt", "notices", nil)
	binary.thirdPartyNoticesFilepath, binary.thirdPartyLicenseInventory = notice.filepath, testThirdPartyLicenseInventory()
	testBrowserManifest(t, binary)
	require.NoError(t, b.binary.save(binary, notice))
	msi := testReleaseManifestFile(t, bc, p, buildArtifactTypeMSI, prefix+".msi", "final MSI from native job", nil)
	before := map[string][]byte{}
	for _, file := range []string{binary.filepath, b.binary.metadataFilepath(binary), msi.filepath} {
		raw, err := os.ReadFile(file)
		require.NoError(t, err)
		before[file] = raw
	}
	artifacts, err := b.buildSingle(t.Context(), p)
	require.NoError(t, err, "assembly must not even validate PE inputs for signing or invoke a packager")
	defer func() { require.NoError(t, artifacts.Close()) }()
	require.Len(t, artifacts, 3)
	for file, expected := range before {
		actual, err := os.ReadFile(file)
		require.NoError(t, err)
		require.Equal(t, expected, actual)
	}
	require.NoError(t, os.Remove(msi.filepath))
	_, err = b.buildSingle(t.Context(), p)
	require.ErrorContains(t, err, "cannot load MSI handoff", "missing same-run packages fail instead of being silently rebuilt")
}
