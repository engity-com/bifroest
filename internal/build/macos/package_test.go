// SPDX-License-Identifier: Apache-2.0

package macos

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/xml"
	"errors"
	"image/png"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestNativePackageConstructionNeverInstallsOrRebuilds(t *testing.T) {
	for _, architecture := range []string{"amd64", "arm64"} {
		t.Run(architecture, func(t *testing.T) {
			r := BuildRequest{Stage: t.TempDir(), Output: filepath.Join(t.TempDir(), "product.pkg"), Source: "../../../contrib/packages/macos", Version: "1.2.1023", Architecture: architecture}
			var calls [][]string
			require.NoError(t, compile(t.Context(), r, func(_ context.Context, tool string, args ...string) error {
				calls = append(calls, append([]string{tool}, args...))
				return nil
			}))
			require.Len(t, calls, 5)
			for i, call := range calls {
				if i < 4 {
					require.Equal(t, "pkgbuild", call[0])
				} else {
					require.Equal(t, "productbuild", call[0])
				}
				for _, forbidden := range []string{"installer", "launchctl", "go", "mise", "bash", "sh", "codesign"} {
					require.NotEqual(t, forbidden, call[0])
				}
			}
			require.Contains(t, calls[0], "recommended", "native Installer maps ownership to the selected domain")
			require.Contains(t, calls[1], "com.engity.bifroest.pkg.service")
			require.Contains(t, calls[2], "com.engity.bifroest.pkg.start")
			require.Contains(t, calls[3], "com.engity.bifroest.pkg.remove")
			require.Contains(t, calls[3], "--nopayload")
			require.NotContains(t, calls[3], "--root")
			raw, err := os.ReadFile(filepath.Join(r.Stage, "Distribution.xml"))
			require.NoError(t, err)
			require.NotContains(t, string(raw), "@VERSION@")
			require.NotContains(t, string(raw), "@ARCH@")
			require.Contains(t, string(raw), `enable_currentUserHome="true"`)
			require.Contains(t, string(raw), `enable_localSystem="true"`)
			require.Contains(t, string(raw), `id="service" title="Install the system SSH service (system installation only)" start_selected="false"`)
			require.Contains(t, string(raw), `<volume-check script="true">`)
			require.NotContains(t, string(raw), `<line choice="service"><line`)
			decoder := xml.NewDecoder(strings.NewReader(string(raw)))
			for {
				_, err := decoder.Token()
				if err == io.EOF {
					break
				}
				require.NoError(t, err)
			}
		})
	}
}

func TestConstructionPropagatesToolFailure(t *testing.T) {
	rejected := errors.New("rejected")
	err := compile(t.Context(), BuildRequest{Stage: t.TempDir(), Source: "../../../contrib/packages/macos", Architecture: "arm64"}, func(context.Context, string, ...string) error { return rejected })
	require.ErrorIs(t, err, rejected)
}

func TestInstallerArtworkUsesNativeLightAndDarkBackgroundsWithoutCoveringTheUI(t *testing.T) {
	type background struct {
		File      string `xml:"file,attr"`
		MimeType  string `xml:"mime-type,attr"`
		Alignment string `xml:"alignment,attr"`
		Scaling   string `xml:"scaling,attr"`
	}
	var distribution struct {
		Light []background `xml:"background"`
		Dark  []background `xml:"background-darkAqua"`
	}
	raw, err := os.ReadFile("../../../contrib/packages/macos/Distribution.xml")
	require.NoError(t, err)
	require.NoError(t, xml.Unmarshal(raw, &distribution))
	want := []background{{File: "Background.png", MimeType: "image/png", Alignment: "bottomleft", Scaling: "none"}}
	require.Equal(t, want, distribution.Light)
	require.Equal(t, want, distribution.Dark)

	raw, err = os.ReadFile("../../../contrib/packages/macos/Background.png")
	require.NoError(t, err)
	artwork, err := png.Decode(bytes.NewReader(raw))
	require.NoError(t, err)
	require.Equal(t, 1240, artwork.Bounds().Dx())
	require.Equal(t, 836, artwork.Bounds().Dy())
	visible := 0
	for y := range artwork.Bounds().Dy() {
		for x := range artwork.Bounds().Dx() {
			_, _, _, alpha := artwork.At(x, y).RGBA()
			if alpha == 0 {
				continue
			}
			visible++
			// Only the lower-left margin may contain the logo. The native
			// navigation above it and all text to its right stay untouched.
			require.Less(t, x, 320)
			require.GreaterOrEqual(t, y, 560)
		}
	}
	require.Greater(t, visible, 1000)

	// 144 DPI gives the 2x PNG a 620x418 point size in AppKit, rather than
	// treating its physical pixels as an oversized 1x background.
	densityFound := false
	for offset := 8; offset+12 <= len(raw); {
		size := int(binary.BigEndian.Uint32(raw[offset : offset+4]))
		require.LessOrEqual(t, offset+12+size, len(raw))
		if string(raw[offset+4:offset+8]) == "pHYs" {
			require.Equal(t, 9, size)
			require.Equal(t, uint32(5669), binary.BigEndian.Uint32(raw[offset+8:offset+12]))
			require.Equal(t, uint32(5669), binary.BigEndian.Uint32(raw[offset+12:offset+16]))
			require.Equal(t, byte(1), raw[offset+16])
			densityFound = true
		}
		offset += 12 + size
	}
	require.True(t, densityFound, "preserve the PNG's physical display size")
}

func TestInstallerHooksOnlyDispatchFixedGoOperations(t *testing.T) {
	for name, operation := range map[string]string{
		"core/postinstall":    ".internal setup postinstall",
		"service/postinstall": "service install --prepare-environment --enabled=false --start=false",
		"start/postinstall":   "service install --prepare-environment --enabled=true --start=true",
		"uninstall":           ".internal setup uninstall",
	} {
		raw, err := os.ReadFile(filepath.Join("../../../contrib/packages/macos", name))
		require.NoError(t, err)
		require.Contains(t, string(raw), "exec ")
		require.Contains(t, string(raw), "bifroest")
		require.Contains(t, string(raw), operation)
		require.NotContains(t, string(raw), " package ")
		for _, forbidden := range []string{"curl", "wget", "eval", "sudo", "systemsetup", "rm -rf"} {
			require.NotContains(t, string(raw), forbidden)
		}
	}
	for _, name := range []string{"service", "start"} {
		raw, err := os.ReadFile(filepath.Join("../../../contrib/packages/macos", name, "preinstall"))
		require.NoError(t, err)
		require.Contains(t, string(raw), `id -u)" -eq 0`)
		require.Contains(t, string(raw), `"${2%/}" = ""`)
	}
	raw, err := os.ReadFile("../../../contrib/packages/macos/core/preinstall")
	require.NoError(t, err)
	require.Contains(t, string(raw), `/usr/bin/find -P "$directory"`)
	require.Contains(t, string(raw), "-acl")
	require.Contains(t, string(raw), "-links +1")
}

func TestNativeUnsignedPKGConstructionAndExpansionWithoutInstallation(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("Apple's native package tools require macOS")
	}
	stage := t.TempDir()
	target := filepath.Join(stage, "payload", filepath.FromSlash(BinaryPath))
	require.NoError(t, os.MkdirAll(filepath.Dir(target), 0755))
	require.NoError(t, os.WriteFile(target, []byte("construction fixture; never executed"), 0755))
	output := filepath.Join(stage, "fixture.pkg")
	require.NoError(t, Compile(t.Context(), BuildRequest{Stage: stage, Output: output, Version: "1.2.1023", Architecture: "arm64", Source: "../../../contrib/packages/macos"}))
	expanded := filepath.Join(stage, "expanded")
	require.NoError(t, Extract(t.Context(), output, expanded))
	require.FileExists(t, filepath.Join(expanded, "core.pkg", "Payload", filepath.FromSlash(BinaryPath)))
	require.FileExists(t, filepath.Join(expanded, "service.pkg", "Scripts", "postinstall"))
	require.FileExists(t, filepath.Join(expanded, "start.pkg", "Scripts", "postinstall"))
	require.FileExists(t, filepath.Join(expanded, "remove.pkg", "Scripts", "postinstall"))
	require.NoFileExists(t, filepath.Join(expanded, "remove.pkg", "Payload", filepath.FromSlash(BinaryPath)))
	expected, err := os.ReadFile("../../../contrib/packages/macos/Background.png")
	require.NoError(t, err)
	actual, err := os.ReadFile(filepath.Join(expanded, "Resources", "Background.png"))
	require.NoError(t, err)
	require.Equal(t, expected, actual, "the native PKG must contain the artwork before signing")
	t.Run("read-only-removal-choice", func(t *testing.T) {
		testNativeRemovalChoiceWithoutInstalling(t, output)
	})
}
