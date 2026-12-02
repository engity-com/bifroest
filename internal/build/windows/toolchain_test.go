// SPDX-License-Identifier: Apache-2.0

package windows

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestUnavailableIsDistinctFromAnExecutionFailure(t *testing.T) {
	t.Setenv("BIFROEST_SEVENZIP", filepath.Join(t.TempDir(), "missing-7zip"))
	t.Setenv("BIFROEST_WIX", filepath.Join(t.TempDir(), "missing-wix"))
	err := Extract(t.Context(), "package.msi", t.TempDir())
	require.ErrorIs(t, err, ErrUnavailable)
	if runtime.GOOS != "windows" {
		_, err := Wix()
		require.ErrorIs(t, err, ErrUnavailable)
		require.ErrorIs(t, Inspect("unused.msi", ""), ErrUnavailable)
	}
}

func TestSigningWithoutConfigurationDoesNotContactAzure(t *testing.T) {
	for _, name := range []string{"BIFROEST_AZURE_SIGNING_ENDPOINT", "BIFROEST_AZURE_SIGNING_ACCOUNT", "BIFROEST_AZURE_SIGNING_PROFILE", "BIFROEST_AZURE_SIGNING_SUBJECT"} {
		t.Setenv(name, "")
	}
	err := SigningFromEnvironment().Sign(context.Background(), "unused.exe")
	require.ErrorIs(t, err, ErrUnavailable)
}

func TestAzureSigningConfigurationUsesProviderScopedVariables(t *testing.T) {
	t.Setenv("BIFROEST_AZURE_SIGNING_ENDPOINT", "https://azure-signing.invalid")
	t.Setenv("BIFROEST_AZURE_SIGNING_ACCOUNT", "account")
	t.Setenv("BIFROEST_AZURE_SIGNING_PROFILE", "profile")
	t.Setenv("BIFROEST_AZURE_SIGNING_SUBJECT", "CN=Publisher")
	require.Equal(t, Signing{
		Endpoint: "https://azure-signing.invalid", Account: "account",
		Profile: "profile", Subject: "CN=Publisher",
	}, SigningFromEnvironment())
}

func TestNativeSignatureVerificationRejectsUnsignedInput(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("requires native Windows")
	}
	file := filepath.Join(t.TempDir(), "unsigned.exe")
	require.NoError(t, os.WriteFile(file, []byte("not an Authenticode-signed executable"), 0600))
	require.Error(t, verifySignature(file, "CN=must-not-be-accepted"))
}

func TestExtractionRejectsNonemptyDestination(t *testing.T) {
	directory := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(directory, "existing"), []byte("keep"), 0600))
	err := Extract(t.Context(), "unused.msi", directory)
	require.ErrorContains(t, err, "must be empty")
	require.False(t, errors.Is(err, ErrUnavailable))
}

// Explicit opt-in; this opens/costs a local working copy, never installs it.
func TestNativeMSIInspection(t *testing.T) {
	source := os.Getenv("BIFROEST_TEST_MSI")
	if source == "" || runtime.GOOS != "windows" {
		t.Skip("set BIFROEST_TEST_MSI on Windows to inspect a compiled installer")
	}
	file := filepath.Join(t.TempDir(), "package.msi")
	require.NoError(t, copyFile(source, file))
	require.NoError(t, Inspect(file, ""))
}

func TestNativeMSIExtraction(t *testing.T) {
	source := os.Getenv("BIFROEST_TEST_MSI")
	if source == "" || runtime.GOOS != "windows" {
		t.Skip("set BIFROEST_TEST_MSI on Windows with WiX on PATH")
	}
	output := t.TempDir()
	require.NoError(t, Extract(t.Context(), source, output))
	raw, err := os.ReadFile(filepath.Join(output, "BifroestExe"))
	require.NoError(t, err)
	require.Greater(t, len(raw), 2)
	require.Equal(t, "MZ", string(raw[:2]))
}
