// SPDX-License-Identifier: Apache-2.0

package windows

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestSigningLibraryIsResolvedFromMisePATHWithoutConfiguration(t *testing.T) {
	first, client := t.TempDir(), t.TempDir()
	t.Setenv("BIFROEST_AZURE_SIGNING_DLIB", "")
	t.Setenv("PATH", first+string(os.PathListSeparator)+client)
	expected := filepath.Join(client, "Azure.CodeSigning.Dlib.dll")
	require.NoError(t, os.WriteFile(expected, []byte("native signing client"), 0600))
	actual, err := signingLibrary()
	require.NoError(t, err)
	require.Equal(t, expected, actual)
}

func TestSigningLibraryOverrideIsOptionalAndFailsClosed(t *testing.T) {
	client, override := t.TempDir(), t.TempDir()
	t.Setenv("PATH", client)
	require.NoError(t, os.WriteFile(filepath.Join(client, "Azure.CodeSigning.Dlib.dll"), []byte("on PATH"), 0600))
	file := filepath.Join(override, "custom.dll")
	require.NoError(t, os.WriteFile(file, []byte("override"), 0600))
	t.Setenv("BIFROEST_AZURE_SIGNING_DLIB", file)
	actual, err := signingLibrary()
	require.NoError(t, err)
	require.Equal(t, file, actual)
	for _, invalid := range []string{override, filepath.Join(override, "missing.dll")} {
		t.Setenv("BIFROEST_AZURE_SIGNING_DLIB", invalid)
		_, err := signingLibrary()
		require.ErrorIs(t, err, ErrUnavailable, "a broken override must not select a different client")
	}
}

func TestSigningLibraryDoesNotSearchTheWorkingDirectory(t *testing.T) {
	directory := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(directory, "Azure.CodeSigning.Dlib.dll"), []byte("not trusted"), 0600))
	t.Chdir(directory)
	t.Setenv("BIFROEST_AZURE_SIGNING_DLIB", "")
	t.Setenv("PATH", "."+string(os.PathListSeparator))
	_, err := signingLibrary()
	require.ErrorIs(t, err, ErrUnavailable)
}
