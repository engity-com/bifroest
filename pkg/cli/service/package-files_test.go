package service

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/stretchr/testify/require"
)

func writeTestPackageInventory(t *testing.T, directory string, files []string) {
	t.Helper()
	raw, err := json.Marshal(files)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(directory, packageFileInventory), raw, 0600))
}

func TestPackageRemovalPreservesUnknownFilesAndDirectories(t *testing.T) {
	directory := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(directory, "licenses", "component"), 0755))
	require.NoError(t, os.Mkdir(filepath.Join(directory, "user-added-empty"), 0755))
	for _, name := range []string{"bifroest", "licenses/component/LICENSE", "custom.txt"} {
		require.NoError(t, os.WriteFile(filepath.Join(directory, name), []byte(name), 0600))
	}
	writeTestPackageInventory(t, directory, []string{"bifroest", "licenses/component/LICENSE", "already-removed/file.txt"})
	files, err := readPackageFileInventory(directory)
	require.NoError(t, err)
	require.NoError(t, removePackageFiles(directory, files))
	require.NoFileExists(t, filepath.Join(directory, "bifroest"))
	require.NoFileExists(t, filepath.Join(directory, packageFileInventory))
	require.NoDirExists(t, filepath.Join(directory, "licenses"))
	require.FileExists(t, filepath.Join(directory, "custom.txt"))
	require.DirExists(t, filepath.Join(directory, "user-added-empty"))
}

func TestPackageInventoryRejectsNoncanonicalAndEscapingPathsBeforeDeletion(t *testing.T) {
	for _, name := range []string{"", ".", "..", "../foreign", "/absolute", "a/..", "a/../b", "a/./b", "a//b", "a/", `a\b`, packageFileInventory, "bifroest"} {
		t.Run(name, func(t *testing.T) {
			directory := t.TempDir()
			binary := filepath.Join(directory, "bifroest")
			require.NoError(t, os.WriteFile(binary, []byte("retained"), 0600))
			files := []string{"bifroest", name}
			writeTestPackageInventory(t, directory, files)
			_, err := readPackageFileInventory(directory)
			require.ErrorContains(t, err, "invalid package file inventory entry")
			require.Error(t, removePackageFiles(directory, files))
			require.FileExists(t, binary)
		})
	}
}

func TestPackageInventoryRejectsDirectories(t *testing.T) {
	directory := t.TempDir()
	require.NoError(t, os.Mkdir(filepath.Join(directory, "not-a-file"), 0755))
	writeTestPackageInventory(t, directory, []string{"not-a-file"})
	_, err := readPackageFileInventory(directory)
	require.ErrorContains(t, err, "expected package file")
	require.DirExists(t, filepath.Join(directory, "not-a-file"))
}

func TestPackageInventoryNeverTraversesSymlinks(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink fixture requires Windows developer privileges")
	}
	directory, foreign := t.TempDir(), t.TempDir()
	foreignFile := filepath.Join(foreign, "retained")
	require.NoError(t, os.WriteFile(foreignFile, []byte("retained"), 0600))
	require.NoError(t, os.Symlink(foreign, filepath.Join(directory, "licenses")))
	writeTestPackageInventory(t, directory, []string{"licenses/retained"})
	_, err := readPackageFileInventory(directory)
	require.ErrorContains(t, err, "unsafe package directory")
	require.Error(t, removePackageFiles(directory, []string{"licenses/retained"}))
	require.FileExists(t, foreignFile)

	// A symlink replacing an owned leaf is removed, not followed.
	require.NoError(t, os.Symlink(foreignFile, filepath.Join(directory, "bifroest")))
	writeTestPackageInventory(t, directory, []string{"bifroest"})
	files, err := readPackageFileInventory(directory)
	require.NoError(t, err)
	require.NoError(t, removePackageFiles(directory, files))
	require.FileExists(t, foreignFile)

	// The inventory itself must never be a symlink.
	require.NoError(t, os.Symlink(foreignFile, filepath.Join(directory, packageFileInventory)))
	_, err = readPackageFileInventory(directory)
	require.ErrorContains(t, err, "inventory must be a regular file")
}
