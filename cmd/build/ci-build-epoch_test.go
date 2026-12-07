package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/engity-com/bifroest/internal/sourcebundle"
)

func TestWriteBuildEpoch(t *testing.T) {
	for _, epoch := range []int64{0, 1234567890} {
		t.Run(strconv.FormatInt(epoch, 10), func(t *testing.T) {
			root := t.TempDir()
			testWriteFile(t, root, "go.mod", "module example.org/project\n")
			digest, err := sourcebundle.DigestFile(filepath.Join(root, "go.mod"))
			require.NoError(t, err)
			snapshot := sourcebundle.Manifest{SchemaVersion: 1, Revision: strings.Repeat("a", 40),
				Version: "test", SourceDateEpoch: epoch, Files: []sourcebundle.File{
					{Name: "go.mod", SHA256: digest, Size: int64(len("module example.org/project\n")), Mode: 0644},
				}}
			raw, err := json.Marshal(snapshot)
			require.NoError(t, err)
			testWriteFile(t, root, sourcebundle.Filename, string(raw))
			t.Chdir(root)
			t.Setenv("PATH", t.TempDir())
			output := filepath.Join(root, "github.env")
			t.Setenv("GITHUB_ENV", output)
			expected := "SOURCE_DATE_EPOCH=" + strconv.FormatInt(epoch, 10) + "\n"
			for count := 1; count <= 2; count++ {
				require.NoError(t, newBase().writeBuildEpoch(t.Context()))
				data, err := os.ReadFile(output)
				require.NoError(t, err)
				require.Equal(t, strings.Repeat(expected, count), string(data))
			}
		})
	}
}

func TestWriteBuildEpochRejectsInvalidBundleMetadata(t *testing.T) {
	root := t.TempDir()
	testWriteFile(t, root, sourcebundle.Filename, "{")
	t.Chdir(root)
	t.Setenv("PATH", t.TempDir())
	output := filepath.Join(root, "github.env")
	t.Setenv("GITHUB_ENV", output)
	err := newBase().writeBuildEpoch(t.Context())
	require.ErrorContains(t, err, "read source bundle metadata")
	require.NoFileExists(t, output)
}

func TestWriteBuildEpochRequiresOutputFile(t *testing.T) {
	t.Chdir(t.TempDir())
	t.Setenv("PATH", t.TempDir())
	t.Setenv("GITHUB_ENV", "")
	require.ErrorContains(t, newBase().writeBuildEpoch(t.Context()), "GITHUB_ENV is required")
}
