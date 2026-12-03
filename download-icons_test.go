package bifroest

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestDownloadIconsUseTheEmbeddedCanonicalFiles(t *testing.T) {
	directory := filepath.Join("docs", "assets", "downloads")
	entries, err := os.ReadDir(directory)
	require.NoError(t, err)
	for _, entry := range entries {
		if !strings.HasSuffix(entry.Name(), ".svg") {
			continue
		}
		expected, err := os.ReadFile(filepath.Join(directory, entry.Name()))
		require.NoError(t, err)
		actual, err := DownloadIcon(entry.Name())
		require.NoError(t, err)
		require.Equal(t, expected, actual)
	}
	_, err = DownloadIcon("../icon.svg")
	require.Error(t, err)
}
