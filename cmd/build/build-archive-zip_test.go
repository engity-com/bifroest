package main

import (
	"archive/zip"
	"bytes"
	"io"
	gos "os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestZipArchiveUsesDeflateCompression(t *testing.T) {
	payload := bytes.Repeat([]byte("Bifroest ZIP compression regression test.\n"), 4096)
	source := filepath.Join(t.TempDir(), "binary")
	require.NoError(t, gos.WriteFile(source, payload, 0644))
	timestamp := time.Date(2026, time.December, 2, 12, 0, 0, 0, time.UTC)

	var target bytes.Buffer
	writer, err := (&buildArchive{}).newZipWriter(timestamp, &target)
	require.NoError(t, err)
	require.NoError(t, writer.addFile("bifroest.exe", source, 0755))
	require.NoError(t, writer.Close())

	archive, err := zip.NewReader(bytes.NewReader(target.Bytes()), int64(target.Len()))
	require.NoError(t, err)
	require.Len(t, archive.File, 1)
	file := archive.File[0]
	require.Equal(t, zip.Deflate, file.Method, "registering a compressor must also select it for each file header")
	require.Equal(t, uint64(len(payload)), file.UncompressedSize64)
	require.Less(t, file.CompressedSize64, file.UncompressedSize64/10, "compressible input must actually be compressed")
	require.Equal(t, gos.FileMode(0755), file.Mode())
	require.True(t, timestamp.Equal(file.Modified))

	content, err := file.Open()
	require.NoError(t, err)
	defer func() { require.NoError(t, content.Close()) }()
	actual, err := io.ReadAll(content)
	require.NoError(t, err)
	require.Equal(t, payload, actual)
}
