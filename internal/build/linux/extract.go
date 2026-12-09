package linux

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/klauspost/compress/zstd"
)

// Extract scans the bytes of the final package, not the pre-packaging staging
// directory. 7-Zip only decompresses to stdout; all writes use a bounded Go
// extractor rooted in a new directory. No installation or maintainer script runs.
func Extract(ctx context.Context, sevenzip, filename, directory string) (resultErr error) {
	if err := os.Mkdir(directory, 0700); err != nil {
		return err
	}
	root, err := os.OpenRoot(directory)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	if strings.HasSuffix(filename, ".pkg.tar.zst") || strings.HasSuffix(filename, ".apk") {
		file, err := os.Open(filename)
		if err != nil {
			return err
		}
		defer func() { _ = file.Close() }()
		var decoded io.Reader
		if strings.HasSuffix(filename, ".apk") {
			// APK v2 has concatenated gzip streams: a control tar cut before
			// end markers, followed by the full payload tar.
			reader, err := gzip.NewReader(file)
			if err != nil {
				return err
			}
			defer func() { _ = reader.Close() }()
			decoded = reader
		} else {
			reader, err := zstd.NewReader(file, zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxMemory(128<<20))
			if err != nil {
				return err
			}
			defer reader.Close()
			decoded = reader
		}
		bounded := &io.LimitedReader{R: decoded, N: 2 << 30}
		if err := extractTar(root, bounded); err != nil {
			return err
		}
		if _, err := io.Copy(io.Discard, bounded); err != nil {
			return err
		}
		if bounded.N == 0 {
			return fmt.Errorf("native Linux package exceeds extraction bounds")
		}
		return nil
	}
	args := []string{"x", "-so", filename}
	switch filepath.Ext(filename) {
	case ".deb":
		// 7-Zip exposes the DEB payload's gzip member as data.tar.
		args = append(args, "data.tar")
	case ".rpm":
	default:
		return fmt.Errorf("unsupported Linux package format")
	}
	command := exec.CommandContext(ctx, sevenzip, args...)
	command.Stderr = os.Stderr
	stdout, err := command.StdoutPipe()
	if err != nil {
		return err
	}
	if err := command.Start(); err != nil {
		return err
	}
	defer func() {
		if resultErr != nil {
			_ = command.Process.Kill()
		}
		if err := command.Wait(); resultErr == nil {
			resultErr = err
		}
	}()
	bounded := &io.LimitedReader{R: stdout, N: 2 << 30}
	if filepath.Ext(filename) == ".deb" {
		if err := extractTar(root, bounded); err != nil {
			return err
		}
	} else if err := extractCPIO(root, bounded); err != nil {
		return err
	}
	_, err = io.Copy(io.Discard, bounded)
	if err == nil && bounded.N == 0 {
		return fmt.Errorf("native Linux package exceeds extraction bounds")
	}
	return err
}

func packagePath(name string) (string, error) {
	name = strings.TrimPrefix(name, "./")
	if name == "." {
		return "", nil
	}
	if !path.IsAbs(name) && path.Clean(name) == name && name != ".." &&
		!strings.HasPrefix(name, "../") && !strings.ContainsAny(name, "\\:\x00\r\n") {
		return name, nil
	}
	return "", fmt.Errorf("unsafe Linux package path %q", name)
}

func writeEntry(root *os.Root, name string, reader io.Reader, size int64, directory bool) error {
	name, err := packagePath(name)
	if err != nil {
		return err
	}
	if name == "" {
		if directory {
			return nil
		}
		return fmt.Errorf("empty package filename")
	}
	if directory {
		return root.MkdirAll(filepath.FromSlash(name), 0700)
	}
	if size < 0 || size > 1<<30 {
		return fmt.Errorf("native Linux package entry exceeds size bounds")
	}
	if err := root.MkdirAll(filepath.Dir(filepath.FromSlash(name)), 0700); err != nil {
		return err
	}
	file, err := root.OpenFile(filepath.FromSlash(name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	_, copyErr := io.CopyN(file, reader, size)
	closeErr := file.Close()
	if copyErr != nil {
		return copyErr
	}
	return closeErr
}

func extractTar(root *os.Root, reader io.Reader) error {
	archive := tar.NewReader(reader)
	for count := 0; count < 4096; count++ {
		header, err := archive.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if header.Typeflag != tar.TypeReg && header.Typeflag != tar.TypeDir {
			return fmt.Errorf("unsupported Linux package entry %q", header.Name)
		}
		if err := writeEntry(root, strings.TrimSuffix(header.Name, "/"), archive, header.Size, header.Typeflag == tar.TypeDir); err != nil {
			return err
		}
	}
	return fmt.Errorf("too many Linux package entries")
}

func extractCPIO(root *os.Root, reader io.Reader) error {
	// nFPM's RPM payload is the standard newc CPIO format. Only regular files
	// and directories are part of our payload; never follow links or devices.
	for count := 0; count < 4096; count++ {
		var header [110]byte
		if _, err := io.ReadFull(reader, header[:]); err != nil {
			return err
		}
		if string(header[:6]) != "070701" {
			return fmt.Errorf("unsupported RPM CPIO payload")
		}
		field := func(index int) (uint64, error) {
			return strconv.ParseUint(string(header[6+index*8:14+index*8]), 16, 32)
		}
		mode, err := field(1)
		if err != nil {
			return err
		}
		size, err := field(6)
		if err != nil {
			return err
		}
		namesize, err := field(11)
		if err != nil || namesize < 1 || namesize > 4096 {
			return fmt.Errorf("invalid CPIO name size")
		}
		raw := make([]byte, int(namesize))
		if _, err := io.ReadFull(reader, raw); err != nil {
			return err
		}
		if raw[len(raw)-1] != 0 {
			return fmt.Errorf("invalid CPIO filename")
		}
		if _, err := io.CopyN(io.Discard, reader, int64((4-(110+namesize)%4)%4)); err != nil {
			return err
		}
		name := string(raw[:len(raw)-1])
		if name == "TRAILER!!!" {
			if size != 0 {
				return fmt.Errorf("invalid CPIO trailer")
			}
			return nil
		}
		directory := mode&0170000 == 0040000
		if !directory && mode&0170000 != 0100000 {
			return fmt.Errorf("unsupported RPM payload entry %q", name)
		}
		if directory && size != 0 {
			return fmt.Errorf("invalid CPIO directory")
		}
		if err := writeEntry(root, name, reader, int64(size), directory); err != nil {
			return err
		}
		if _, err := io.CopyN(io.Discard, reader, int64((4-size%4)%4)); err != nil {
			return err
		}
	}
	return fmt.Errorf("too many RPM package entries")
}
