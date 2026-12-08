package main

import (
	"archive/tar"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/klauspost/compress/zstd"

	"github.com/engity-com/bifroest/internal/sourcebundle"
)

type inputFile struct {
	name   string
	source string
}

func inventory(files []inputFile) ([]sourcebundle.File, error) {
	return inventoryWithModes(files, nil)
}

func inventoryWithModes(files []inputFile, modes map[string]uint32) ([]sourcebundle.File, error) {
	slices.SortFunc(files, func(a, b inputFile) int { return strings.Compare(a.name, b.name) })
	result := make([]sourcebundle.File, 0, len(files))
	previous := ""
	for _, file := range files {
		if !sourcebundle.SafeName(file.name) || file.name <= previous || file.name == sourcebundle.Filename {
			return nil, fmt.Errorf("unsafe or duplicate input %q", file.name)
		}
		info, err := os.Lstat(file.source)
		if err != nil {
			return nil, err
		}
		if !info.Mode().IsRegular() {
			return nil, fmt.Errorf("source bundle input %q is not a regular file", file.source)
		}
		digest, err := sourcebundle.DigestFile(file.source)
		if err != nil {
			return nil, err
		}
		mode := uint32(0644)
		if info.Mode().Perm()&0111 != 0 {
			mode = 0755
		}
		if canonical, found := modes[file.name]; found {
			mode = canonical
		}
		result = append(result, sourcebundle.File{Name: file.name, Size: info.Size(), Mode: mode, SHA256: digest})
		previous = file.name
	}
	return result, nil
}

func writeArchive(filename string, manifest *sourcebundle.Manifest, files []inputFile) (resultErr error) {
	if filepath.Ext(filename) != ".tzst" {
		return fmt.Errorf("source bundle filename must end in .tzst")
	}
	if err := manifest.Validate(); err != nil {
		return err
	}
	if len(files) != len(manifest.Files) {
		return fmt.Errorf("archive input count differs from inventory")
	}
	if err := os.MkdirAll(filepath.Dir(filename), 0755); err != nil {
		return err
	}
	out, err := os.CreateTemp(filepath.Dir(filename), ".source-bundle-*")
	if err != nil {
		return err
	}
	defer func() {
		_ = out.Close()
		_ = os.Remove(out.Name())
	}()
	// Fixed concurrency and encoder settings are part of the archive format.
	// No adapt mode, machine-dependent worker count, giant window or dictionary.
	compressor, err := zstd.NewWriter(out, zstd.WithEncoderLevel(zstd.SpeedBetterCompression),
		zstd.WithEncoderConcurrency(1), zstd.WithEncoderCRC(true))
	if err != nil {
		return err
	}
	tw := tar.NewWriter(compressor)
	epoch := time.Unix(manifest.SourceDateEpoch, 0).UTC()
	header := func(name string, size int64, mode uint32) error {
		return tw.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeReg, Size: size,
			Mode: int64(mode), ModTime: epoch, Format: tar.FormatPAX})
	}
	raw, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	if err := header(sourcebundle.Filename, int64(len(raw)), 0644); err != nil {
		return err
	}
	if _, err := tw.Write(raw); err != nil {
		return err
	}
	for i, file := range files {
		expected := manifest.Files[i]
		if file.name != expected.Name {
			return fmt.Errorf("archive input order differs from inventory")
		}
		if err := header(file.name, expected.Size, expected.Mode); err != nil {
			return err
		}
		f, err := os.Open(file.source)
		if err != nil {
			return err
		}
		hash := sha256.New()
		size, copyErr := io.Copy(io.MultiWriter(tw, hash), f)
		closeErr := f.Close()
		if copyErr != nil {
			return copyErr
		}
		if closeErr != nil {
			return closeErr
		}
		if size != expected.Size || hex.EncodeToString(hash.Sum(nil)) != expected.SHA256 {
			return fmt.Errorf("input %q changed while creating the archive", file.name)
		}
	}
	if err := tw.Close(); err != nil {
		return err
	}
	if err := compressor.Close(); err != nil {
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	return os.Rename(out.Name(), filename)
}

func extract(filename, digest, output, profile string) error {
	return extractForHost(filename, digest, output, profile, "")
}

func extractForHost(filename, digest, output, profile, host string) error {
	if !sourcebundle.ValidProfile(profile) || len(digest) != 64 {
		return fmt.Errorf("valid profile and expected SHA256 are required")
	}
	actual, err := sourcebundle.DigestFile(filename)
	if err != nil {
		return err
	}
	if actual != digest {
		return fmt.Errorf("source bundle SHA256 mismatch")
	}
	if entries, err := os.ReadDir(output); err == nil && len(entries) != 0 {
		return fmt.Errorf("extraction destination must be empty")
	} else if err != nil && !os.IsNotExist(err) {
		return err
	}
	if err := os.MkdirAll(output, 0755); err != nil {
		return err
	}
	root, err := os.OpenRoot(output)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	input, err := os.Open(filename)
	if err != nil {
		return err
	}
	defer func() { _ = input.Close() }()
	decoder, err := zstd.NewReader(input, zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxMemory(128<<20))
	if err != nil {
		return err
	}
	defer decoder.Close()
	tr := tar.NewReader(decoder)
	first, err := tr.Next()
	if err != nil || first.Name != sourcebundle.Filename || first.Typeflag != tar.TypeReg || first.Size > 32<<20 {
		return fmt.Errorf("archive must begin with a bounded source bundle manifest")
	}
	raw, err := io.ReadAll(tr)
	if err != nil {
		return err
	}
	if err := root.WriteFile(sourcebundle.Filename, raw, 0644); err != nil {
		return err
	}
	manifest, err := sourcebundle.Read(os.DirFS(output))
	if err != nil {
		return err
	}
	if profile == "frontend" && host != "" {
		if _, found := manifest.Find("offline/frontend/" + host + ".pack"); !found {
			return fmt.Errorf("source bundle has no frontend pack for host %q", host)
		}
	}
	for _, expected := range manifest.Files {
		h, err := tr.Next()
		if err != nil || h.Name != expected.Name || h.Typeflag != tar.TypeReg ||
			h.Size != expected.Size || h.Mode != int64(expected.Mode) {
			return fmt.Errorf("archive entry does not match inventory for %q", expected.Name)
		}
		hash := sha256.New()
		var target io.Writer = hash
		var file *os.File
		if sourcebundle.IncludedForHost(h.Name, profile, host) {
			if err := root.MkdirAll(filepath.Dir(filepath.FromSlash(h.Name)), 0755); err != nil {
				return err
			}
			file, err = root.OpenFile(h.Name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, os.FileMode(expected.Mode))
			if err != nil {
				return err
			}
			target = io.MultiWriter(hash, file)
		}
		_, copyErr := io.Copy(target, tr)
		if file != nil {
			if err := file.Close(); err != nil {
				return err
			}
		}
		if copyErr != nil {
			return copyErr
		}
		if hex.EncodeToString(hash.Sum(nil)) != expected.SHA256 {
			return fmt.Errorf("archive content mismatch for %q", expected.Name)
		}
	}
	if _, err := tr.Next(); err != io.EOF {
		return fmt.Errorf("archive contains unexpected trailing entries")
	}
	// Drain the compressed stream so its checksum/truncation errors are checked.
	if _, err := io.Copy(io.Discard, decoder); err != nil {
		return err
	}
	return nil
}

func verify(root, profile string) error {
	return verifyForHost(root, profile, "")
}

func verifyForHost(root, profile, host string) error {
	if !sourcebundle.ValidProfile(profile) {
		return fmt.Errorf("unknown extraction profile %q", profile)
	}
	m, err := sourcebundle.Read(os.DirFS(root))
	if err != nil {
		return err
	}
	if profile == "frontend" && host != "" {
		if _, found := m.Find("offline/frontend/" + host + ".pack"); !found {
			return fmt.Errorf("source bundle has no frontend pack for host %q", host)
		}
	}
	for _, file := range m.Files {
		if sourcebundle.IncludedForHost(file.Name, profile, host) {
			if err := m.VerifyFile(os.DirFS(root), file.Name); err != nil {
				return err
			}
		}
	}
	return nil
}
