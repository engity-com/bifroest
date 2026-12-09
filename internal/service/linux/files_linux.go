//go:build linux

package linuxservice

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

type managedFile struct {
	Path   string      `json:"path"`
	Digest string      `json:"digest,omitempty"`
	Link   string      `json:"link,omitempty"`
	Mode   os.FileMode `json:"mode,omitempty"`
}

type registration struct {
	Version    int           `json:"version"`
	Definition Definition    `json:"definition"`
	Directory  string        `json:"directory"`
	Borrowed   string        `json:"borrowed,omitempty"`
	Files      []managedFile `json:"files,omitempty"`
}

func digest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// Check every ancestor before using an existing path or creating a missing
// component. Privileged services never reference files writable by other users.
func (m *Manager) directory(path, scope string, create bool) error {
	if !cleanPath(path) {
		return fmt.Errorf("unsafe service directory %q", path)
	}
	if m.boundary != "" {
		rel, err := filepath.Rel(m.boundary, path)
		if err != nil || !filepath.IsLocal(rel) && rel != "." {
			return fmt.Errorf("path is outside the filesystem boundary")
		}
	}
	if path != "/" && path != m.boundary {
		if err := m.directory(filepath.Dir(path), scope, create); err != nil {
			return err
		}
	}
	info, err := os.Lstat(path)
	if os.IsNotExist(err) && create {
		mode := os.FileMode(0755)
		if scope == User {
			mode = 0700
		}
		if err := os.Mkdir(path, mode); err != nil && !os.IsExist(err) {
			return err
		}
		info, err = os.Lstat(path)
	}
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("service directory is not a real directory: %s", path)
	}
	return m.ownership(path, info, scope)
}

func (m *Manager) ownership(path string, info os.FileInfo, scope string) error {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("cannot inspect service file ownership: %s", path)
	}
	allowed := int(stat.Uid) == m.systemUID
	if scope == User {
		allowed = allowed || int(stat.Uid) == m.uid
	}
	if !allowed || info.Mode().Perm()&0022 != 0 {
		return fmt.Errorf("insecure ownership or group/other write permissions: %s", path)
	}
	return nil
}

func (m *Manager) regular(path, scope string, executable bool) ([]byte, error) {
	return m.readFile(path, scope, executable, !executable)
}

func (m *Manager) readFile(path, scope string, executable, contents bool) ([]byte, error) {
	if !cleanPath(path) {
		return nil, fmt.Errorf("unsafe service file path %q", path)
	}
	if err := m.directory(filepath.Dir(path), scope, false); err != nil {
		return nil, err
	}
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), path)
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || executable && info.Mode().Perm()&0111 == 0 {
		kind := "regular"
		if executable { kind = "executable regular" }
		return nil, fmt.Errorf("not a %s file: %s",kind,path)
	}
	if err := m.ownership(path, info, scope); err != nil {
		return nil, err
	}
	if !contents {
		return nil, nil
	} // Never read a product binary/configuration into memory.
	if info.Size() > 128<<10 {
		return nil, fmt.Errorf("service metadata is too large: %s", path)
	}
	return io.ReadAll(io.LimitReader(file, 128<<10+1))
}

func (m *Manager) verifyFile(file managedFile, scope string) error {
	if !cleanPath(file.Path) {
		return fmt.Errorf("unsafe registered service file path")
	}
	if file.Link != "" {
		if err := m.directory(filepath.Dir(file.Path), scope, false); err != nil {
			return err
		}
		link, err := os.Readlink(file.Path)
		if err != nil || link != file.Link {
			return fmt.Errorf("service registration link changed: %s: %v", file.Path, err)
		}
		return nil
	}
	data, err := m.regular(file.Path, scope, false)
	if err != nil {
		return err
	}
	info, err := os.Lstat(file.Path)
	if err != nil {
		return err
	}
	if digest(data) != file.Digest || info.Mode().Perm() != file.Mode {
		return fmt.Errorf("service file was modified; refusing to overwrite or remove it: %s", file.Path)
	}
	return nil
}

func (m *Manager) createFile(path, scope string, data []byte, mode os.FileMode, link string) (result managedFile, err error) {
	if err := m.directory(filepath.Dir(path), scope, true); err != nil {
		return result, err
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		return result, fmt.Errorf("refusing to replace existing service file %s: %v", path, err)
	}
	staged, err := os.CreateTemp(filepath.Dir(path), ".bifroest-service-*")
	if err != nil {
		return result, err
	}
	name := staged.Name()
	defer func() { _ = os.Remove(name) }()
	if err := staged.Chmod(mode); err != nil {
		_ = staged.Close()
		return result, err
	}
	if _, err := staged.Write(data); err != nil {
		_ = staged.Close()
		return result, err
	}
	if err := staged.Sync(); err != nil {
		_ = staged.Close()
		return result, err
	}
	if err := staged.Close(); err != nil {
		return result, err
	}
	if link != "" {
		// Publish a symlink without ever replacing a concurrent registration.
		if err := os.Symlink(link, path); err != nil {
			return result, err
		}
		return managedFile{Path: path, Link: link}, nil
	}
	// link(2), unlike rename(2), fails if another writer created the target.
	if err := os.Link(name, path); err != nil {
		return result, err
	}
	return managedFile{Path: path, Digest: digest(data), Mode: mode}, nil
}

func (m *Manager) statePath(target Target) string {
	return filepath.Join(m.stateDirectory(target.Scope), target.Name+".json")
}

func (m *Manager) stateDirectory(scope string) string {
	if scope == User {
		return filepath.Join(m.stateHome, "engity", "bifroest", "services")
	}
	return m.systemState
}

func (m *Manager) lock(target Target) (func(), error) {
	directory := m.stateDirectory(target.Scope)
	if err := m.directory(directory, target.Scope, true); err != nil {
		return nil, err
	}
	path := filepath.Join(directory, "."+target.Name+".lock")
	fd, err := syscall.Open(path, syscall.O_RDWR|syscall.O_CREAT|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0600)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), path)
	fail := func(err error) (func(), error) { _ = file.Close(); return nil, err }
	info, err := file.Stat()
	if err != nil {
		return fail(err)
	}
	if !info.Mode().IsRegular() {
		return fail(fmt.Errorf("service lock is not a regular file"))
	}
	if err := m.ownership(path, info, target.Scope); err != nil {
		return fail(err)
	}
	if err := syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return fail(fmt.Errorf("another operation owns the service lock: %w", err))
	}
	return func() { _ = syscall.Flock(fd, syscall.LOCK_UN); _ = file.Close() }, nil
}

func (m *Manager) readRegistration(target Target) (*registration, error) {
	data, err := m.regular(m.statePath(target), target.Scope, false)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var result registration
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&result); err != nil {
		return nil, err
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return nil, fmt.Errorf("invalid trailing service registration metadata")
	}
	if result.Version != 1 || result.Definition.Name != target.Name || result.Definition.Scope != target.Scope {
		return nil, fmt.Errorf("service registration identity does not match the request")
	}
	if err := result.Definition.validate(); err != nil {
		return nil, err
	}
	return &result, nil
}

func (m *Manager) verifyRegistration(r *registration) error {
	if r.Borrowed != "" {
		expected, err := PackageDefinition(r.Definition.Manager)
		if err != nil {
			return err
		}
		actual, err := m.regular(r.Borrowed, r.Definition.Scope, false)
		if err != nil {
			return err
		}
		if !bytes.Equal(expected, actual) {
			return fmt.Errorf("package service definition was modified: %s", r.Borrowed)
		}
	}
	for _, file := range r.Files {
		if err := m.verifyFile(file, r.Definition.Scope); err != nil {
			return err
		}
	}
	return nil
}

func (m *Manager) removeFiles(files []managedFile, scope string) error {
	var failures []error
	for i := len(files) - 1; i >= 0; i-- {
		if err := m.verifyFile(files[i], scope); err != nil {
			failures = append(failures, err)
		} else if err := os.Remove(files[i].Path); err != nil {
			failures = append(failures, err)
		}
	}
	return errors.Join(failures...)
}
