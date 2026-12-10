// Package pamprofile provides a bounded presence check, not a PAM policy parser.
// It never installs profiles, runs authentication probes or changes system policy.
package pamprofile

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"runtime"
	"strings"
)

var ErrUnavailable = errors.New("PAM profile is unavailable")

// ValidateService accepts service names, never paths or control characters.
func ValidateService(service string) error {
	if service == "" {
		return nil
	}
	if len(service) > 255 || service == "." || service == ".." {
		return fmt.Errorf("invalid PAM service name %q", service)
	}
	for _, c := range service {
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
			c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.' {
			continue
		}
		return fmt.Errorf("invalid PAM service name %q", service)
	}
	return nil
}

// Check checks the standard machine/vendor locations and legacy pam.conf.
// Linux-PAM can be compiled with additional vendor directories: absence here is
// advisory, not proof about every possible PAM installation. PAM alone decides
// which policy (including its implicit "other" fallback) governs a transaction.
// No OS-release detection or application-level authentication fallback is used.
func Check(service string) error {
	return check(os.DirFS("/"), runtime.GOOS, service)
}

func check(root fs.FS, goos, service string) error {
	if err := ValidateService(service); err != nil {
		return err
	}
	if service == "" {
		return nil
	}
	name := service
	if goos == "linux" {
		name = strings.ToLower(name) // Linux-PAM normalizes service names.
	}
	directories := []string{"etc/pam.d"}
	if goos == "linux" {
		directories = append(directories, "usr/lib/pam.d", "usr/share/pam.d", "usr/share/pam/pam.d")
	}
	var problems []error
	for _, directory := range directories {
		path := directory + "/" + name
		info, err := fs.Stat(root, path)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return errors.Join(ErrUnavailable, fmt.Errorf("cannot inspect /%s: %w", path, err))
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("%w: service %q has a non-regular profile /%s", ErrUnavailable, service, path)
		}
		file, err := root.Open(path)
		if err != nil {
			return errors.Join(ErrUnavailable, fmt.Errorf("cannot read /%s: %w", path, err))
		}
		if err := file.Close(); err == nil {
			return nil
		} else {
			return errors.Join(ErrUnavailable, fmt.Errorf("cannot close PAM profile /%s: %w", path, err))
		}
	}

	// Linux-PAM ignores pam.conf when the machine pam.d directory exists.
	// Do not accept an ineffective legacy entry (or an "other" entry).
	if _, err := fs.Stat(root, "etc/pam.d"); errors.Is(err, fs.ErrNotExist) {
		const maximum = 1 << 20
		if info, err := fs.Stat(root, "etc/pam.conf"); err == nil && (!info.Mode().IsRegular() || info.Size() > maximum) {
			return fmt.Errorf("%w: service %q requires /etc/pam.conf to be a regular file no larger than %d bytes", ErrUnavailable, service, maximum)
		}
		file, err := root.Open("etc/pam.conf")
		if err == nil {
			reader := bufio.NewScanner(io.LimitReader(file, maximum+1))
			reader.Buffer(make([]byte, 4096), maximum)
			size, found := 0, false
			for reader.Scan() {
				line := reader.Text()
				size += len(line) + 1
				fields := strings.Fields(strings.SplitN(line, "#", 2)[0])
				if len(fields) >= 4 && strings.EqualFold(fields[0], service) {
					found = true
				}
			}
			scanErr, closeErr := reader.Err(), file.Close()
			if scanErr == nil && closeErr == nil && size <= maximum && found {
				return nil
			}
			if scanErr != nil || closeErr != nil || size > maximum {
				problems = append(problems, fmt.Errorf("cannot inspect /etc/pam.conf within its size limit"))
			}
		} else if !errors.Is(err, fs.ErrNotExist) {
			problems = append(problems, fmt.Errorf("cannot read /etc/pam.conf: %w", err))
		}
	} else if err != nil {
		problems = append(problems, fmt.Errorf("cannot inspect /etc/pam.d: %w", err))
	}
	missing := fmt.Errorf("%w: service %q was not found in standard PAM configuration locations", ErrUnavailable, service)
	return errors.Join(append([]error{missing}, problems...)...)
}
