//go:build darwin

package service

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"slices"
	"strings"

	"github.com/engity-com/bifroest/pkg/cli/common"
	"github.com/engity-com/bifroest/pkg/configuration"
)

const darwinPackageDirectory = "/Library/Engity/Bifroest"
const darwinPackageLink = "/usr/local/bin/bifroest"
const darwinPackageMarker = darwinServiceStateDirectory + "/package-managed"

func CreateSetupCommands() []common.InternalCommand {
	return []common.InternalCommand{
		common.NewInternalCommand("postinstall", func(context.Context, opts) error { return finishDarwinPackage() }),
		common.NewInternalCommand("uninstall", func(context.Context, opts) error { return uninstallDarwinPackage() }),
	}
}

// Derive scope from the executable's fixed installation location and effective UID,
// never from HOME/SUDO_USER or the currently logged-in console user.
func darwinInstalledPackageDirectory() (string, bool, error) {
	binary, err := os.Executable()
	if err != nil {
		return "", false, err
	}
	binary, err = filepath.EvalSymlinks(binary)
	if err != nil {
		return "", false, err
	}
	directory := filepath.Dir(binary)
	system := os.Geteuid() == 0
	expected := darwinPackageDirectory
	if !system {
		u, err := user.LookupId(fmt.Sprint(os.Geteuid()))
		if err != nil {
			return "", false, err
		}
		expected = filepath.Join(u.HomeDir, strings.TrimPrefix(darwinPackageDirectory, "/"))
	}
	if directory != expected {
		return "", false, fmt.Errorf("package operations must run from %s", expected)
	}
	// System files and every ancestor must be root-owned and non-writable.
	if system {
		if err := validateDarwinServicePathAncestors(directory); err != nil {
			return "", false, err
		}
		info, err := os.Lstat(binary)
		if err != nil {
			return "", false, err
		}
		if err := validateDarwinServiceOwnershipAndMode(binary, info, 0022); err != nil {
			return "", false, err
		}
	}
	return directory, system, nil
}

func finishDarwinPackage() error {
	directory, system, err := darwinInstalledPackageDirectory()
	if err != nil || !system {
		return err
	}
	target := filepath.Join(directory, "bifroest")
	if err := addDarwinPackageLink(target); err != nil {
		return err
	}
	if _, err := os.Lstat(darwinPackageMarker); os.IsNotExist(err) {
		return nil
	} else if err != nil {
		return err
	}
	// Recheck association and read service settings under the same lock used
	// by public install/remove, so a concurrent removal cannot be resurrected.
	return (darwinService{}).installWithMode("", false, darwinServicePackageRefresh)
}

func validateDarwinPackageServiceSource() error {
	directory, system, err := darwinInstalledPackageDirectory()
	if err != nil {
		return err
	}
	if !system {
		return fmt.Errorf("package-managed services require a system PKG installation")
	}
	inventory := filepath.Join(directory, packageFileInventory)
	info, err := os.Lstat(inventory)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("package service source inventory must be a regular file")
	}
	if err := validateDarwinServiceOwnershipAndMode(inventory, info, 0022); err != nil {
		return err
	}
	files, err := readPackageFileInventory(directory)
	if err != nil {
		return err
	}
	if !slices.Contains(files, "bifroest") {
		return fmt.Errorf("package service source inventory does not include bifroest")
	}
	return nil
}

func darwinInstalledRunOptions() (common.ServiceRunOptions, error) {
	var result common.ServiceRunOptions
	raw, err := runDarwinServiceCommand("/usr/bin/plutil", "-extract", "ProgramArguments", "json", "-o", "-", darwinServicePlist)
	if err != nil {
		return result, err
	}
	var args []string
	if err := json.Unmarshal([]byte(raw), &args); err != nil {
		return result, err
	}
	for _, arg := range args {
		if value, ok := strings.CutPrefix(arg, "--watch="); ok {
			if err := result.Watch.Set(value); err != nil {
				return result, err
			}
		}
	}
	return result, nil
}

func addDarwinPackageLink(target string) error {
	if _, err := os.Lstat(darwinPackageLink); err == nil {
		current, err := os.Readlink(darwinPackageLink)
		if err != nil || current != target {
			fmt.Fprintln(os.Stderr, "Preserved existing /usr/local/bin/bifroest; use "+target)
		}
		return nil
	} else if !os.IsNotExist(err) {
		return err
	}
	// /usr/local may belong to a package manager/user. Do not chmod/chown it or
	// traverse its symlinks; leave the convenience link out when it is insecure.
	if err := ensureSecureDarwinServiceDirectory(filepath.Dir(darwinPackageLink), 0755); err != nil {
		fmt.Fprintln(os.Stderr, "Skipped optional CLI link:", err)
		return nil
	}
	return os.Symlink(target, darwinPackageLink)
}

func installPreparedDarwinPackageService(start bool) error {
	directory, system, err := darwinInstalledPackageDirectory()
	if err != nil {
		return err
	}
	if !system {
		return fmt.Errorf("prepared system service installation requires root and a system PKG installation")
	}
	lock, err := acquireDarwinServiceLock()
	if err != nil {
		return err
	}
	defer lock.release()
	marked, err := darwinPackageServiceMarked()
	if err != nil {
		return err
	}
	_, err = os.Lstat(darwinServicePlist)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	serviceExists := err == nil
	if _, err := planDarwinServiceInstall(darwinServicePackageInstall, marked, serviceExists); err != nil {
		return err
	}
	if err := ensureSecureDarwinServiceDirectory(darwinServiceStateDirectory, 0750); err != nil {
		return err
	}
	conf := filepath.Join(darwinServiceStateDirectory, "configuration.yaml")
	options := common.ServiceRunOptions{}
	if serviceExists {
		conf, err = installedDarwinServiceConfiguration()
		if err != nil {
			return err
		}
		options, err = darwinInstalledRunOptions()
		if err != nil {
			return err
		}
	}
	// Configuration is deliberately not in the replaceable package payload.
	if _, err := os.Lstat(conf); os.IsNotExist(err) {
		raw, err := os.ReadFile(filepath.Join(directory, "configuration.example.yaml"))
		if err != nil {
			return err
		}
		f, err := os.OpenFile(conf, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return err
		}
		// BSD files can inherit the existing directory's group. Normalize only
		// this newly created file, never an administrator's existing files.
		if err := f.Chown(0, 0); err != nil {
			_ = f.Close()
			_ = os.Remove(conf)
			return err
		}
		if err := f.Chmod(0640); err != nil {
			_ = f.Close()
			_ = os.Remove(conf)
			return err
		}
		_, writeErr := f.Write(raw)
		closeErr := f.Close()
		if writeErr != nil {
			return writeErr
		}
		if closeErr != nil {
			return closeErr
		}
	} else if err != nil {
		return err
	}
	if err := validateDarwinServiceConfiguration(conf); err != nil {
		return err
	}
	var parsed configuration.Configuration
	if err := parsed.LoadFromFile(conf); err != nil {
		return err
	}
	if start {
		loaded, err := darwinServiceLoaded()
		if err != nil {
			return err
		}
		if !loaded {
			if err := checkDarwinPackageListeners(parsed.Ssh); err != nil {
				return err
			}
		}
	}
	if err := (darwinService{}).installLocked(conf, start, darwinServicePackageInstall, marked, options); err != nil {
		return err
	}
	if !start {
		if _, err := runDarwinServiceCommand(darwinServiceLaunchctl, "disable", darwinServiceSystemTarget); err != nil {
			return err
		}
	}
	return nil
}

func checkDarwinPackageListeners(ssh configuration.Ssh) error {
	if ssh.Enabled != nil && !*ssh.Enabled {
		return nil
	}
	var listeners []net.Listener
	defer func() {
		for _, l := range listeners {
			_ = l.Close()
		}
	}()
	for _, address := range ssh.Addresses {
		listener, err := net.Listen("tcp", address.String())
		if err != nil {
			return fmt.Errorf("SSH address %s is unavailable; this package never disables Apple's Remote Login: %w", address, err)
		}
		listeners = append(listeners, listener)
	}
	return nil
}

func darwinPackageServiceMarked() (bool, error) {
	if _, err := os.Lstat(darwinPackageMarker); os.IsNotExist(err) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	if err := validateDarwinPackageMarker(); err != nil {
		return false, err
	}
	return true, nil
}

func validateDarwinPackageMarker() error {
	if err := validateDarwinServicePathAncestors(darwinServiceStateDirectory); err != nil {
		return err
	}
	info, err := os.Lstat(darwinPackageMarker)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("invalid PKG ownership marker")
	}
	if err := validateDarwinServiceOwnershipAndMode(darwinPackageMarker, info, 0177); err != nil {
		return err
	}
	raw, err := os.ReadFile(darwinPackageMarker)
	if err != nil {
		return err
	}
	if string(raw) != darwinPackageMarkerContents {
		return fmt.Errorf("invalid PKG ownership marker contents")
	}
	return nil
}

func uninstallDarwinPackage() error {
	directory, system, err := darwinInstalledPackageDirectory()
	if err != nil {
		return err
	}
	if system {
		lock, err := acquireDarwinServiceLock()
		if err != nil {
			return err
		}
		defer lock.release()
		inventory := filepath.Join(directory, packageFileInventory)
		info, err := os.Lstat(inventory)
		if err != nil {
			return err
		}
		if err := validateDarwinServiceOwnershipAndMode(inventory, info, 0022); err != nil {
			return err
		}
	}
	files, err := readPackageFileInventory(directory)
	if err != nil {
		return err
	}
	if system {
		if _, err := os.Lstat(darwinPackageMarker); err == nil {
			if err := validateDarwinPackageMarker(); err != nil {
				return err
			}
			if err := (darwinService{}).removeLocked(); err != nil {
				return err
			}
		} else if !os.IsNotExist(err) {
			return err
		}
		if target, err := os.Readlink(darwinPackageLink); err == nil && target == filepath.Join(directory, "bifroest") {
			if err := validateDarwinServicePathAncestors(filepath.Dir(darwinPackageLink)); err != nil {
				fmt.Fprintln(os.Stderr, "Preserved CLI link with unsafe ancestors:", err)
			} else if err := os.Remove(darwinPackageLink); err != nil {
				return err
			}
		}
	}
	if err := removePackageFiles(directory, files); err != nil {
		return err
	}
	_ = os.Remove(directory)
	// A script-only GUI removal records its own remove receipt after this
	// command finishes. Do not spawn delayed cleanup to race Installer's receipt
	// transaction; a later standalone uninstall can forget an older action receipt.
	for _, id := range []string{"core", "service", "start", "remove"} {
		args := []string{"--forget", "com.engity.bifroest.pkg." + id}
		if !system {
			u, err := user.LookupId(fmt.Sprint(os.Geteuid()))
			if err != nil {
				return err
			}
			args = append([]string{"--volume", u.HomeDir}, args...)
		}
		cmd := exec.Command("/usr/sbin/pkgutil", args...)
		if output, err := cmd.CombinedOutput(); err != nil {
			// Optional components may never have been selected.
			if id == "core" {
				return fmt.Errorf("cannot forget PKG receipt: %w: %s", err, output)
			}
		}
	}
	fmt.Println("Preserved configuration, host keys, state and logs.")
	return nil
}
