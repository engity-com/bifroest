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
	"strings"

	cli "github.com/echocat/cli4g"
	"github.com/engity-com/bifroest/pkg/cli/common"
	"github.com/engity-com/bifroest/pkg/configuration"
)

const darwinPackageDirectory = "/Library/Engity/Bifroest"
const darwinPackageLink = "/usr/local/bin/bifroest"
const darwinPackageMarker = darwinServiceStateDirectory + "/package-managed"

type darwinPackageOptions struct {
	Service bool `flag:"service" description:"Explicitly configure the system SSH service."`
	Start   bool `flag:"start" default:"false" description:"Enable and start the system SSH service."`
}

func darwinPackageCommands() cli.CommandRequirementLike {
	return cli.NewSimpleCommand("package").
		WithProfiles(common.ProfileExecutable).
		WithCommand(cli.NewCommand[opts]("install", "Finish a native PKG installation; preserve existing service settings.").
			WithProfiles(common.ProfileExecutable).
			WithHandler(func(context.Context, opts) error { return finishDarwinPackage() })).
		WithCommand(cli.NewCommand[darwinPackageOptions]("configure", "Configure an explicitly selected PKG system service.").
			WithProfiles(common.ProfileExecutable).
			WithHandler(func(_ context.Context, o darwinPackageOptions) error { return configureDarwinPackage(o) })).
		WithCommand(cli.NewCommand[opts]("uninstall", "Remove this PKG installation, preserving configuration, keys and logs.").
			WithProfiles(common.ProfileExecutable).
			WithHandler(func(context.Context, opts) error { return uninstallDarwinPackage() }))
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
	if err := validateDarwinPackageMarker(); err != nil {
		return err
	}
	// A stopped/disabled installation stays stopped/disabled. Preserve the
	// configuration reference and run options of the existing LaunchDaemon.
	conf, err := installedDarwinServiceConfiguration()
	if err != nil {
		return err
	}
	loaded, err := darwinServiceLoaded()
	if err != nil {
		return err
	}
	options, err := darwinInstalledRunOptions()
	if err != nil {
		return err
	}
	return (darwinService{}).install(conf, loaded, options)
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

func configureDarwinPackage(o darwinPackageOptions) error {
	directory, system, err := darwinInstalledPackageDirectory()
	if err != nil {
		return err
	}
	if !system || !o.Service {
		return fmt.Errorf("system service configuration requires root and --service")
	}
	if err := ensureSecureDarwinServiceDirectory(darwinServiceStateDirectory, 0750); err != nil {
		return err
	}
	conf := filepath.Join(darwinServiceStateDirectory, "configuration.yaml")
	options := common.ServiceRunOptions{}
	if _, err := os.Lstat(darwinServicePlist); err == nil {
		if err := validateDarwinPackageMarker(); err != nil {
			return fmt.Errorf("refusing to adopt a manually managed service: %w", err)
		}
		conf, err = installedDarwinServiceConfiguration()
		if err != nil {
			return err
		}
		options, err = darwinInstalledRunOptions()
		if err != nil {
			return err
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	// Configuration is deliberately not in the replaceable package payload.
	if _, err := os.Lstat(conf); os.IsNotExist(err) {
		raw, err := os.ReadFile(filepath.Join(directory, "configuration.example.yaml"))
		if err != nil {
			return err
		}
		f, err := os.OpenFile(conf, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0640)
		if err != nil {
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
	if o.Start {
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
	created, err := ensureDarwinPackageMarker()
	if err != nil {
		return err
	}
	if err := (darwinService{}).install(conf, o.Start, options); err != nil {
		if created {
			_ = os.Remove(darwinPackageMarker)
		}
		return err
	}
	if !o.Start {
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

func ensureDarwinPackageMarker() (bool, error) {
	f, err := os.OpenFile(darwinPackageMarker, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if os.IsExist(err) {
		return false, validateDarwinPackageMarker()
	}
	if err != nil {
		return false, err
	}
	_, writeErr := f.WriteString("com.engity.bifroest.pkg.core\n")
	closeErr := f.Close()
	if writeErr != nil {
		_ = os.Remove(darwinPackageMarker)
		return false, writeErr
	}
	if closeErr != nil {
		_ = os.Remove(darwinPackageMarker)
		return false, closeErr
	}
	return true, nil
}

func rejectDarwinPackageManagedOperation() error {
	if _, err := os.Lstat(darwinPackageMarker); os.IsNotExist(err) {
		return nil
	} else if err != nil {
		return err
	}
	return fmt.Errorf("the service is PKG-managed; use package configure or package uninstall")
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
	if string(raw) != "com.engity.bifroest.pkg.core\n" {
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
			if err := (darwinService{}).remove(); err != nil {
				return err
			}
			if err := os.Remove(darwinPackageMarker); err != nil {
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
	for _, id := range []string{"core", "service", "start"} {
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
