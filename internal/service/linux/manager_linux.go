//go:build linux

package linuxservice

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

type InstallRequest struct {
	Definition
	Directory string
	Enabled   bool
	Start     bool
}

type commandRunner func(context.Context, string, string, ...string) (string, error)

type Manager struct {
	uid, systemUID                                                    int
	configHome, stateHome, runtimeDirectory, home                     string
	systemUnits, systemInit, systemConf, systemState, systemRunlevels string
	vendorUnits                                                       []string
	boundary                                                          string // Empty in production; an isolated filesystem boundary in tests.
	run                                                               commandRunner
	active                                                            func(string) bool
}

func New() (*Manager, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		if os.Geteuid() != 0 {
			return nil, err
		}
		home = "/root"
	}
	config, err := os.UserConfigDir()
	if err != nil {
		if os.Geteuid() != 0 {
			return nil, err
		}
		config = filepath.Join(home, ".config")
	}
	state := os.Getenv("XDG_STATE_HOME")
	if state == "" {
		state = filepath.Join(home, ".local", "state")
	}
	m := &Manager{uid: os.Geteuid(), systemUID: 0, home: home, configHome: config, stateHome: state,
		runtimeDirectory: os.Getenv("XDG_RUNTIME_DIR"),
		systemUnits:      "/etc/systemd/system", systemInit: "/etc/init.d", systemConf: "/etc/conf.d",
		systemState: "/var/lib/engity/bifroest/services", systemRunlevels: "/etc/runlevels",
		vendorUnits: []string{"/usr/lib/systemd/system", "/lib/systemd/system"}}
	m.active = func(manager string) bool {
		path := "/run/systemd/system"
		if manager == OpenRC {
			path = "/run/openrc/softlevel"
		}
		_, err := os.Stat(path)
		return err == nil
	}
	m.run = m.runCommand
	return m, nil
}

func (m *Manager) scope(target Target) error {
	if target.Scope == System && m.uid != m.systemUID {
		return fmt.Errorf("system services require root; use --serviceScope=user for your own service")
	}
	if target.Scope == User {
		if m.uid == 0 {
			return fmt.Errorf("run --serviceScope=user as the intended user, without sudo/doas")
		}
		for _, path := range []string{m.home, m.configHome, m.stateHome} {
			if !cleanPath(path) {
				return fmt.Errorf("user service directories must be absolute")
			}
		}
	}
	return nil
}

func (m *Manager) resolve(ctx context.Context, target Target, saved *registration) (Target, error) {
	if saved != nil {
		if target.Manager != "auto" && target.Manager != saved.Definition.Manager {
			return target, fmt.Errorf("service is registered with %s, not %s", saved.Definition.Manager, target.Manager)
		}
		target.Manager = saved.Definition.Manager
	}
	if target.Manager == "auto" {
		systemd, openrc := m.active(Systemd), m.active(OpenRC)
		if systemd == openrc {
			return target, fmt.Errorf("cannot unambiguously detect the active init system; select --serviceManager=systemd or openrc")
		}
		target.Manager = Systemd
		if openrc {
			target.Manager = OpenRC
		}
	}
	if target.Manager == OpenRC && target.Scope == User {
		if !cleanPath(m.runtimeDirectory) {
			return target, fmt.Errorf("OpenRC user services require XDG_RUNTIME_DIR and an OpenRC user session")
		}
		if err := m.directory(m.runtimeDirectory, User, false); err != nil {
			return target, err
		}
		info, err := os.Stat(m.runtimeDirectory)
		if err != nil || info.Mode().Perm()&0077 != 0 {
			return target, fmt.Errorf("OpenRC XDG_RUNTIME_DIR must be private to the user")
		}
		stat,ok := info.Sys().(*syscall.Stat_t)
		if !ok || int(stat.Uid) != m.uid { return target,fmt.Errorf("OpenRC XDG_RUNTIME_DIR must belong to the current user") }
		for _, tool := range []string{"rc-service", "rc-update"} {
			output, err := m.run(ctx, User, tool, "--help")
			if err != nil || !strings.Contains(output, "--user") {
				return target, fmt.Errorf("%s does not support OpenRC user services", tool)
			}
		}
	}
	return target, nil
}

func (m *Manager) canonicalDirectory(target Target) string {
	if target.Manager == Systemd {
		if target.Scope == User {
			return filepath.Join(m.configHome, "systemd", "user")
		}
		return m.systemUnits
	}
	if target.Scope == User {
		return filepath.Join(m.configHome, "rc", "init.d")
	}
	return m.systemInit
}

func filename(target Target) string {
	if target.Manager == Systemd {
		return target.Name + ".service"
	}
	return target.Name
}

func (m *Manager) packageDefinition(target Target) (string, error) {
	if target.Name != DefaultName || target.Scope != System {
		return "", nil
	}
	paths := []string{filepath.Join(m.systemInit, DefaultName)}
	if target.Manager == Systemd {
		paths = nil
		for _, directory := range m.vendorUnits {
			paths = append(paths, filepath.Join(directory, DefaultName+".service"))
		}
	}
	expected, err := PackageDefinition(target.Manager)
	if err != nil {
		return "", err
	}
	for _, path := range paths {
		parent, err := filepath.EvalSymlinks(filepath.Dir(path))
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return "", err
		}
		path = filepath.Join(parent, filepath.Base(path))
		actual, err := m.regular(path, System, false)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return "", err
		}
		if bytes.Equal(actual, expected) {
			return path, nil
		}
	}
	return "", nil
}

func (m *Manager) Install(ctx context.Context, request InstallRequest) (resultErr error) {
	if err := ctx.Err(); err != nil { return err }
	target, err := request.Target.Normalized()
	if err != nil {
		return err
	}
	if err := m.scope(target); err != nil {
		return err
	}
	unlock, err := m.lock(target)
	if err != nil {
		return err
	}
	defer unlock()
	saved, err := m.readRegistration(target)
	if err != nil {
		return err
	}
	target, err = m.resolve(ctx, target, saved)
	if err != nil {
		return err
	}
	request.Definition.Target = target
	if request.Watch == "" {
		request.Watch = "off"
	}
	if target.Manager == OpenRC && target.Scope == User {
		request.RuntimeDirectory = m.runtimeDirectory
	}
	if err := request.Definition.validate(); err != nil {
		return err
	}
	directory := request.Directory
	if directory == "" {
		directory = m.canonicalDirectory(target)
		if saved != nil { directory = saved.Directory }
	}
	directory, err = filepath.Abs(directory)
	if err != nil {
		return err
	}
	if !cleanPath(directory) {
		return fmt.Errorf("invalid service directory")
	}
	if saved != nil {
		if err := m.verifyRegistration(saved); err != nil {
			return err
		}
		passivePackageRefresh := !request.Enabled && !request.Start && request.Directory == "" &&
			request.Executable == PackageExecutable && request.Configuration == DefaultConfiguration &&
			request.Name == DefaultName && request.Scope == System && request.Watch == "off"
		if !passivePackageRefresh && (saved.Definition != request.Definition || saved.Directory != directory) {
			return fmt.Errorf("service is already installed with different settings; stop/remove it before reinstalling")
		}
		if !passivePackageRefresh {
			if err := m.inputs(saved.Definition); err != nil {
				return err
			}
		}
		return m.activate(ctx, saved.Definition.Target, request.Enabled, request.Start)
	}
	if err := m.inputs(request.Definition); err != nil {
		return err
	}
	r := &registration{Version: 1, Definition: request.Definition, Directory: directory}
	borrowed, err := m.packageDefinition(target)
	if err != nil {
		return err
	}
	canonical := filepath.Join(m.canonicalDirectory(target), filename(target))
	destination := filepath.Join(directory, filename(target))
	content, err := Render(request.Definition)
	if err != nil {
		return err
	}
	var created []managedFile
	defer func() {
		var activation *activationFailure
		if errors.As(resultErr, &activation) {
			return
		} // Keep a recoverable registration.
		if resultErr != nil && len(created) != 0 {
			rollback, cancel := context.WithTimeout(context.WithoutCancel(ctx), 45*time.Second)
			defer cancel()
			resultErr = errors.Join(resultErr, m.removeFiles(created, target.Scope), m.reload(rollback, target))
		}
	}()
	add := func(path string, data []byte, mode os.FileMode, link string) error {
		file, err := m.createFile(path, target.Scope, data, mode, link)
		if err == nil {
			created = append(created, file)
			r.Files = append(r.Files, file)
		}
		return err
	}
	useVendor := borrowed != "" && request.Definition == defaultDefinition(target.Manager) &&
		((request.Directory == "" && directory == m.canonicalDirectory(target)) || directory == filepath.Dir(borrowed))
	if useVendor {
		r.Borrowed = borrowed
		r.Directory = filepath.Dir(borrowed)
		// A local systemd unit would take precedence over the borrowed vendor
		// unit; never accidentally adopt or start such a foreign override.
		if canonical != borrowed {
			if _, err := os.Lstat(canonical); !os.IsNotExist(err) {
				return fmt.Errorf("refusing to adopt a local unit override: %s", canonical)
			}
		}
	} else if target.Manager == OpenRC && borrowed != "" {
		r.Borrowed = borrowed
		custom := ""
		if destination != canonical {
			if err := add(destination, content, 0755, ""); err != nil {
				return err
			}
			custom = destination
		}
		if err := add(filepath.Join(m.systemConf, target.Name), openRCOverride(request.Definition, custom), 0640, ""); err != nil {
			return err
		}
	} else {
		mode := os.FileMode(0644)
		if target.Manager == OpenRC {
			mode = 0755
		}
		if err := add(destination, content, mode, ""); err != nil {
			return err
		}
		if destination != canonical {
			if err := add(canonical, nil, 0600, destination); err != nil {
				return err
			}
		}
	}
	if err := m.reload(ctx, target); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil { return err }
	raw, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	state, err := m.createFile(m.statePath(target), target.Scope, append(raw, '\n'), 0600, "")
	if err != nil {
		return err
	}
	created = append(created, state)
	return m.activate(ctx, target, request.Enabled, request.Start)
}

func (m *Manager) inputs(definition Definition) error {
	if _, err := m.readFile(definition.Executable, definition.Scope, true, false); err != nil {
		return fmt.Errorf("unsafe service executable: %w", err)
	}
	if _, err := m.readFile(definition.Configuration, definition.Scope, false, false); err != nil {
		return fmt.Errorf("unsafe service configuration: %w", err)
	}
	return nil
}

func (m *Manager) native(ctx context.Context, target Target, command string) error {
	var tool string
	var args []string
	if target.Manager == Systemd {
		tool = "systemctl"
		args = []string{"--" + target.Scope, command, "--", filename(target)}
	} else {
		tool = "rc-service"
		if target.Scope == User {
			args = append(args, "--user")
		}
		switch command {
		case "start":
			args = append(args, "--ifnotstarted", target.Name, "start")
		case "stop":
			args = append(args, "--ifstarted", target.Name, "stop")
		case "enable", "disable":
			tool = "rc-update"
			action := "add"
			if command == "disable" {
				args = append(args, "--all", "del", target.Name)
			} else {
				args = append(args, action, target.Name, "default")
			}
		default:
			return fmt.Errorf("unsupported OpenRC service operation")
		}
	}
	_, err := m.run(ctx, target.Scope, tool, args...)
	return err
}

func exitedWith(err error, codes ...int) bool {
	var exit interface{ ExitCode() int }
	if !errors.As(err, &exit) {
		return false
	}
	for _, code := range codes {
		if exit.ExitCode() == code {
			return true
		}
	}
	return false
}

func (m *Manager) isEnabled(ctx context.Context, target Target) (bool, error) {
	if target.Manager == OpenRC {
		directory := m.systemRunlevels
		if target.Scope == User {
			directory = filepath.Join(m.configHome, "rc", "runlevels")
		}
		levels, err := os.ReadDir(directory)
		if os.IsNotExist(err) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		for _, level := range levels {
			if !level.IsDir() {
				continue
			}
			if _, err := os.Lstat(filepath.Join(directory, level.Name(), target.Name)); err == nil {
				return true, nil
			} else if !os.IsNotExist(err) {
				return false, err
			}
		}
		return false, nil
	}
	output, err := m.run(ctx, target.Scope, "systemctl", "--"+target.Scope, "is-enabled", "--", filename(target))
	switch strings.TrimSpace(output) {
	case "enabled", "enabled-runtime":
		return true, err
	case "disabled", "static", "indirect", "linked", "linked-runtime", "not-found":
		if err == nil || exitedWith(err, 1, 4) {
			return false, nil
		}
	}
	if err == nil {
		return false, fmt.Errorf("unexpected systemctl is-enabled response: %q", output)
	}
	return false, err
}

func (m *Manager) isRunning(ctx context.Context, target Target) (bool, error) {
	if target.Manager == Systemd {
		output, err := m.run(ctx, target.Scope, "systemctl", "--"+target.Scope, "is-active", "--", filename(target))
		if err == nil && strings.TrimSpace(output) == "active" {
			return true, nil
		}
		if exitedWith(err, 3, 4) {
			return false, nil
		}
		if err == nil {
			return false, fmt.Errorf("unexpected systemctl is-active response: %q", output)
		}
		return false, err
	}
	args := []string{target.Name, "status"}
	if target.Scope == User {
		args = append([]string{"--user"}, args...)
	}
	_, err := m.run(ctx, target.Scope, "rc-service", args...)
	if err == nil {
		return true, nil
	}
	if exitedWith(err, 3) {
		return false, nil
	}
	return false, err
}

func (m *Manager) activate(ctx context.Context, target Target, enabled, start bool) (resultErr error) {
	if err := ctx.Err(); err != nil { return err }
	didEnable, didStart := false, false
	defer func() {
		if resultErr == nil {
			return
		}
		// If startup failed after partially starting, stop only this new
		// activation. Existing running/enabled services are never rolled back.
		rollback, cancel := context.WithTimeout(context.WithoutCancel(ctx), 45*time.Second)
		defer cancel()
		var failures []error
		if didStart {
			failures = append(failures, m.native(rollback, target, "stop"))
		}
		if didEnable {
			failures = append(failures, m.native(rollback, target, "disable"))
		}
		if recovery := errors.Join(failures...); recovery != nil {
			resultErr = &activationFailure{cause: resultErr, rollback: recovery}
		}
	}()
	if enabled {
		previous, err := m.isEnabled(ctx, target)
		if err != nil {
			return err
		}
		if !previous {
			didEnable = true
			if err := m.native(ctx, target, "enable"); err != nil {
				return err
			}
		}
	}
	if start {
		previous, err := m.isRunning(ctx, target)
		if err != nil {
			return err
		}
		if !previous {
			didStart = true
			if err := m.native(ctx, target, "start"); err != nil {
				return err
			}
		}
	}
	return nil
}

type activationFailure struct{ cause, rollback error }

func (e *activationFailure) Error() string {
	return fmt.Sprintf("%v; rollback failed: %v; registration retained for explicit stop/remove", e.cause, e.rollback)
}
func (e *activationFailure) Unwrap() []error { return []error{e.cause, e.rollback} }

func (m *Manager) reload(ctx context.Context, target Target) error {
	if target.Manager != Systemd || !m.active(Systemd) {
		return nil
	}
	_, err := m.run(ctx, target.Scope, "systemctl", "--"+target.Scope, "daemon-reload")
	return err
}

func (m *Manager) Control(ctx context.Context, target Target, action string) error {
	if err := ctx.Err(); err != nil { return err }
	if action != "start" && action != "stop" && action != "enable" && action != "disable" && action != "remove" {
		return fmt.Errorf("invalid service action %q", action)
	}
	target, err := target.Normalized()
	if err != nil {
		return err
	}
	if err := m.scope(target); err != nil {
		return err
	}
	unlock, err := m.lock(target)
	if err != nil {
		return err
	}
	defer unlock()
	r, err := m.readRegistration(target)
	if err != nil {
		return err
	}
	target, err = m.resolve(ctx, target, r)
	if err != nil {
		return err
	}
	if r == nil {
		borrowed, err := m.packageDefinition(target)
		if err != nil {
			return err
		}
		if borrowed == "" {
			return fmt.Errorf("no Bifroest service registration named %s in %s scope", target.Name, target.Scope)
		}
		canonical := filepath.Join(m.canonicalDirectory(target), filename(target))
		if canonical != borrowed {
			if _, err := os.Lstat(canonical); !os.IsNotExist(err) {
				return fmt.Errorf("unmanaged local service override: %s", canonical)
			}
		}
		r = &registration{Definition: defaultDefinition(target.Manager), Borrowed: borrowed}
	}
	if err := m.verifyRegistration(r); err != nil {
		return err
	}
	if action == "start" || action == "enable" {
		if err := m.inputs(r.Definition); err != nil {
			return err
		}
	}
	if action == "enable" || action == "disable" {
		enabled, err := m.isEnabled(ctx, target)
		if err != nil {
			return err
		}
		if enabled == (action == "enable") {
			return nil
		}
		return m.native(ctx, target, action)
	}
	if action != "remove" {
		return m.native(ctx, target, action)
	}
	if m.active(target.Manager) || target.Scope == User {
		if err := m.native(ctx, target, "stop"); err != nil {
			return err
		}
	}
	// Native disable works on offline systemd installations too. A missing
	// manager is acceptable only for a passive, package-only registration.
	enabled, err := m.isEnabled(ctx, target)
	if err != nil {
		if !errors.Is(err, exec.ErrNotFound) || m.active(target.Manager) || len(r.Files) != 0 {
			return err
		}
	} else if enabled {
		if err := m.native(ctx, target, "disable"); err != nil {
			return err
		}
	}
	if err := m.removeFiles(r.Files, target.Scope); err != nil {
		return err
	}
	cleanup,cancel := context.WithTimeout(context.WithoutCancel(ctx),45*time.Second)
	defer cancel()
	if err := m.reload(cleanup, target); err != nil {
		return err
	}
	if err := os.Remove(m.statePath(target)); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

func (m *Manager) runCommand(ctx context.Context, scope, tool string, args ...string) (string, error) {
	// Never resolve privileged service tools from the caller's writable PATH.
	var filename string
	for _, directory := range []string{"/usr/sbin", "/usr/bin", "/sbin", "/bin"} {
		candidate := filepath.Join(directory, tool)
		info, err := os.Stat(candidate)
		if err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0111 != 0 {
			filename = candidate
			break
		}
	}
	if filename == "" {
		return "", fmt.Errorf("required service tool %s is unavailable: %w", tool, exec.ErrNotFound)
	}
	filename, err := filepath.EvalSymlinks(filename)
	if err != nil {
		return "", err
	}
	if _, err := m.readFile(filename, scope, true, false); err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	command := exec.CommandContext(ctx, filename, args...)
	command.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C", "LC_ALL=C", "HOME=/root"}
	if scope == User {
		command.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C", "LC_ALL=C", "HOME=" + m.home,
			"XDG_CONFIG_HOME=" + m.configHome, "XDG_STATE_HOME=" + m.stateHome}
		for _, key := range []string{"XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS"} {
			if value := os.Getenv(key); value != "" {
				command.Env = append(command.Env, key+"="+value)
			}
		}
	}
	output, err := command.CombinedOutput()
	if err != nil {
		return string(output), fmt.Errorf("%s %v failed: %w\n%s", tool, args, err, output)
	}
	return string(output), nil
}
