//go:build linux

package linuxservice

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

type testExit int

func (e testExit) Error() string { return fmt.Sprintf("exit %d", e) }
func (e testExit) ExitCode() int { return int(e) }

type serviceFixture struct {
	manager          *Manager
	request          InstallRequest
	calls            []string
	enabled, running bool
	fail             string
}

func fixture(t *testing.T, backend, scope string) *serviceFixture {
	t.Helper()
	root := t.TempDir()
	f := &serviceFixture{}
	m := &Manager{uid: os.Geteuid(), systemUID: os.Geteuid(), boundary: root,
		home: root, configHome: filepath.Join(root, "config"), stateHome: filepath.Join(root, "state"),
		runtimeDirectory: filepath.Join(root, "runtime"), systemUnits: filepath.Join(root, "units"),
		systemInit: filepath.Join(root, "init.d"), systemConf: filepath.Join(root, "conf.d"),
		systemState: filepath.Join(root, "registrations"), systemRunlevels: filepath.Join(root, "runlevels"),
		vendorUnits: []string{filepath.Join(root, "vendor")}}
	m.active = func(manager string) bool { return manager == backend }
	m.run = func(_ context.Context, _, tool string, args ...string) (string, error) {
		call := tool + " " + strings.Join(args, " ")
		f.calls = append(f.calls, call)
		if strings.Contains(call, f.fail) && f.fail != "" {
			return "", errors.New("injected manager failure")
		}
		if slices.Contains(args, "--help") {
			return "--user", nil
		}
		if slices.Contains(args, "is-enabled") {
			if f.enabled {
				return "enabled\n", nil
			}
			return "disabled\n", testExit(1)
		}
		if slices.Contains(args, "is-active") || slices.Contains(args, "status") {
			if f.running {
				return "active\n", nil
			}
			return "inactive\n", testExit(3)
		}
		if slices.Contains(args, "start") {
			f.running = true
		}
		if slices.Contains(args, "stop") {
			f.running = false
		}
		if slices.Contains(args, "enable") || slices.Contains(args, "add") {
			f.enabled = true
			if backend == OpenRC {
				directory := m.systemRunlevels
				if scope == User {
					directory = filepath.Join(m.configHome, "rc", "runlevels")
				}
				path := filepath.Join(directory, "default", "test-service")
				if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(filepath.Join(m.canonicalDirectory(Target{Manager: backend, Scope: scope}), "test-service"), path); err != nil && !os.IsExist(err) {
					t.Fatal(err)
				}
			}
		}
		if slices.Contains(args, "disable") || slices.Contains(args, "del") {
			f.enabled = false
			for _, directory := range []string{m.systemRunlevels, filepath.Join(m.configHome, "rc", "runlevels")} {
				_ = os.Remove(filepath.Join(directory, "default", "test-service"))
			}
		}
		return "", nil
	}
	f.manager = m
	if err := os.Mkdir(m.runtimeDirectory, 0700); err != nil {
		t.Fatal(err)
	}
	executable, config := filepath.Join(root, "bifroest"), filepath.Join(root, "configuration.yaml")
	if err := os.WriteFile(executable, []byte("#!/bin/sh\nexit 0\n"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(config, []byte("# owned configuration\n"), 0600); err != nil {
		t.Fatal(err)
	}
	f.request = InstallRequest{Definition: Definition{Target: Target{Name: "test-service", Manager: backend, Scope: scope},
		Executable: executable, Configuration: config, Watch: "off"}}
	return f
}

func TestPassiveInstallEnableDisableAndRuntimeActionsAreIndependent(t *testing.T) {
	for _, backend := range []string{Systemd, OpenRC} {
		for _, scope := range []string{System, User} {
			t.Run(backend+"/"+scope, func(t *testing.T) {
				f := fixture(t, backend, scope)
				if scope == User && os.Geteuid() == 0 {
					t.Skip("root is intentionally forbidden for user-scope invocations")
				}
				if err := f.manager.Install(t.Context(), f.request); err != nil {
					t.Fatal(err)
				}
				if f.enabled || f.running {
					t.Fatal("passive install activated service", f.calls)
				}
				for _, operation := range []string{"enable", "start", "disable", "stop"} {
					before := len(f.calls)
					target := f.request.Target
					target.Manager = "auto" // Saved backend, not a new autodetection.
					if err := f.manager.Control(t.Context(), target, operation); err != nil {
						t.Fatal(operation, err)
					}
					enabled := operation == "enable" || operation == "start"
					running := operation == "start" || operation == "disable"
					if f.enabled != enabled || f.running != running {
						t.Fatal(operation, f.enabled, f.running, f.calls[before:])
					}
				}
				f.enabled, f.running = true, true
				if err := f.manager.Install(t.Context(), f.request); err != nil {
					t.Fatal(err)
				}
				if !f.enabled || !f.running {
					t.Fatal("passive refresh changed existing activation")
				}
				if err := f.manager.Control(t.Context(), f.request.Target, "remove"); err != nil {
					t.Fatal(err)
				}
				if _, err := os.Stat(f.request.Configuration); err != nil {
					t.Fatal("configuration was removed", err)
				}
				if _, err := os.Stat(f.request.Executable); err != nil {
					t.Fatal("executable was removed", err)
				}
				if _, err := os.Stat(f.manager.statePath(f.request.Target)); !os.IsNotExist(err) {
					t.Fatal("registration survived", err)
				}
			})
		}
	}
}

func TestCustomDirectoryIsRegisteredAndRemembered(t *testing.T) {
	for _, backend := range []string{Systemd, OpenRC} {
		f := fixture(t, backend, System)
		f.request.Directory = filepath.Join(f.manager.boundary, "custom-services")
		if err := f.manager.Install(t.Context(), f.request); err != nil {
			t.Fatal(err)
		}
		canonical := filepath.Join(f.manager.canonicalDirectory(f.request.Target), filename(f.request.Target))
		target := filepath.Join(f.request.Directory, filename(f.request.Target))
		link, err := os.Readlink(canonical)
		if err != nil || link != target {
			t.Fatal(link, err)
		}
		if err := f.manager.Control(t.Context(), f.request.Target, "remove"); err != nil {
			t.Fatal(err)
		}
		for _, path := range []string{canonical, target} {
			if _, err := os.Lstat(path); !os.IsNotExist(err) {
				t.Fatal("service file survived", path, err)
			}
		}
	}
}

func TestInstallFlagsHaveAllFourIndependentCombinations(t *testing.T) {
	for _, backend := range []string{Systemd, OpenRC} {
		for _, enabled := range []bool{false, true} {
			for _, start := range []bool{false, true} {
				f := fixture(t, backend, System)
				f.request.Enabled, f.request.Start = enabled, start
				if err := f.manager.Install(t.Context(), f.request); err != nil {
					t.Fatal(err)
				}
				if f.enabled != enabled || f.running != start {
					t.Fatal(backend, enabled, start, f.calls)
				}
			}
		}
	}
}

func TestFailedStartupRollsBackFilesAndOnlyNewActivation(t *testing.T) {
	for _, wasEnabled := range []bool{false, true} {
		f := fixture(t, Systemd, System)
		f.enabled = wasEnabled
		f.request.Enabled, f.request.Start = true, true
		f.fail = " start "
		if err := f.manager.Install(t.Context(), f.request); err == nil {
			t.Fatal("expected failure")
		}
		if f.enabled != wasEnabled {
			t.Fatal("rollback changed previous activation", f.calls)
		}
		unit := filepath.Join(f.manager.systemUnits, filename(f.request.Target))
		for _, path := range []string{unit, f.manager.statePath(f.request.Target)} {
			if _, err := os.Lstat(path); !os.IsNotExist(err) {
				t.Fatal("partial installation survived", path, err)
			}
		}
	}
}

func TestForeignModifiedAndSymlinkedFilesAreNeverAdoptedOrDeleted(t *testing.T) {
	for _, kind := range []string{"foreign", "modified", "symlink", "writable-directory"} {
		t.Run(kind, func(t *testing.T) {
			f := fixture(t, Systemd, System)
			path := filepath.Join(f.manager.systemUnits, filename(f.request.Target))
			if kind == "modified" {
				if err := f.manager.Install(t.Context(), f.request); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte("admin-edited unit\n"), 0644); err != nil {
					t.Fatal(err)
				}
				if err := f.manager.Control(t.Context(), f.request.Target, "remove"); err == nil {
					t.Fatal("modified file was deleted")
				}
			} else {
				if err := os.MkdirAll(f.manager.systemUnits, 0755); err != nil {
					t.Fatal(err)
				}
				if kind == "writable-directory" {
					if err := os.Chmod(f.manager.systemUnits, 0777); err != nil {
						t.Fatal(err)
					}
				} else if kind == "symlink" {
					if err := os.Symlink(f.request.Configuration, path); err != nil {
						t.Fatal(err)
					}
				} else if err := os.WriteFile(path, []byte("foreign unit\n"), 0644); err != nil {
					t.Fatal(err)
				}
				if err := f.manager.Install(t.Context(), f.request); err == nil {
					t.Fatal("unsafe target accepted")
				}
			}
			if _, err := os.Stat(f.request.Configuration); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestAutoDetectionAmbiguityAndOpenRCUserPrerequisites(t *testing.T) {
	f := fixture(t, Systemd, System)
	f.manager.active = func(string) bool { return false }
	f.request.Manager = "auto"
	if err := f.manager.Install(t.Context(), f.request); err == nil {
		t.Fatal("inactive manager auto-detected")
	}
	f.manager.active = func(string) bool { return true }
	if err := f.manager.Install(t.Context(), f.request); err == nil {
		t.Fatal("ambiguous manager auto-detected")
	}
	if os.Geteuid() != 0 {
		f = fixture(t, OpenRC, User)
		f.manager.runtimeDirectory = ""
		if err := f.manager.Install(t.Context(), f.request); err == nil {
			t.Fatal("missing user runtime accepted")
		}
		f = fixture(t, OpenRC, User)
		f.manager.run = func(context.Context, string, string, ...string) (string, error) {
			return "old OpenRC without user mode", nil
		}
		if err := f.manager.Install(t.Context(), f.request); err == nil {
			t.Fatal("old OpenRC silently became system service")
		}
	}
}

func TestPackageOwnedUnitIsPreservedByRemove(t *testing.T) {
	for _, backend := range []string{Systemd, OpenRC} {
		f := fixture(t, backend, System)
		target := Target{Name: DefaultName, Manager: backend, Scope: System}
		path := filepath.Join(f.manager.systemInit, DefaultName)
		if backend == Systemd {
			path = filepath.Join(f.manager.vendorUnits[0], DefaultName+".service")
		}
		raw, err := PackageDefinition(backend)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, raw, 0755); err != nil {
			t.Fatal(err)
		}
		if err := f.manager.Control(t.Context(), target, "remove"); err != nil {
			t.Fatal(err)
		}
		actual, err := os.ReadFile(path)
		if err != nil || string(actual) != string(raw) {
			t.Fatal("package file changed", err)
		}
	}
}

func TestOpenRCPackageDispatcherSupportsACustomDefinitionDirectory(t *testing.T) {
	f := fixture(t, OpenRC, System)
	f.request.Name = DefaultName
	f.request.Directory = filepath.Join(f.manager.boundary, "custom")
	dispatcher := filepath.Join(f.manager.systemInit, DefaultName)
	content, err := PackageDefinition(OpenRC)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(dispatcher), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dispatcher, content, 0755); err != nil {
		t.Fatal(err)
	}
	if err := f.manager.Install(t.Context(), f.request); err != nil {
		t.Fatal(err)
	}
	custom := filepath.Join(f.request.Directory, DefaultName)
	override := filepath.Join(f.manager.systemConf, DefaultName)
	raw, err := os.ReadFile(override)
	if err != nil || !strings.Contains(string(raw), custom) {
		t.Fatal(string(raw), err)
	}
	if err := f.manager.Control(t.Context(), f.request.Target, "remove"); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{custom, override} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatal("CLI-owned file survived", path, err)
		}
	}
	if actual, err := os.ReadFile(dispatcher); err != nil || string(actual) != string(content) {
		t.Fatal("dispatcher changed", err)
	}
}

func TestManualDefaultInstallHandlesMergedUsrWithoutVendorUnit(t *testing.T) {
	f := fixture(t, Systemd, System)
	f.request.Name = DefaultName
	if err := os.MkdirAll(f.manager.vendorUnits[0], 0755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(f.manager.boundary, "lib-systemd")
	if err := os.Symlink(f.manager.vendorUnits[0], link); err != nil {
		t.Fatal(err)
	}
	f.manager.vendorUnits = append(f.manager.vendorUnits, link)
	if err := f.manager.Install(t.Context(), f.request); err != nil {
		t.Fatal(err)
	}
}

func TestIncompleteRollbackRetainsAnExplicitlyRecoverableRegistration(t *testing.T) {
	f := fixture(t, Systemd, System)
	f.request.Start, f.request.Enabled = true, true
	original := f.manager.run
	f.manager.run = func(ctx context.Context, scope, tool string, args ...string) (string, error) {
		if slices.Contains(args, "start") || slices.Contains(args, "stop") {
			return "", errors.New("injected unrecoverable runtime error")
		}
		return original(ctx, scope, tool, args...)
	}
	err := f.manager.Install(t.Context(), f.request)
	if err == nil || !strings.Contains(err.Error(), "registration retained") {
		t.Fatal(err)
	}
	if _, err := os.Stat(f.manager.statePath(f.request.Target)); err != nil {
		t.Fatal("recovery metadata disappeared", err)
	}
}

func TestCanceledOperationsDoNotCreateRegistrations(t *testing.T) {
	f := fixture(t, Systemd, System)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := f.manager.Install(ctx, f.request); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if err := f.manager.Control(ctx, f.request.Target, "enable"); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if len(f.calls) != 0 {
		t.Fatal(f.calls)
	}
	if _, err := os.Stat(f.manager.systemState); !os.IsNotExist(err) {
		t.Fatal("canceled installation touched service metadata", err)
	}
}
