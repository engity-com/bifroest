package linuxservice

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestTargetsAndDefinitionEscaping(t *testing.T) {
	for _, name := range []string{"", "../ssh", "-ssh", "ssh.service", "bad name", "bad\nname", "a;touch-pwned", "a@b"} {
		target, err := (Target{Name: name}).Normalized()
		if name == "" {
			if err != nil || target.Name != DefaultName {
				t.Fatal(target, err)
			}
		} else if err == nil {
			t.Fatal("unsafe name accepted", name)
		}
	}
	for _, manager := range []string{Systemd, OpenRC} {
		for _, scope := range []string{System, User} {
			d := defaultDefinition(manager)
			d.Scope = scope
			d.Executable = `/opt/Bifroest's $cash/%exec/bifroest`
			if manager == Systemd {
				d.Executable = "/opt/Bifroest executable/bifroest"
			}
			d.Configuration = `/etc/quotes '" $ (not-a-command) %config.yaml`
			d.RuntimeDirectory = "/run/user/1000"
			rendered, err := Render(d)
			if err != nil {
				t.Fatal(err)
			}
			if manager == Systemd {
				if !strings.Contains(string(rendered), "%%config") {
					t.Fatal(string(rendered))
				}
				if (scope == User) != strings.Contains(string(rendered), "WantedBy=default.target") {
					t.Fatal(string(rendered))
				}
			} else if sh, err := exec.LookPath("sh"); err == nil {
				command := exec.CommandContext(t.Context(), sh, "-n")
				command.Stdin = strings.NewReader(string(rendered))
				if output, err := command.CombinedOutput(); err != nil {
					t.Fatalf("%v: %s", err, output)
				}
			}
		}
	}
}

func TestOpenRCPassesLiteralArgumentsWithoutEval(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("requires native POSIX paths and shell")
	}
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("requires POSIX sh")
	}
	for _, mode := range []string{"standalone", "package-conf", "package-custom"} {
		root := t.TempDir()
		bin := filepath.Join(root, "test-bin")
		if err := os.Mkdir(bin, 0755); err != nil {
			t.Fatal(err)
		}
		// A hyphenated command is valid, but not a POSIX shell function name.
		// Use a real stub executable so this also exercises Ubuntu's dash.
		stub := "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"$TEST_ARGUMENTS\"\n"
		if err := os.WriteFile(filepath.Join(bin, "start-stop-daemon"), []byte(stub), 0755); err != nil {
			t.Fatal(err)
		}
		executable := filepath.Join(root, `bin ' "$; %`)
		configuration := filepath.Join(root, `config ' "$; $(touch pwned).yaml`)
		definition := defaultDefinition(OpenRC)
		definition.Executable, definition.Configuration, definition.Watch = executable, configuration, "reuse"
		raw, err := Render(definition)
		if err != nil {
			t.Fatal(err)
		}
		if mode != "standalone" {
			raw, err = PackageDefinition(OpenRC)
			if err != nil {
				t.Fatal(err)
			}
		}
		script := "set -eu\nRC_SVCNAME=bifroest\n"
		if mode == "package-conf" {
			script += string(openRCOverride(definition, ""))
		} else if mode == "package-custom" {
			custom := filepath.Join(root, `service ' "$; %`)
			content, err := Render(definition)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(custom, content, 0700); err != nil {
				t.Fatal(err)
			}
			script += string(openRCOverride(definition, custom))
		}
		script += string(raw) + `
ebegin() { :; }
eend() { return "$1"; }
start
`
		arguments := filepath.Join(root, "arguments")
		command := exec.CommandContext(t.Context(), sh)
		command.Dir = root
		command.Env = append(os.Environ(), "TEST_ARGUMENTS="+arguments,
			"PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"))
		command.Stdin = strings.NewReader(script)
		if output, err := command.CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, output)
		}
		actual, err := os.ReadFile(arguments)
		if err != nil {
			t.Fatal(err)
		}
		for _, literal := range []string{executable, "--configuration=" + configuration, "--watch=reuse"} {
			if !strings.Contains(string(actual), literal+"\n") {
				t.Fatal("argument was changed", literal, string(actual))
			}
		}
		if _, err := os.Stat(filepath.Join(root, "pwned")); !os.IsNotExist(err) {
			t.Fatal("shell expansion executed")
		}
	}
}

func TestSystemdAcceptsLiteralExecutableAndArguments(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("requires native Linux systemd parser")
	}
	analyze, err := exec.LookPath("systemd-analyze")
	if err != nil {
		t.Skip("systemd-analyze unavailable")
	}
	directory := t.TempDir()
	definition := defaultDefinition(Systemd)
	definition.Name = "bifroest-test"
	definition.Executable = filepath.Join(directory, "binary with spaces")
	definition.Configuration = filepath.Join(directory, `config ' "$ %`)
	if err := os.WriteFile(definition.Executable, []byte("#!/bin/sh\nexit 0\n"), 0755); err != nil {
		t.Fatal(err)
	}
	raw, err := Render(definition)
	if err != nil {
		t.Fatal(err)
	}
	filename := filepath.Join(directory, "bifroest-test.service")
	if err := os.WriteFile(filename, raw, 0600); err != nil {
		t.Fatal(err)
	}
	command := exec.CommandContext(t.Context(), analyze, "verify", "--man=no", filename)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s\n%s", err, output, raw)
	}
}
