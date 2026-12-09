// Package linuxservice owns Linux service definitions and their registration.
// The renderer is portable so release tooling uses exactly the CLI's templates.
package linuxservice

import (
	"fmt"
	"path"
	"regexp"
	"strings"
	"unicode/utf8"
)

const (
	Systemd              = "systemd"
	OpenRC               = "openrc"
	System               = "system"
	User                 = "user"
	DefaultName          = "bifroest"
	DefaultConfiguration = "/etc/engity/bifroest/configuration.yaml"
	PackageExecutable    = "/usr/bin/bifroest"
	definitionMarker     = "# Engity Bifroest service definition v1\n"
	packageMarker        = "# Engity Bifroest package OpenRC dispatcher v1\n"
)

var namePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,95}$`)

type Target struct {
	Name    string
	Manager string
	Scope   string
}

func (t Target) Normalized() (Target, error) {
	if t.Name == "" {
		t.Name = DefaultName
	}
	if t.Manager == "" {
		t.Manager = "auto"
	}
	if t.Scope == "" {
		t.Scope = System
	}
	if !namePattern.MatchString(t.Name) || strings.HasSuffix(t.Name, ".service") {
		return t, fmt.Errorf("invalid service name %q: use a plain name without .service", t.Name)
	}
	if t.Manager != "auto" && t.Manager != Systemd && t.Manager != OpenRC {
		return t, fmt.Errorf("invalid service manager %q", t.Manager)
	}
	if t.Scope != System && t.Scope != User {
		return t, fmt.Errorf("invalid service scope %q", t.Scope)
	}
	return t, nil
}

type Definition struct {
	Target
	Executable       string
	Configuration    string
	Watch            string
	RuntimeDirectory string
}

func cleanPath(value string) bool {
	return path.IsAbs(value) && path.Clean(value) == value && utf8.ValidString(value) &&
		strings.IndexFunc(value,func(r rune) bool { return r < 32 || r == 127 }) == -1
}

func (d Definition) validate() error {
	t, err := d.Target.Normalized()
	if err != nil {
		return err
	}
	if t != d.Target || d.Manager == "auto" {
		return fmt.Errorf("service definition requires an explicit, normalized target")
	}
	for _, path := range []string{d.Executable, d.Configuration} {
		if !cleanPath(path) {
			return fmt.Errorf("service requires a clean absolute path: %q", path)
		}
	}
	if d.Manager == Systemd && strings.ContainsAny(d.Executable,"\"'`$%\\") {
		return fmt.Errorf("unsupported special character in systemd executable path; use a stable path without quotes, backticks, backslashes, $ or %%")
	}
	if d.Watch != "off" && d.Watch != "preserve" && d.Watch != "reconnect" && d.Watch != "reuse" {
		return fmt.Errorf("invalid service watch mode %q", d.Watch)
	}
	if d.Scope == User && d.Manager == OpenRC && !cleanPath(d.RuntimeDirectory) {
		return fmt.Errorf("OpenRC user services require an absolute XDG_RUNTIME_DIR")
	}
	return nil
}

func shellQuote(value string) string { return "'" + strings.ReplaceAll(value, "'", "'\"'\"'") + "'" }

func unitQuote(value string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`, "%", "%%").Replace(value) + `"`
}

func Render(d Definition) ([]byte, error) {
	if err := d.validate(); err != nil {
		return nil, err
	}
	if d.Manager == OpenRC {
		return []byte("#!/sbin/openrc-run\n" + definitionMarker + openRCBody(d)), nil
	}
	target := "multi-user.target"
	network := "Wants=network.target\nAfter=network.target\n"
	if d.Scope == User {
		target, network = "default.target", ""
	}
	return fmt.Appendf(nil, `%s[Unit]
Description=Engity Bifroest SSH server (%s)
%s
[Service]
Type=simple
ExecStart=:%s "run" %s %s
Restart=on-failure
RestartSec=5s

[Install]
WantedBy=%s
`, definitionMarker, d.Name, network, unitQuote(d.Executable),
		unitQuote("--configuration="+d.Configuration), unitQuote("--watch="+d.Watch), target), nil
}

func defaultDefinition(manager string) Definition {
	return Definition{Target: Target{Name: DefaultName, Manager: manager, Scope: System},
		Executable: PackageExecutable, Configuration: DefaultConfiguration, Watch: "off"}
}

func PackageDefinition(manager string) ([]byte, error) {
	d := defaultDefinition(manager)
	if manager != OpenRC {
		return Render(d)
	}
	// conf.d is loaded by openrc-run before the service script. The package
	// owns the dispatcher; an explicit CLI installation owns its override.
	return []byte("#!/sbin/openrc-run\n" + packageMarker +
		`if [ -n "${bifroest_definition:-}" ]; then
    . "$bifroest_definition"
else
` + openRCBody(d) + "fi\n"), nil
}

func openRCBody(d Definition) string {
	depend := "    need net\n"
	pid := shellQuote("/run/" + d.Name + ".pid")
	if d.Scope == User {
		depend = "    :\n"
		pid = shellQuote(path.Join(d.RuntimeDirectory, "bifroest-"+d.Name+".pid"))
	}
	// Do not use OpenRC's eval-based command_args expansion. Paths and watch
	// values are passed as separate quoted arguments, even with shell syntax.
	return fmt.Sprintf(`description="Engity Bifroest SSH server"
if [ -z "${bifroest_executable+x}" ]; then bifroest_executable=%s; fi
if [ -z "${bifroest_configuration+x}" ]; then bifroest_configuration=%s; fi
if [ -z "${bifroest_watch+x}" ]; then bifroest_watch=%s; fi
command="$bifroest_executable"
pidfile=%s
depend() {
%s}
start() {
    ebegin "Starting ${RC_SVCNAME}"
    start-stop-daemon --start --background --make-pidfile \
        --pidfile "$pidfile" --exec "$command" -- \
        run "--configuration=$bifroest_configuration" "--watch=$bifroest_watch"
    eend $?
}
stop() {
    ebegin "Stopping ${RC_SVCNAME}"
    start-stop-daemon --stop --pidfile "$pidfile" --exec "$command" --retry TERM/30/KILL/5
    eend $?
}
`, shellQuote(d.Executable), shellQuote(d.Configuration), shellQuote(d.Watch), pid, depend)
}

func openRCOverride(d Definition, customDefinition string) []byte {
	if customDefinition != "" {
		return []byte(definitionMarker + "bifroest_definition=" + shellQuote(customDefinition) + "\n")
	}
	return []byte(definitionMarker +
		"bifroest_executable=" + shellQuote(d.Executable) + "\n" +
		"bifroest_configuration=" + shellQuote(d.Configuration) + "\n" +
		"bifroest_watch=" + shellQuote(d.Watch) + "\n")
}
