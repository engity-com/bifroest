package linux

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// Only small fixture packages are installed, in disposable owned containers.
// No host installation, product compilation or product daemon is needed.
// Images are pulled first; installation itself is offline.
func TestNativePackageLifecycle(t *testing.T) {
	containerRuntime := os.Getenv("BIFROEST_TEST_LINUX_PACKAGE_RUNTIME")
	if containerRuntime == "" {
		t.Skip("set BIFROEST_TEST_LINUX_PACKAGE_RUNTIME=docker or podman for isolated installation tests")
	}
	if containerRuntime != "docker" && containerRuntime != "podman" {
		t.Fatal("only explicit owned docker/podman containers are supported")
	}
	if runtime.GOOS != "linux" {
		t.Skip("native Linux container host required")
	}
	if runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64" {
		t.Skip("lifecycle fixture images support amd64/arm64 hosts")
	}
	nfpm, err := exec.LookPath("nfpm")
	if err != nil {
		t.Fatal(err)
	}
	sourceRoot, err := filepath.Abs("../../..")
	if err != nil {
		t.Fatal(err)
	}
	testExecutable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	testBinary, err := os.ReadFile(testExecutable)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range []struct{ format, image, install, upgrade, remove, version, finalVersion string }{
		{"deb", "docker.io/library/debian@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e",
			"dpkg -i /packages/first.deb", "dpkg --force-confold -i /packages/second.deb", "dpkg -r bifroest",
			"dpkg-query -W -f='${Version}' bifroest", "1.2.3-1"},
		{"rpm", "registry.fedoraproject.org/fedora@sha256:b664a3226fca5915be74536f7c466bef6d69a2fc4830af9fd3e50e2855fbb4fc",
			"rpm -i /packages/first.rpm", "rpm -U /packages/second.rpm", "rpm -e bifroest",
			"rpm -q --qf '%{VERSION}-%{RELEASE}' bifroest", "1.2.3-1"},
		{"archlinux", "docker.io/library/archlinux@sha256:7ce4d7b3fadf988721f261c0905557907eaa30f6edc3ada279b0515cdfe567bc",
			"pacman -U --noconfirm /packages/first.pkg.tar.zst", "pacman -U --noconfirm /packages/second.pkg.tar.zst", "pacman -R --noconfirm bifroest",
			"pacman -Q bifroest | cut -d ' ' -f 2", "1.2.3-1"},
		{"apk", "docker.io/library/alpine@sha256:469c9ea410b9215eaee7976ba6c0639039b444be8e5d638f7abbada189971eb2",
			"apk --no-network add --allow-untrusted /packages/first.apk", "apk --no-network add --allow-untrusted /packages/second.apk", "apk --no-network del bifroest",
			"apk --no-network list --installed bifroest | cut -d ' ' -f 1", "bifroest-1.2.3-r1"},
	} {
		t.Run(entry.format, func(t *testing.T) {
			// Pull separately: installation itself is deliberately offline.
			pull := exec.CommandContext(t.Context(), containerRuntime, "pull", entry.image)
			pull.Stdout, pull.Stderr = os.Stdout, os.Stderr
			if err := pull.Run(); err != nil {
				t.Fatal(err)
			}
			directory := t.TempDir()
			source := filepath.Join(directory, "fixture")
			config := filepath.Join(directory, "configuration.yaml")
			versionFile := filepath.Join(directory, "version")
			for i, version := range []string{"v1.2.3-beta1", "v1.2.3"} {
				if err := os.WriteFile(source, testBinary, 0755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(versionFile, []byte(version+"\n"), 0644); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(config, fmt.Appendf(nil, "# shipped %s\n", version), 0640); err != nil {
					t.Fatal(err)
				}
				request := Request{Format: entry.format, Architecture: runtime.GOARCH, Edition: "generic",
					Version: version, Time: time.Unix(1234567890, 0), SourceRoot: sourceRoot,
					Output: filepath.Join(directory, []string{"first", "second"}[i]+Extension(entry.format)),
					Contents: []Content{
						{Source: source, Target: "/" + BinaryPath, Info: FileInfo{Mode: 0755}},
						{Source: config, Target: "/" + ConfigurationPath, Type: "config|noreplace", Info: FileInfo{Mode: 0640}},
						{Source: versionFile, Target: "/usr/share/bifroest-fixture/version", Info: FileInfo{Mode: 0644}},
					}}
				if err := Build(t.Context(), nfpm, request); err != nil {
					t.Fatal(err)
				}
			}
			script := `set -eu
mkdir -p /run/systemd/system /run/openrc /usr/bin
touch /run/openrc/softlevel
touch /bifroest-fixture-container
cat > /usr/bin/systemctl <<'STUB'
#!/bin/sh
printf '%s\n' "$*" >> /service-actions
case "$*" in
    *is-enabled*) if [ -f /fixture-enabled ]; then echo enabled; else echo disabled; exit 1; fi ;;
    *is-active*) if [ -f /fixture-running ]; then echo active; else echo inactive; exit 3; fi ;;
esac
case " $* " in
    *" enable "*) touch /fixture-enabled ;;
    *" disable "*) rm -f /fixture-enabled ;;
    *" start "*) touch /fixture-running ;;
    *" stop "*) rm -f /fixture-running ;;
esac
STUB
cat > /usr/bin/rc-service <<'STUB'
#!/bin/sh
printf '%s\n' "$*" >> /service-actions
case " $* " in
    *" status "*) test -f /fixture-running || exit 3 ;;
    *" start "*) touch /fixture-running ;;
    *" stop "*) rm -f /fixture-running ;;
esac
STUB
cat > /usr/bin/rc-update <<'STUB'
#!/bin/sh
printf '%s\n' "$*" >> /service-actions
case " $* " in
    *" add "*)
        mkdir -p /etc/runlevels/default
        ln -sf /etc/init.d/bifroest /etc/runlevels/default/bifroest
        touch /fixture-enabled ;;
    *" del "*)
        rm -f /etc/runlevels/default/bifroest /fixture-enabled ;;
esac
STUB
chmod 755 /usr/bin/systemctl /usr/bin/rc-service /usr/bin/rc-update
: > /service-actions
{{INSTALL}}
test -f /var/lib/engity/bifroest/services/bifroest.json
grep -q -- '--enabled=false --start=false' /fixture-calls
if grep -E '(^| )(start|stop|enable|disable|restart|add|del)( |$)' /service-actions; then
    echo 'initial package installation activated the service' >&2
    exit 1
fi
bifroest service enable
bifroest service start
test -f /fixture-enabled
test -f /fixture-running
: > /service-actions
test "$(bifroest)" = v1.2.3-beta1
test "$(stat -c '%a:%u:%g' /usr/bin/bifroest)" = 755:0:0
test "$(stat -c '%a:%u:%g' /etc/engity/bifroest/configuration.yaml)" = 640:0:0
printf '# my local configuration\n' > /etc/engity/bifroest/configuration.yaml
{{UPGRADE}}
test -f /fixture-enabled
test -f /fixture-running
test "$(bifroest)" = v1.2.3
actual_version="$({{VERSION}})"
if [ "$actual_version" != '{{FINAL_VERSION}}' ]; then
    printf 'unexpected installed version: %s (expected %s)\n' "$actual_version" '{{FINAL_VERSION}}' >&2
    exit 1
fi
grep -q 'my local configuration' /etc/engity/bifroest/configuration.yaml
if grep -E '(^| )(start|stop|enable|disable|restart|add|del)( |$)' /service-actions; then
    echo 'installation or upgrade changed service activation' >&2
    exit 1
fi
# Explicit relocation must not overwrite the package-owned vendor definition.
bifroest service remove
test -f {{VENDOR_DEFINITION}}
bifroest service install --serviceManager={{MANAGER}} \
    --serviceDirectory=/opt/bifroest-fixture-services --enabled=false --start=false
test -f /opt/bifroest-fixture-services/{{SERVICE_FILENAME}}
test ! -e /fixture-enabled
test ! -e /fixture-running
bifroest service enable
bifroest service start
{{REMOVE}}
test ! -e /usr/bin/bifroest
test ! -e /var/lib/engity/bifroest/services/bifroest.json
test ! -e /fixture-enabled
test ! -e /fixture-running
test ! -e /opt/bifroest-fixture-services/{{SERVICE_FILENAME}}
grep -q 'stop' /service-actions
`
			manager,vendor,name := "systemd","/usr/lib/systemd/system/bifroest.service","bifroest.service"
			if entry.format == "apk" { manager,vendor,name = "openrc","/etc/init.d/bifroest","bifroest" }
			script = strings.NewReplacer("{{INSTALL}}", entry.install, "{{UPGRADE}}", entry.upgrade,
				"{{REMOVE}}", entry.remove, "{{VERSION}}", entry.version, "{{FINAL_VERSION}}", entry.finalVersion,
				"{{MANAGER}}",manager,"{{VENDOR_DEFINITION}}",vendor,"{{SERVICE_FILENAME}}",name).Replace(script)
			command := exec.CommandContext(t.Context(), containerRuntime, "run", "--rm", "--network=none",
				"--memory=256m", "--memory-swap=256m", "--pids-limit=64",
				"--env", "BIFROEST_NATIVE_SERVICE_FIXTURE=1",
				"--volume", directory+":/packages:ro,Z", entry.image, "/bin/sh", "-ec", script)
			command.Stdout, command.Stderr = os.Stdout, os.Stderr
			if err := command.Run(); err != nil {
				t.Fatal(err)
			}
		})
	}
}
