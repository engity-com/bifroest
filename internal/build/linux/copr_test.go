package linux

import (
	"archive/tar"
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/klauspost/compress/zstd"
)

// Build the real spec and run its real scriptlets against tiny owned fixtures.
// The source archive deliberately contains a fixture builder, not the product.
func TestCOPRSpecFixture(t *testing.T) {
	container := os.Getenv("BIFROEST_TEST_LINUX_PACKAGE_RUNTIME")
	if container == "" {
		t.Skip("set the explicit docker/podman runtime for a disposable RPM fixture")
	}
	if container != "docker" && container != "podman" {
		t.Fatal("unsupported container runtime")
	}
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64" {
		t.Skip("native amd64/arm64 Linux host required")
	}
	repo, err := filepath.Abs("../../..")
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	for _, directory := range []string{"SOURCES", "SPECS"} {
		if err := os.Mkdir(filepath.Join(root, directory), 0755); err != nil {
			t.Fatal(err)
		}
	}
	// Match the pinned Fedora 44 image's RPM libraries. Download only these
	// tooling RPMs; loading the whole DNF repository exceeds our fixture budget.
	// Their signatures are verified using the key shipped in that pinned image.
	nativeArch := map[string]string{"amd64": "x86_64", "arm64": "aarch64"}[runtime.GOARCH]
	for _, tool := range []string{"rpm-build-6.0.1-2.fc44", "python3-3.14.3-2.fc44", "python3-libs-3.14.3-2.fc44"} {
		filename := tool + "." + nativeArch + ".rpm"
		url := "https://dl.fedoraproject.org/pub/fedora/linux/releases/44/Everything/" + nativeArch + "/os/Packages/" + tool[:1] + "/" + filename
		downloadCOPRFixtureTool(t, url, filepath.Join(root, "build-tools", filename))
	}
	spec, err := os.ReadFile(filepath.Join(repo, "contrib/packages/linux/bifroest.spec"))
	if err != nil {
		t.Fatal(err)
	}
	for _, version := range []string{"1.2.3-beta1", "1.2.3"} {
		payload := fixturePayload(t)
		if err := os.WriteFile(payload.Binary, []byte("#!/bin/sh\nprintf '%s\\n' \"$*\" >> /fixture-service-calls\n"), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(payload.Root, "contrib/configurations/on-host.yaml"), []byte("# "+version+"\n"), 0640); err != nil {
			t.Fatal(err)
		}
		contents, err := payload.Contents()
		if err != nil {
			t.Fatal(err)
		}
		profile, err := PAMProfileContent("rpm", payload.Root)
		if err != nil {
			t.Fatal(err)
		}
		contents = append(contents, profile)
		bundle := t.TempDir()
		if err := StageRPM(contents, filepath.Join(bundle, ".fixture-payload"), time.Unix(1234567890, 0)); err != nil {
			t.Fatal(err)
		}
		scripts := filepath.Join(bundle, "contrib/packages/linux")
		if err := os.MkdirAll(scripts, 0755); err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"postinstall", "preremove", "postremove"} {
			raw, err := os.ReadFile(filepath.Join(repo, "contrib/packages/linux", name))
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(scripts, name), raw, 0644); err != nil {
				t.Fatal(err)
			}
		}
		fixture := `import pathlib, shutil, sys
root = pathlib.Path("var/copr")
if sys.argv[1] == "build":
    root.mkdir(parents=True)
    shutil.copytree(".fixture-payload", root / "payload")
elif sys.argv[1] == "check":
    assert (root / "payload/usr/bin/bifroest").stat().st_mode & 0o777 == 0o755
else:
    raise SystemExit(1)
`
		if err := os.WriteFile(filepath.Join(scripts, "copr-build.py"), []byte(fixture), 0644); err != nil {
			t.Fatal(err)
		}
		filename := "bifroest-source-with-webui-bundle.tzst"
		sourceDir := filepath.Join(root, "SOURCES", version)
		if err := os.Mkdir(sourceDir, 0755); err != nil {
			t.Fatal(err)
		}
		digest := writeCOPRFixtureBundle(t, bundle, filepath.Join(sourceDir, filename))
		if err := os.WriteFile(filepath.Join(root, "SOURCES", "checksums-"+version), []byte(digest+"  "+filename+"\n"), 0644); err != nil {
			t.Fatal(err)
		}
		if strings.Count(string(spec), "@UPSTREAM_VERSION@") != 1 {
			t.Fatal("expected a single version placeholder in the COPR spec template")
		}
		raw := strings.Replace(string(spec), "@UPSTREAM_VERSION@", version, 1)
		if err := os.WriteFile(filepath.Join(root, "SPECS", version+".spec"), []byte(raw), 0644); err != nil {
			t.Fatal(err)
		}
	}
	script := `set -eu
fixture_owner=$(stat -c '%u:%g' /fixture)
# Rootful and rootless engines expose different UID maps. Return all generated
# files to the mount's original owner before Go removes its owned temporary tree.
trap 'chown -R "$fixture_owner" /fixture' EXIT
rpmkeys --import "/etc/pki/rpm-gpg/RPM-GPG-KEY-fedora-44-$(uname -m)"
rpmkeys --checksig /fixture/build-tools/*.rpm
# Only tool preparation skips distribution scriptlets/dependency resolution;
# the Bifroest package operations below execute their real scriptlets normally.
rpm -U --nodeps --noscripts --notriggers /fixture/build-tools/*.rpm
mkdir -p /fixture/BUILD /fixture/BUILDROOT /fixture/RPMS /fixture/SRPMS
# Query real RPM macro expansion, including EL9's parallel Python selection.
for rhel in 0 9 10; do
    python=python3
    if [ "$rhel" = 9 ]; then python=python3.12; fi
    rpmspec -q --buildrequires --define "rhel $rhel" /fixture/SPECS/1.2.3.spec > "/fixture/buildrequires-$rhel"
    grep -Fx '(python3 >= 3.12 or python3.12 >= 3.12)' "/fixture/buildrequires-$rhel"
    rpmspec -P --define "rhel $rhel" /fixture/SPECS/1.2.3.spec > "/fixture/parsed-$rhel.spec"
    grep -F "$python contrib/packages/linux/copr-build.py build" "/fixture/parsed-$rhel.spec"
    grep -F "$python contrib/packages/linux/copr-build.py check" "/fixture/parsed-$rhel.spec"
done
for version in 1.2.3-beta1 1.2.3; do
    cp "/fixture/SOURCES/$version/bifroest-source-with-webui-bundle.tzst" /fixture/SOURCES/bifroest-source-with-webui-bundle.tzst
    cp "/fixture/SOURCES/checksums-$version" /fixture/SOURCES/bifroest-checksums.txt
    rpmbuild -ba --nodeps --define '_topdir /fixture' --define '_smp_build_ncpus 1' "/fixture/SPECS/$version.spec"
done
first=$(find /fixture/RPMS -name 'bifroest-1.2.3~beta1-*.rpm')
second=$(find /fixture/RPMS -name 'bifroest-1.2.3-*.rpm')
test "$(rpm -qp --qf '%{NAME}' "$first")" = bifroest
rpm -qp --requires "$first" | grep -q 'pam >= 1.4'
rpm -qp --configfiles "$first" | grep -qx /etc/engity/bifroest/configuration.yaml
rpm -qp --configfiles "$first" | grep -qx /etc/pam.d/bifroest
rpm -qp --requires "$first" | grep -qx authselect
rpm -qp --scripts "$first" | grep -q -- '--enabled=false --start=false'
test "$(find /fixture/SRPMS -name 'bifroest-1.2.3~beta1-*.src.rpm' | wc -l)" = 1
test "$(find /fixture/SRPMS -name 'bifroest-1.2.3-*.src.rpm' | wc -l)" = 1
rpm -qp --requires /fixture/SRPMS/bifroest-1.2.3-*.src.rpm | grep -Fx '(python3 >= 3.12 or python3.12 >= 3.12)'
rpm -i --nodeps "$first"
test "$(stat -c '%a:%u:%g' /usr/bin/bifroest)" = 755:0:0
test "$(stat -c '%a:%u:%g' /etc/engity/bifroest/configuration.yaml)" = 640:0:0
test "$(stat -c '%a:%u:%g' /etc/pam.d/bifroest)" = 644:0:0
grep -q -- '--enabled=false --start=false' /fixture-service-calls
printf '# keep my configuration\n' > /etc/engity/bifroest/configuration.yaml
printf '# keep my PAM policy\n' > /etc/pam.d/bifroest
: > /fixture-service-calls
rpm -U --nodeps "$second"
grep -q '# keep my configuration' /etc/engity/bifroest/configuration.yaml
grep -q '# keep my PAM policy' /etc/pam.d/bifroest
if grep -E 'service (start|stop|enable|disable|remove|restart)( |$)' /fixture-service-calls; then exit 1; fi
rpm -e --nodeps bifroest
grep -q 'service remove' /fixture-service-calls
test ! -e /usr/bin/bifroest
test ! -e /usr/lib/systemd/system/bifroest.service
grep -q '# keep my configuration' /etc/engity/bifroest/configuration.yaml.rpmsave
grep -q '# keep my PAM policy' /etc/pam.d/bifroest.rpmsave
# These RPM targets label only a tiny shell fixture, not a cross-built product.
for target in i386 i686 x86_64_v2 riscv64 ppc64le s390x; do
    rpmspec -P --target "$target" /fixture/SPECS/1.2.3.spec > "/fixture/parsed-$target.spec"
    grep -F -- "--rpm-arch \"$target\"" "/fixture/parsed-$target.spec"
    rpmbuild -bb --nodeps --target "$target" --define '_topdir /fixture' --define '_smp_build_ncpus 1' /fixture/SPECS/1.2.3.spec
    variant=$(find "/fixture/RPMS/$target" -name 'bifroest-1.2.3-*.rpm')
    test "$(rpm -qp --qf '%{ARCH}' "$variant")" = "$target"
    rpm -qp --requires "$variant" | grep -qx authselect
    rpm -qp --configfiles "$variant" | grep -qx /etc/pam.d/bifroest
done
`
	if err := os.WriteFile(filepath.Join(root, "check.sh"), []byte(script), 0644); err != nil {
		t.Fatal(err)
	}
	image := "registry.fedoraproject.org/fedora@sha256:b664a3226fca5915be74536f7c466bef6d69a2fc4830af9fd3e50e2855fbb4fc"
	name := fmt.Sprintf("bifroest-copr-fixture-%x", sha256.Sum256([]byte(root)))[:46]
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		_ = exec.CommandContext(ctx, container, "rm", "--force", name).Run()
	})
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Minute)
	defer cancel()
	command := exec.CommandContext(ctx, container, "run", "--rm", "--name", name,
		"--memory=256m", "--memory-swap=256m", "--pids-limit=64",
		"-v", root+":/fixture:Z", image, "sh", "/fixture/check.sh")
	raw, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("COPR spec fixture failed: %v\n%s", err, raw)
	}
	t.Log(string(raw))
}

func downloadCOPRFixtureTool(t *testing.T, url, filename string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK || response.Request.URL.Scheme != "https" {
		t.Fatalf("Fedora fixture tool download: HTTP %d: %s", response.StatusCode, url)
	}
	const maximum = 16 << 20
	raw, err := io.ReadAll(io.LimitReader(response.Body, maximum+1))
	if err != nil || len(raw) > maximum {
		t.Fatalf("invalid or oversized Fedora fixture tool: %s: %v", url, err)
	}
	if err := os.MkdirAll(filepath.Dir(filename), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filename, raw, 0644); err != nil {
		t.Fatal(err)
	}
}

func writeCOPRFixtureBundle(t *testing.T, source, filename string) string {
	t.Helper()
	file, err := os.Create(filename)
	if err != nil {
		t.Fatal(err)
	}
	encoder, err := zstd.NewWriter(file, zstd.WithEncoderConcurrency(1))
	if err != nil {
		t.Fatal(err)
	}
	writer := tar.NewWriter(encoder)
	err = filepath.WalkDir(source, func(name string, entry os.DirEntry, err error) error {
		if err != nil || name == source {
			return err
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		header, err := tar.FileInfoHeader(info, "")
		if err != nil {
			return err
		}
		header.Name = strings.TrimPrefix(filepath.ToSlash(name), filepath.ToSlash(source)+"/")
		if err := writer.WriteHeader(header); err != nil || entry.IsDir() {
			return err
		}
		input, err := os.Open(name)
		if err != nil {
			return err
		}
		defer func() { _ = input.Close() }()
		_, err = io.Copy(writer, input)
		return err
	})
	for _, err := range []error{err, writer.Close(), encoder.Close(), file.Close()} {
		if err != nil {
			t.Fatal(err)
		}
	}
	raw, err := os.ReadFile(filename)
	if err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf("%x", sha256.Sum256(raw))
}
