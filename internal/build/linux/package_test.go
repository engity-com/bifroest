package linux

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"debug/buildinfo"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/engity-com/bifroest"
)

func TestConfigurationKeepsNativeDependenciesAndConfigurationOwnership(t *testing.T) {
	for _, format := range []string{"deb", "rpm", "archlinux", "apk"} {
		for _, edition := range []string{"generic", "extended"} {
			r := Request{Format: format, Architecture: "armv7", Edition: edition,
				Version: "v1.2.3-beta1", Time: time.Unix(1234567890, 0), SourceRoot: "/project"}
			config, err := Configuration(r)
			if format == "apk" && edition == "extended" {
				if err == nil {
					t.Fatal("APK must reject Extended")
				}
				continue
			}
			if err != nil {
				t.Fatal(err)
			}
			if config["arch"] != "arm7" || config["version"] != nativeVersion(format, r.Version, r.Time) || config["mtime"] != r.Time.UTC() {
				t.Fatal(config)
			}
			name, conflict := "bifroest", "bifroest-extended"
			if edition == "extended" {
				name, conflict = conflict, name
			}
			if config["name"] != name || !reflect.DeepEqual(config["conflicts"], []string{conflict}) {
				t.Fatal(config)
			}
			dependencies := config["depends"].([]string)
			if edition == "generic" && len(dependencies) != 0 || edition == "extended" && len(dependencies) < 2 {
				t.Fatal(dependencies)
			}
			if edition == "extended" && !strings.Contains(strings.Join(dependencies, " "), "2.34") {
				t.Fatal(dependencies)
			}
		}
	}
	for _, arch := range []string{"386", "amd64", "armv6", "armv7", "arm64", "riscv64"} {
		if !Supported(arch, "generic") {
			t.Fatal(arch)
		}
	}
	for _, arch := range []string{"armv6", "riscv64", "unknown"} {
		if Supported(arch, "extended") {
			t.Fatal(arch)
		}
	}
}

func TestNativeRPMArchitecturesDoNotExpandPortableReleaseTargets(t *testing.T) {
	for _, architecture := range []string{"386", "amd64", "armv7", "arm64", "riscv64", "ppc64le", "s390x"} {
		if !SupportedNativeRPM(architecture, "extended") {
			t.Fatal("native Extended RPM target is blocked", architecture)
		}
	}
	for _, architecture := range []string{"ppc64", "unknown"} {
		if SupportedNativeRPM(architecture, "extended") {
			t.Fatal("unexpected native RPM architecture", architecture)
		}
	}
	if SupportedNativeRPM("riscv64", "unknown") {
		t.Fatal("unknown native RPM edition accepted")
	}
	for _, architecture := range []string{"riscv64", "ppc64le", "s390x"} {
		if Supported(architecture, "extended") {
			t.Fatal("native target leaked into portable Extended releases", architecture)
		}
		for _, format := range []string{"rpm", "deb"} {
			if SupportedFormat(format, architecture, "extended") {
				t.Fatal("native target leaked into portable packages", format, architecture)
			}
			if architecture != "riscv64" && SupportedFormat(format, architecture, "generic") {
				t.Fatal("native-only target leaked into Generic release packages", format, architecture)
			}
		}
	}
}

func TestNativeVersionsRetainPrereleasesAndAcceptCILabels(t *testing.T) {
	stamp := time.Unix(1234567890, 0)
	for format, prerelease := range map[string]string{
		"deb": "1.2.3~beta1", "rpm": "1.2.3~beta1", "archlinux": "1.2.3beta1", "apk": "1.2.3_beta1",
	} {
		if got := nativeVersion(format, "v1.2.3-beta1", stamp); got != prerelease {
			t.Fatal(format, got)
		}
		if got := nativeVersion(format, "v1.2.3", stamp); got != "1.2.3" {
			t.Fatal(format, got)
		}
		for _, label := range []string{"development", "main", "pr-1234", "branch_with_underscores", "v"} {
			config, err := Configuration(Request{Format: format, Architecture: "amd64", Edition: "generic", Version: label, Time: stamp})
			if err != nil {
				t.Fatal(label, err)
			}
			version := config["version"].(string)
			if !strings.HasPrefix(version, "0.0.0") || !strings.Contains(version, "1234567890") {
				t.Fatal(version)
			}
		}
		for _, label := range []string{"", "../bad", "bad\nvalue", "$(touch bad)"} {
			if _, err := Configuration(Request{Format: format, Architecture: "amd64", Edition: "generic", Version: label, Time: stamp}); err == nil {
				t.Fatal(label)
			}
		}
	}
}

func TestNativePackageRoundTripAndReproducibility(t *testing.T) {
	if os.Getenv("BIFROEST_TEST_LINUX_PACKAGES") != "1" {
		t.Skip("run mise run test:packages:linux with the pinned native package tools")
	}
	nfpm, err := exec.LookPath("nfpm")
	if err != nil {
		t.Fatal(err)
	}
	info, err := buildinfo.ReadFile(nfpm)
	if err != nil {
		t.Fatal(err)
	}
	if info.Main.Path != "github.com/goreleaser/nfpm/v2" || info.Main.Version != "v"+bifroest.ToolVersion("nfpm") {
		t.Fatal(info.Main)
	}
	sevenzip, err := exec.LookPath("7zz")
	if err != nil {
		t.Fatal(err)
	}
	sourceRoot, err := filepath.Abs("../../..")
	if err != nil {
		t.Fatal(err)
	}
	for _, format := range []string{"deb", "rpm", "archlinux", "apk"} {
		t.Run(format, func(t *testing.T) {
			root := t.TempDir()
			source := filepath.Join(root, "fixture")
			payload := []byte("#!/bin/sh\nexit 0\n")
			if err := os.WriteFile(source, payload, 0755); err != nil {
				t.Fatal(err)
			}
			config := filepath.Join(root, "config")
			if err := os.WriteFile(config, []byte("# local account configuration\n"), 0600); err != nil {
				t.Fatal(err)
			}
			r := Request{Format: format, Architecture: "amd64", Edition: "generic",
				Version: "v1.2.3-beta1", Vendor: "Engity GmbH", Time: time.Unix(1234567890, 0), SourceRoot: sourceRoot,
				Contents: []Content{
					{Source: source, Target: "/" + BinaryPath, Info: FileInfo{Mode: 0755}},
					{Source: config, Target: "/" + ConfigurationPath, Type: "config|noreplace", Info: FileInfo{Mode: 0640}},
				}}
			var first []byte
			for i := 0; i < 2; i++ {
				r.Output = filepath.Join(root, []string{"first", "second"}[i]+Extension(format))
				if err := Build(t.Context(), nfpm, r); err != nil {
					t.Fatal(err)
				}
				raw, err := os.ReadFile(r.Output)
				if err != nil {
					t.Fatal(err)
				}
				if i == 0 {
					first = raw
				} else if !bytes.Equal(first, raw) {
					t.Fatal("native package bytes are not reproducible")
				}
			}
			extracted := filepath.Join(root, "extracted")
			if err := Extract(t.Context(), sevenzip, r.Output, extracted); err != nil {
				t.Fatal(err)
			}
			for name, expected := range map[string][]byte{BinaryPath: payload, ConfigurationPath: []byte("# local account configuration\n")} {
				actual, err := os.ReadFile(filepath.Join(extracted, filepath.FromSlash(name)))
				if err != nil || !bytes.Equal(actual, expected) {
					t.Fatal(name, err)
				}
			}
			if format == "archlinux" || format == "apk" {
				raw, err := os.ReadFile(filepath.Join(extracted, ".PKGINFO"))
				if err != nil {
					t.Fatal(err)
				}
				for _, expected := range []string{"pkgname = bifroest", "arch = x86_64", "pkgver = " + nativeVersion(format, r.Version, r.Time)} {
					if !strings.Contains(string(raw), expected) {
						t.Fatalf("missing %s in %s", expected, raw)
					}
				}
				if format == "archlinux" && !strings.Contains(string(raw), "backup = "+ConfigurationPath) {
					t.Fatal(string(raw))
				}
			}
			if format == "rpm" && runtime.GOOS == "linux" {
				if rpm, err := exec.LookPath("rpm"); err == nil {
					for _, args := range [][]string{
						{"-qp", "--qf", "%{NAME} %{ARCH} %{VERSION} %{RELEASE}", r.Output},
						{"-qp", "--configfiles", r.Output},
						{"-qp", "--scripts", r.Output},
					} {
						raw, err := exec.CommandContext(t.Context(), rpm, args...).CombinedOutput()
						if err != nil {
							t.Fatalf("%v: %s", err, raw)
						}
						t.Log(string(raw))
					}
				}
			}
		})
	}
}

func TestNativePackageMetadataMatrix(t *testing.T) {
	if os.Getenv("BIFROEST_TEST_LINUX_PACKAGES") != "1" {
		t.Skip("requires pinned packaging tools")
	}
	sourceRoot, err := filepath.Abs("../../..")
	if err != nil {
		t.Fatal(err)
	}
	architectures := []struct{ goarch, deb, rpm, arch, apk string }{
		{"386", "i386", "i386", "i686", "x86"},
		{"amd64", "amd64", "x86_64", "x86_64", "x86_64"},
		{"armv6", "armhf", "armv6hl", "armv6h", "armhf"},
		{"armv7", "armhf", "armv7hl", "armv7h", "armv7"},
		{"arm64", "arm64", "aarch64", "aarch64", "aarch64"},
		{"riscv64", "riscv64", "riscv64", "riscv64", "riscv64"},
	}
	for _, architecture := range architectures {
		for _, format := range []string{"deb", "rpm", "archlinux", "apk"} {
			for _, edition := range []string{"generic", "extended"} {
				if !SupportedFormat(format, architecture.goarch, edition) {
					continue
				}
				t.Run(format+"/"+architecture.goarch+"/"+edition, func(t *testing.T) {
					directory := t.TempDir()
					source := filepath.Join(directory, "fixture")
					if err := os.WriteFile(source, []byte("small metadata fixture\n"), 0644); err != nil {
						t.Fatal(err)
					}
					request := Request{Format: format, Architecture: architecture.goarch, Edition: edition,
						Version: "v1.2.3-beta1", Time: time.Unix(1234567890, 0), SourceRoot: sourceRoot,
						Output:   filepath.Join(directory, "fixture"+Extension(format)),
						Contents: []Content{{Source: source, Target: "/" + ConfigurationPath, Type: "config|noreplace", Info: FileInfo{Mode: 0640}}}}
					if err := Build(t.Context(), "nfpm", request); err != nil {
						t.Fatal(err)
					}
					var metadata string
					expectedArch := ""
					switch format {
					case "deb":
						raw, err := exec.CommandContext(t.Context(), "7zz", "x", "-so", "-tAr", request.Output, "control.tar.gz").Output()
						if err != nil {
							t.Fatal(err)
						}
						decoder, err := gzip.NewReader(bytes.NewReader(raw))
						if err != nil {
							t.Fatal(err)
						}
						reader := tar.NewReader(decoder)
						conffile, pamConffile := false, false
						for {
							header, err := reader.Next()
							if err == io.EOF {
								break
							}
							if err != nil {
								t.Fatal(err)
							}
							content, err := io.ReadAll(reader)
							if err != nil {
								t.Fatal(err)
							}
							switch strings.TrimPrefix(header.Name, "./") {
							case "control":
								metadata = string(content)
							case "conffiles":
								conffile = strings.Contains(string(content), "/"+ConfigurationPath)
								pamConffile = strings.Contains(string(content), "/"+PAMProfilePath)
							}
						}
						if err := decoder.Close(); err != nil {
							t.Fatal(err)
						}
						if !conffile {
							t.Fatal("missing Debian conffile")
						}
						if pamConffile != (edition == "extended") {
							t.Fatal("incorrect Debian PAM conffile ownership", edition)
						}
						expectedArch = "Architecture: " + architecture.deb
					case "rpm":
						if _, err := exec.LookPath("rpm"); err != nil {
							t.Skip("RPM metadata query tool unavailable; lifecycle tests use a native RPM container")
						}
						raw, err := exec.CommandContext(t.Context(), "rpm", "-qp", "--qf",
							"%{ARCH}\\n[%{REQUIRENAME} %{REQUIREFLAGS:depflags} %{REQUIREVERSION}\\n]\\n[%{FILENAMES} %{FILEFLAGS:fflags}\\n]", request.Output).CombinedOutput()
						if err != nil {
							t.Fatalf("%v: %s", err, raw)
						}
						metadata, expectedArch = string(raw), architecture.rpm
						if !strings.HasPrefix(metadata, architecture.rpm+"\n") {
							t.Fatal(metadata)
						}
						if !strings.Contains(metadata, "/"+ConfigurationPath+" cn") {
							t.Fatal("missing RPM config/noreplace flags", metadata)
						}
						if strings.Contains(metadata, "/"+PAMProfilePath+" cn") != (edition == "extended") {
							t.Fatal("incorrect RPM PAM config/noreplace flags", metadata)
						}
					default:
						extracted := filepath.Join(directory, "extracted")
						if err := Extract(t.Context(), "7zz", request.Output, extracted); err != nil {
							t.Fatal(err)
						}
						raw, err := os.ReadFile(filepath.Join(extracted, ".PKGINFO"))
						if err != nil {
							t.Fatal(err)
						}
						metadata = string(raw)
						expectedArch = "arch = " + architecture.arch
						if format == "apk" {
							expectedArch = "arch = " + architecture.apk
						} else if strings.Contains(metadata, "backup = "+PAMProfilePath) != (edition == "extended") {
							t.Fatal("incorrect Arch PAM backup ownership", metadata)
						}
					}
					if !strings.Contains(metadata, expectedArch) {
						t.Fatal(metadata, expectedArch)
					}
					if edition == "extended" {
						for _, dependency := range []string{"2.34", "pam", "1.4"} {
							if !strings.Contains(metadata, dependency) {
								t.Fatal("missing dependency", dependency, metadata)
							}
						}
						if architecture.goarch == "amd64" {
							extracted := filepath.Join(directory, "pam-extracted")
							if err := Extract(t.Context(), "7zz", request.Output, extracted); err != nil {
								t.Fatal(err)
							}
							profile, err := PAMProfileContent(format, sourceRoot)
							if err != nil {
								t.Fatal(err)
							}
							expected, err := os.ReadFile(profile.Source)
							if err != nil {
								t.Fatal(err)
							}
							actual, err := os.ReadFile(filepath.Join(extracted, PAMProfilePath))
							if err != nil || !bytes.Equal(actual, expected) {
								t.Fatal("package did not contain its exact reviewed PAM policy", err)
							}
						}
					} else if strings.Contains(metadata, "libc6") || strings.Contains(metadata, "glibc") || strings.Contains(metadata, "libpam") {
						t.Fatal("Generic must not depend on glibc/PAM", metadata)
					}
				})
			}
		}
	}
}

func TestPackageExtractionRejectsUnsafePayloads(t *testing.T) {
	for _, name := range []string{"../outside", "/absolute", "a/../../outside", `a\b`, "a\nb"} {
		if _, err := packagePath(name); err == nil {
			t.Fatal("unsafe name accepted", name)
		}
	}
	for _, kind := range []byte{tar.TypeSymlink, tar.TypeLink, tar.TypeChar} {
		var raw bytes.Buffer
		writer := tar.NewWriter(&raw)
		if err := writer.WriteHeader(&tar.Header{Name: "link", Typeflag: kind, Linkname: "../outside"}); err != nil {
			t.Fatal(err)
		}
		if err := writer.Close(); err != nil {
			t.Fatal(err)
		}
		root, err := os.OpenRoot(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		err = extractTar(root, &raw)
		_ = root.Close()
		if err == nil {
			t.Fatal("non-regular payload accepted")
		}
	}
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if err := extractCPIO(root, strings.NewReader("070701")); err != io.ErrUnexpectedEOF {
		t.Fatal(err)
	}
}
