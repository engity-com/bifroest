// Package linux creates native packages from already built, verified binaries.
// It never compiles Bifröst or installs packaging tools.
package linux

import (
	"context"
	"debug/elf"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

const BinaryPath = "usr/bin/bifroest"
const ConfigurationPath = "etc/engity/bifroest/configuration.yaml"
const DocumentationPath = "usr/share/doc/bifroest"

type Content struct {
	Source string   `json:"src"`
	Target string   `json:"dst"`
	Type   string   `json:"type,omitempty"`
	Info   FileInfo `json:"file_info"`
}

type FileInfo struct {
	Mode  uint32    `json:"mode"`
	MTime time.Time `json:"mtime"`
	Owner string    `json:"owner"`
	Group string    `json:"group"`
}

type Request struct {
	Format, Architecture, Edition, Version, Vendor, SourceRoot, Output string
	Time                                                               time.Time
	Contents                                                           []Content
}

// Supported reports architectures in the portable release package matrix.
func Supported(architecture, edition string) bool {
	if edition != "generic" && edition != "extended" {
		return false
	}
	if edition == "extended" {
		return slices.Contains([]string{"386", "amd64", "armv7", "arm64"}, architecture)
	}
	return slices.Contains([]string{"386", "amd64", "armv6", "armv7", "arm64", "riscv64"}, architecture)
}

// SupportedNativeRPM also permits Extended targets built with the native
// distribution toolchain, independently of our portable release build images.
func SupportedNativeRPM(architecture, edition string) bool {
	return Supported(architecture, edition) ||
		edition == "extended" && slices.Contains([]string{"riscv64", "ppc64le", "s390x"}, architecture)
}

func SupportedFormat(format, architecture, edition string) bool {
	return Supported(architecture, edition) &&
		(format == "deb" || format == "rpm" || format == "archlinux" || format == "apk" && edition == "generic")
}

func Extension(format string) string {
	if format == "archlinux" {
		return ".pkg.tar.zst"
	}
	return "." + format
}

var (
	versionPattern        = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$`)
	releaseVersionPattern = regexp.MustCompile(`^v?((?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*))(?:-((?:alpha|beta)[1-9][0-9]*))?$`)
)

// Use native version syntax explicitly. nFPM's Arch semver conversion can
// drop the prerelease from .PKGINFO. APK only accepts a limited set of suffixes,
// so non-release builds use their reproducible build timestamp.
func nativeVersion(format, version string, buildTime time.Time) string {
	if release := releaseVersionPattern.FindStringSubmatch(version); release != nil {
		if release[2] == "" {
			return release[1]
		}
		switch format {
		case "archlinux":
			return release[1] + release[2]
		case "apk":
			return release[1] + "_" + release[2]
		default:
			return release[1] + "~" + release[2]
		}
	}
	label := strings.NewReplacer("_", ".", "-", ".").Replace(version)
	switch format {
	case "archlinux":
		return "0.0.0dev." + label + "." + strconv.FormatInt(buildTime.Unix(), 10)
	case "apk":
		return "0.0.0_git" + strconv.FormatInt(buildTime.Unix(), 10)
	default:
		return "0.0.0~" + label + "." + strconv.FormatInt(buildTime.Unix(), 10)
	}
}

// Configuration is deliberately data-only. No templated shell or build command
// comes from version strings, package filenames or the caller's environment.
func Configuration(r Request) (map[string]any, error) {
	if !SupportedFormat(r.Format, r.Architecture, r.Edition) {
		return nil, fmt.Errorf("unsupported Linux package: %s/%s/%s", r.Format, r.Architecture, r.Edition)
	}
	if !versionPattern.MatchString(r.Version) || r.Time.Unix() < 0 {
		return nil, fmt.Errorf("invalid Linux package version or build time")
	}
	name, conflict := "bifroest", "bifroest-extended"
	if r.Edition == "extended" {
		name, conflict = conflict, name
	}
	architecture := strings.Replace(r.Architecture, "armv", "arm", 1)
	version := nativeVersion(r.Format, r.Version, r.Time)
	var dependencies []string
	if r.Edition == "extended" {
		switch r.Format {
		case "deb":
			dependencies = []string{"libc6 (>= 2.34)", "libpam0g (>= 1.4)", "libpam-runtime", "libpam-modules"}
		case "rpm":
			dependencies = []string{"glibc >= 2.34", "pam >= 1.4", "authselect"}
			// RPM package names alone could be satisfied by the wrong
			// multilib architecture (notably 32-bit packages on amd64).
			if r.Architecture == "386" || r.Architecture == "armv7" {
				dependencies = append(dependencies, "libc.so.6(GLIBC_2.34)", "libpam.so.0")
			} else {
				dependencies = append(dependencies, "libc.so.6(GLIBC_2.34)(64bit)", "libpam.so.0()(64bit)")
			}
		default:
			dependencies = []string{"glibc>=2.34", "pam>=1.4", "pambase"}
		}
	}
	contents := append([]Content(nil), r.Contents...)
	if r.Edition == "extended" {
		profile, err := PAMProfileContent(r.Format, r.SourceRoot)
		if err != nil {
			return nil, err
		}
		for _, content := range contents {
			if content.Target == profile.Target {
				return nil, fmt.Errorf("PAM profile is already present in package contents")
			}
		}
		contents = append(contents, profile)
	}
	slices.SortFunc(contents, func(a, b Content) int { return strings.Compare(a.Target, b.Target) })
	for i := range contents {
		contents[i].Info.MTime = r.Time.UTC()
		contents[i].Info.Owner, contents[i].Info.Group = "root", "root"
	}
	preremove := "preremove"
	if r.Format == "archlinux" || r.Format == "apk" {
		preremove = r.Format + "-preremove"
	}
	scripts := map[string]string{
		"postinstall": filepath.Join(r.SourceRoot, "contrib/packages/linux/postinstall"),
		"preremove":   filepath.Join(r.SourceRoot, "contrib/packages/linux/"+preremove),
		"postremove":  filepath.Join(r.SourceRoot, "contrib/packages/linux/postremove"),
	}
	if r.Format == "apk" {
		// Alpine does not use systemd. OpenRC activation is always explicit.
		scripts = map[string]string{
			"preremove":   scripts["preremove"],
			"postinstall": filepath.Join(r.SourceRoot, "contrib/packages/linux/apk-postinstall"),
		}
	}
	return map[string]any{
		"name": name, "arch": architecture, "platform": "linux",
		"version": version, "version_schema": "none", "release": "1",
		"section": "net", "priority": "optional", "maintainer": "Engity GmbH <info@engity.com>",
		"description": "Bifroest SSH server (" + r.Edition + " edition)\nSee the shipped LICENSES and THIRD_PARTY_NOTICES.txt for bundled third-party terms.",
		"vendor":      r.Vendor, "homepage": "https://bifroest.engity.org",
		"license": "Apache-2.0", "mtime": r.Time.UTC(), "disable_globbing": true,
		"conflicts": []string{conflict}, "provides": []string{"bifroest-server"},
		"depends": dependencies, "contents": contents,
		"scripts": scripts,
		"deb":     map[string]string{"compression": "gzip"},
		"rpm":     map[string]string{"compression": "gzip", "buildhost": "bifroest"},
		"archlinux": map[string]any{
			"packager": "Engity GmbH <info@engity.com>",
			"scripts":  map[string]string{"postupgrade": filepath.Join(r.SourceRoot, "contrib/packages/linux/postinstall")},
		},
		"apk": map[string]any{
			"scripts": map[string]string{"postupgrade": filepath.Join(r.SourceRoot, "contrib/packages/linux/apk-postinstall")},
		},
	}, nil
}

func Build(ctx context.Context, tool string, r Request) error {
	directory, err := os.MkdirTemp(filepath.Dir(r.Output), ".linux-package-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(directory) }()
	service, err := serviceContent(r.Format, directory)
	if err != nil {
		return err
	}
	r.Contents = append(append([]Content(nil), r.Contents...), service)
	config, err := Configuration(r)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(config)
	if err != nil {
		return err
	}
	filename := filepath.Join(directory, "nfpm.json")
	if err := os.WriteFile(filename, raw, 0600); err != nil {
		return err
	}
	target := filepath.Join(directory, "package"+Extension(r.Format))
	command := exec.CommandContext(ctx, tool, "package", "--config", filename, "--packager", r.Format, "--target", target)
	command.Env = append(os.Environ(), "SOURCE_DATE_EPOCH="+strconv.FormatInt(r.Time.Unix(), 10))
	command.Stdout, command.Stderr = os.Stdout, os.Stderr
	if err := command.Run(); err != nil {
		return fmt.Errorf("build %s package: %w", r.Format, err)
	}
	return os.Rename(target, r.Output)
}

// ValidateELF prevents publishing dependency declarations weaker than the
// payload's real ABI requirements. A newer toolchain must update this policy
// explicitly rather than silently produce an uninstallable Extended package.
func ValidateELF(filename, architecture, edition string) error {
	return validateELF(filename, architecture, edition, true)
}

// ValidateNativeELF keeps architecture, Generic/static and Extended/PAM checks.
// Native RPM builds derive additional ABI requirements from their own chroot;
// they must not claim the portable release RPM's maximum glibc ABI baseline.
func ValidateNativeELF(filename, architecture, edition string) error {
	return validateELF(filename, architecture, edition, false)
}

func validateELF(filename, architecture, edition string, portable bool) error {
	file, err := elf.Open(filename)
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	machines := map[string]elf.Machine{
		"386": elf.EM_386, "amd64": elf.EM_X86_64, "armv6": elf.EM_ARM,
		"armv7": elf.EM_ARM, "arm64": elf.EM_AARCH64, "riscv64": elf.EM_RISCV,
		"ppc64le": elf.EM_PPC64, "s390x": elf.EM_S390,
	}
	class := elf.ELFCLASS64
	if slices.Contains([]string{"386", "armv6", "armv7"}, architecture) {
		class = elf.ELFCLASS32
	}
	data := elf.ELFDATA2LSB
	if architecture == "s390x" {
		data = elf.ELFDATA2MSB
	}
	supported := Supported(architecture, edition)
	if !portable {
		supported = SupportedNativeRPM(architecture, edition)
	}
	if !supported || file.Machine != machines[architecture] || file.Class != class || file.Data != data ||
		file.Type != elf.ET_EXEC && file.Type != elf.ET_DYN {
		return fmt.Errorf("native Linux package has an unexpected ELF platform")
	}
	libraries, err := file.ImportedLibraries()
	if err != nil {
		return err
	}
	if edition == "generic" {
		for _, program := range file.Progs {
			if program.Type == elf.PT_INTERP {
				return fmt.Errorf("generic package must not require a dynamic loader")
			}
		}
		if len(libraries) != 0 {
			return fmt.Errorf("generic package must not require shared libraries")
		}
		return nil
	}
	if !slices.Contains(libraries, "libpam.so.0") || !slices.Contains(libraries, "libc.so.6") {
		return fmt.Errorf("extended package must use the system PAM and glibc ABI")
	}
	for _, library := range libraries {
		if !slices.Contains([]string{"libpam.so.0", "libc.so.6", "libpthread.so.0", "libdl.so.2", "libresolv.so.2"}, library) {
			return fmt.Errorf("undeclared Extended library dependency: %s", library)
		}
	}
	if !portable {
		return nil
	}
	symbols, err := file.ImportedSymbols()
	if err != nil {
		return err
	}
	for _, symbol := range symbols {
		if strings.HasPrefix(symbol.Version, "GLIBC_") {
			version := strings.TrimPrefix(symbol.Version, "GLIBC_")
			var major, minor int
			if _, err := fmt.Sscanf(version, "%d.%d", &major, &minor); err != nil || major > 2 || major == 2 && minor > 34 {
				return fmt.Errorf("extended package exceeds declared glibc 2.34 baseline: %s", symbol.Version)
			}
		} else if strings.HasPrefix(symbol.Version, "LIBPAM_") && symbol.Version != "LIBPAM_1.0" {
			return fmt.Errorf("extended package exceeds declared PAM ABI: %s", symbol.Version)
		}
	}
	return nil
}
