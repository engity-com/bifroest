package linux

import (
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/engity-com/bifroest/internal/build/licensefiles"
	linuxservice "github.com/engity-com/bifroest/internal/service/linux"
)

type Payload struct {
	Root, Binary, Notices, BrowserManifest, GoLicense string
	GoLicenseSource                                   string
}

// Contents is the one file/permission policy for release packages and COPR.
func (p Payload) Contents() ([]Content, error) {
	var result []Content
	add := func(source, target, kind string, mode uint32) error {
		source, err := filepath.Abs(source)
		if err != nil {
			return err
		}
		info, err := os.Lstat(source)
		if err != nil || !info.Mode().IsRegular() {
			return fmt.Errorf("native Linux package input is not a regular file: %s: %v", source, err)
		}
		result = append(result, Content{Source: source, Target: "/" + target, Type: kind, Info: FileInfo{Mode: mode}})
		return nil
	}
	for _, input := range []struct {
		source, target, kind string
		mode                 uint32
	}{
		{p.Binary, BinaryPath, "", 0755},
		{p.Notices, DocumentationPath + "/THIRD_PARTY_NOTICES.txt", "license", 0644},
		{p.BrowserManifest, DocumentationPath + "/BROWSER_BUILD.json", "", 0644},
		{filepath.Join(p.Root, "README.md"), DocumentationPath + "/README.md", "", 0644},
		{filepath.Join(p.Root, "SECURITY.md"), DocumentationPath + "/SECURITY.md", "", 0644},
		{filepath.Join(p.Root, "contrib/configurations/on-host.yaml"), ConfigurationPath, "config|noreplace", 0640},
	} {
		if err := add(input.source, input.target, input.kind, input.mode); err != nil {
			return nil, err
		}
	}
	goLicenseSource := p.GoLicenseSource
	if goLicenseSource == "" {
		goLicenseSource = filepath.Join(p.Root, "cmd", "build", "third-party-licenses", p.GoLicense)
	}
	licenses, err := licensefiles.CollectWithGoLicense(p.Root, goLicenseSource, p.GoLicense)
	if err != nil {
		return nil, err
	}
	for _, license := range licenses {
		if err := add(license.Source, DocumentationPath+"/"+license.Name, "license", 0644); err != nil {
			return nil, err
		}
	}
	return result, nil
}

func serviceContent(format, directory string) (Content, error) {
	manager, target, mode := linuxservice.Systemd, "/usr/lib/systemd/system/bifroest.service", uint32(0644)
	if format == "apk" {
		manager, target, mode = linuxservice.OpenRC, "/etc/init.d/bifroest", 0755
	}
	raw, err := linuxservice.PackageDefinition(manager)
	if err != nil {
		return Content{}, err
	}
	source := filepath.Join(directory, "service-definition")
	if err := os.WriteFile(source, raw, 0600); err != nil {
		return Content{}, err
	}
	return Content{Source: source, Target: target, Info: FileInfo{Mode: mode}}, nil
}

// StageRPM exports a fresh payload and an RPM %files list, without nFPM or
// service-manager side effects. Existing destinations are never overwritten.
func StageRPM(contents []Content, destination string, stamp time.Time) error {
	if _, err := os.Lstat(destination); !os.IsNotExist(err) {
		return fmt.Errorf("staging destination already exists or is inaccessible: %s", destination)
	}
	if err := os.MkdirAll(filepath.Dir(destination), 0755); err != nil {
		return err
	}
	work, err := os.MkdirTemp(filepath.Dir(destination), ".rpm-stage-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(work) }()
	service, err := serviceContent("rpm", work)
	if err != nil {
		return err
	}
	contents = append(append([]Content(nil), contents...), service)
	slices.SortFunc(contents, func(a, b Content) int { return strings.Compare(a.Target, b.Target) })
	payload := filepath.Join(work, "payload")
	if err := os.Mkdir(payload, 0755); err != nil {
		return err
	}
	seen, directories := map[string]bool{}, map[string]bool{}
	var list strings.Builder
	for _, item := range contents {
		name := item.Target
		if !strings.HasPrefix(name, "/") || path.Clean(name) != name || name == "/" || name == "/.rpm-files" ||
			strings.ContainsAny(name, "\"\\%") || strings.IndexFunc(name, func(r rune) bool { return r < 32 || r == 127 }) >= 0 || seen[name] ||
			item.Info.Mode == 0 || item.Info.Mode&^0777 != 0 {
			return fmt.Errorf("invalid or duplicate RPM payload path/mode: %s", name)
		}
		seen[name] = true
		info, err := os.Lstat(item.Source)
		if err != nil || !info.Mode().IsRegular() {
			return fmt.Errorf("RPM payload input is not a regular file: %s", item.Source)
		}
		target := filepath.Join(payload, filepath.FromSlash(strings.TrimPrefix(name, "/")))
		if err := os.MkdirAll(filepath.Dir(target), 0755); err != nil {
			return err
		}
		if err := copyPayloadFile(item.Source, target, os.FileMode(item.Info.Mode), stamp); err != nil {
			return err
		}
		flag := ""
		switch item.Type {
		case "":
		case "license":
			flag = "%license "
		case "config|noreplace":
			flag = "%config(noreplace) "
		default:
			return fmt.Errorf("unsupported RPM payload type: %s", item.Type)
		}
		fmt.Fprintf(&list, "%%attr(%04o,root,root) %s%s\n", item.Info.Mode, flag, strconv.Quote(name))
		if name == "/"+ConfigurationPath {
			directories["/etc/engity"], directories["/etc/engity/bifroest"] = true, true
		}
		if strings.HasPrefix(name, "/"+DocumentationPath+"/") {
			for dir := path.Dir(name); strings.HasPrefix(dir, "/"+DocumentationPath); dir = path.Dir(dir) {
				directories[dir] = true
			}
		}
	}
	names := make([]string, 0, len(directories))
	for name := range directories {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		fmt.Fprintf(&list, "%%dir %%attr(0755,root,root) %s\n", strconv.Quote(name))
	}
	if err := os.WriteFile(filepath.Join(payload, ".rpm-files"), []byte(list.String()), 0644); err != nil {
		return err
	}
	return os.Rename(payload, destination)
}

func copyPayloadFile(source, target string, mode os.FileMode, stamp time.Time) error {
	input, err := os.Open(source)
	if err != nil {
		return err
	}
	defer func() { _ = input.Close() }()
	output, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(output, input)
	closeErr := output.Close()
	if copyErr != nil {
		return copyErr
	}
	if closeErr != nil {
		return closeErr
	}
	if err := os.Chmod(target, mode); err != nil {
		return err
	}
	return os.Chtimes(target, stamp, stamp)
}
