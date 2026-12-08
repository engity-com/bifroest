package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/engity-com/bifroest/internal/sourcebundle"
)

func projectComponents(root, revision, version string, sources []sourcebundle.File) ([]sourcebundle.Component, error) {
	var evidence []string
	for _, file := range sources {
		if file.Name == "REUSE.toml" || file.Name == "LICENSE" ||
			strings.HasPrefix(file.Name, "LICENSES/") ||
			strings.HasPrefix(file.Name, "cmd/build/third-party-licenses/") ||
			strings.HasPrefix(file.Name, "web/licenses/") ||
			licenseName(filepath.Base(file.Name)) {
			evidence = append(evidence, file.Name)
		}
	}
	result := []sourcebundle.Component{{
		Name: "github.com/engity-com/bifroest", Version: version, Ecosystem: "project",
		Source:          "https://github.com/engity-com/bifroest/tree/" + revision,
		LicenseDeclared: "LicenseRef-Bifroest-Source-Tree", LicenseFiles: evidence,
		Scope: "project source tree, including separately licensed vendored code/data; consult REUSE.toml and original notices, not a blanket Apache-2.0 claim",
	}}
	raw, err := os.ReadFile(filepath.Join(root, "internal", "conpty", "pin.json"))
	if err != nil {
		return nil, err
	}
	var pin struct {
		Version, PackageSHA256 string
		Payloads               []struct{ Arch, SHA256 string }
	}
	if err := json.Unmarshal(raw, &pin); err != nil {
		return nil, err
	}
	if pin.Version == "" || pin.PackageSHA256 == "" || len(pin.Payloads) == 0 {
		return nil, fmt.Errorf("incomplete ConPTY source pin")
	}
	for _, payload := range pin.Payloads {
		if payload.Arch != "386" && payload.Arch != "amd64" && payload.Arch != "arm64" {
			return nil, fmt.Errorf("unsupported pinned ConPTY architecture %q", payload.Arch)
		}
		name := "internal/conpty/assets/" + payload.Arch + "/conpty.dll"
		digest, err := sourcebundle.DigestFile(filepath.Join(root, filepath.FromSlash(name)))
		if err != nil || digest != payload.SHA256 {
			return nil, fmt.Errorf("pinned ConPTY source payload differs: %s", name)
		}
		result = append(result, sourcebundle.Component{
			Name:    "Microsoft.Windows.Console.ConPTY/" + payload.Arch,
			Version: pin.Version, Ecosystem: "nuget-payload",
			Source: "https://api.nuget.org/v3-flatcontainer/microsoft.windows.console.conpty/" +
				pin.Version + "/microsoft.windows.console.conpty." + pin.Version + ".nupkg",
			Integrity: "sha256:" + digest, LicenseDeclared: "MIT",
			LicenseFiles: []string{"internal/conpty/LICENSE.txt"},
			Scope: "vendored interface DLL subset only: " + name +
				"; original NuGet package SHA256 (not this DLL digest): " + pin.PackageSHA256,
		})
	}
	return result, nil
}
