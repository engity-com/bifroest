// SPDX-License-Identifier: Apache-2.0

package main

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"path"
	"regexp"
	"strings"

	"github.com/BurntSushi/toml"
)

const dependencyToolPackageMaximumBytes = 64 << 20

type dependencyNugetTool struct {
	name, packageID string
	payload         *regexp.Regexp
}

// These HTTP-backed tools have version-specific package hashes and layouts.
// Inspect the packages as data only: never install or execute their payloads.
var dependencyNugetTools = []dependencyNugetTool{
	{"signtool", "microsoft.windows.sdk.buildtools", regexp.MustCompile(`^bin/[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/x64/signtool\.exe$`)},
	{"azure_signing", "microsoft.artifactsigning.client", regexp.MustCompile(`^bin/x64/Azure\.CodeSigning\.Dlib\.dll$`)},
}

type dependencyNugetToolPin struct {
	Version  string `toml:"version"`
	URL      string `toml:"url"`
	Format   string `toml:"format"`
	BinPath  string `toml:"bin_path"`
	Checksum string `toml:"checksum"`
}

type dependencyToolPackageUpdate struct {
	changed bool
	details []string
}

func (tool dependencyNugetTool) packageURL(version string) string {
	return fmt.Sprintf("https://api.nuget.org/v3-flatcontainer/%s/%s/%s.%s.nupkg", tool.packageID, version, tool.packageID, version)
}

func (this *dependencies) dependencyToolPackageUpdates(ctx context.Context, catalog *dependencyToolCatalog, configuration []byte) ([]byte, map[string]dependencyToolPackageUpdate, error) {
	var source struct {
		Templates struct {
			WindowsBuild struct {
				Tools map[string]dependencyNugetToolPin `toml:"tools"`
			} `toml:"windows-build"`
		} `toml:"task_templates"`
	}
	if _, err := toml.Decode(string(configuration), &source); err != nil {
		return nil, nil, fmt.Errorf("read MISE package pins: %w", err)
	}
	updated := bytes.Clone(configuration)
	updates := make(map[string]dependencyToolPackageUpdate)
	for _, tool := range dependencyNugetTools {
		version, exists := catalog.versions[tool.name]
		if !exists {
			continue
		}
		pin, exists := source.Templates.WindowsBuild.Tools[tool.name]
		variable := "{{ vars.tool_version_" + tool.name + " }}"
		if !exists || pin.Version != variable || pin.URL != tool.packageURL(variable) || pin.Format != "zip" {
			return nil, nil, fmt.Errorf("%s must contain the managed %s NuGet package pin", dependencyMisePath, tool.name)
		}
		url := tool.packageURL(version.Value)
		raw, err := this.downloadToolPackage(ctx, url)
		if err != nil {
			return nil, nil, fmt.Errorf("resolve %s package: %w", tool.name, err)
		}
		binPath, checksum, err := tool.inspectPackage(version.Value, raw)
		if err != nil {
			return nil, nil, fmt.Errorf("inspect %s package: %w", tool.name, err)
		}
		updated, err = replaceDependencyNugetToolPin(updated, tool.name, binPath, checksum)
		if err != nil {
			return nil, nil, err
		}
		// Check the resulting TOML, not just the textual replacement. Unexpected
		// quoting or layout must fail before any part of the plan is published.
		if _, err := toml.Decode(string(updated), &source); err != nil {
			return nil, nil, fmt.Errorf("validate updated MISE package pins: %w", err)
		}
		if actual := source.Templates.WindowsBuild.Tools[tool.name]; actual.BinPath != binPath || actual.Checksum != checksum {
			return nil, nil, fmt.Errorf("updated %s package pin does not match inspected package", tool.name)
		}
		updates[tool.name] = dependencyToolPackageUpdate{
			changed: pin.BinPath != binPath || pin.Checksum != checksum,
			details: []string{
				"Source package: `" + url + "`",
				"Source package SHA-256: `" + strings.TrimPrefix(checksum, "sha256:") + "`",
				"Tool directory: `" + binPath + "`",
			},
		}
	}
	return updated, updates, nil
}

func (this *dependencies) downloadToolPackage(ctx context.Context, url string) ([]byte, error) {
	if this.toolHTTPClient == nil {
		return nil, fmt.Errorf("missing tool package HTTP client")
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	response, err := this.toolHTTPClient.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("download %s: HTTP %d", url, response.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, dependencyToolPackageMaximumBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > dependencyToolPackageMaximumBytes {
		return nil, fmt.Errorf("tool package exceeds size limit")
	}
	return raw, nil
}

func (tool dependencyNugetTool) inspectPackage(version string, raw []byte) (string, string, error) {
	archive, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		return "", "", err
	}
	var nuspec, payload *zip.File
	for _, file := range archive.File {
		switch {
		case strings.EqualFold(file.Name, tool.packageID+".nuspec"):
			if nuspec != nil {
				return "", "", fmt.Errorf("duplicate NuGet metadata")
			}
			nuspec = file
		case tool.payload.MatchString(file.Name):
			if payload != nil {
				return "", "", fmt.Errorf("ambiguous x64 tool payload")
			}
			payload = file
		}
	}
	if nuspec == nil || payload == nil {
		return "", "", fmt.Errorf("missing NuGet metadata or x64 tool payload")
	}
	metadata, err := readDependencyToolPackageMember(nuspec, 1<<20)
	if err != nil {
		return "", "", err
	}
	var manifest struct {
		XMLName  xml.Name `xml:"package"`
		Metadata struct {
			ID      string `xml:"id"`
			Version string `xml:"version"`
		} `xml:"metadata"`
	}
	if err := xml.Unmarshal(metadata, &manifest); err != nil {
		return "", "", err
	}
	if !strings.EqualFold(manifest.Metadata.ID, tool.packageID) || manifest.Metadata.Version != version {
		return "", "", fmt.Errorf("NuGet package identity does not match %s/%s", tool.packageID, version)
	}
	// Reading the payload also checks its ZIP CRC without extracting anything.
	if _, err := readDependencyToolPackageMember(payload, dependencyToolPackageMaximumBytes); err != nil {
		return "", "", err
	}
	return path.Dir(payload.Name), fmt.Sprintf("sha256:%x", sha256.Sum256(raw)), nil
}

func readDependencyToolPackageMember(file *zip.File, maximum int64) ([]byte, error) {
	if !file.Mode().IsRegular() || file.UncompressedSize64 == 0 || file.UncompressedSize64 > uint64(maximum) {
		return nil, fmt.Errorf("invalid or oversized package member %q", file.Name)
	}
	reader, err := file.Open()
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	raw, err := io.ReadAll(io.LimitReader(reader, maximum+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > maximum {
		return nil, fmt.Errorf("package member %q exceeds size limit", file.Name)
	}
	return raw, nil
}

func replaceDependencyNugetToolPin(configuration []byte, name, binPath, checksum string) ([]byte, error) {
	header := `[task_templates."windows-build".tools.` + name + `]`
	pattern := regexp.MustCompile(`(?m)^` + regexp.QuoteMeta(header) + `[ \t]*\r?$`)
	matches := pattern.FindAllIndex(configuration, -1)
	if len(matches) != 1 {
		return nil, fmt.Errorf("%s must contain exactly one %s table", dependencyMisePath, header)
	}
	start, end := matches[0][1], len(configuration)
	if next := regexp.MustCompile(`(?m)^\[`).FindIndex(configuration[start:]); next != nil {
		end = start + next[0]
	}
	section := bytes.Clone(configuration[start:end])
	for _, field := range []struct{ name, value string }{{"bin_path", binPath}, {"checksum", checksum}} {
		pattern := regexp.MustCompile(`(?m)^[ \t]*` + field.name + `[ \t]*=[ \t]*"([^"\r\n]*)"`)
		matches := pattern.FindAllSubmatchIndex(section, -1)
		if len(matches) != 1 {
			return nil, fmt.Errorf("%s %s must contain exactly one quoted %s", dependencyMisePath, header, field.name)
		}
		from, to := matches[0][2], matches[0][3]
		section = append(append(append([]byte{}, section[:from]...), field.value...), section[to:]...)
	}
	return append(append(append([]byte{}, configuration[:start]...), section...), configuration[end:]...), nil
}
