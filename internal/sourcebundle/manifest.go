// Package sourcebundle describes the immutable sources used by build jobs.
// This package deliberately depends only on the Go standard library.
package sourcebundle

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

const Filename = "source-bundle.json"
const SchemaVersion = 1
const ArchiveFilename = "bifroest-source-bundle.tzst"
const WebUIArchiveFilename = "bifroest-source-with-webui-bundle.tzst"

type File struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
	Mode   uint32 `json:"mode"`
}

type Component struct {
	Name            string   `json:"name"`
	Version         string   `json:"version"`
	Ecosystem       string   `json:"ecosystem"`
	Source          string   `json:"source"`
	Integrity       string   `json:"integrity,omitempty"`
	LicenseDeclared string   `json:"licenseDeclared"`
	LicenseFiles    []string `json:"licenseFiles"`
	Scope           string   `json:"scope"`
}

type Manifest struct {
	SchemaVersion   int               `json:"schemaVersion"`
	Revision        string            `json:"revision"`
	Version         string            `json:"version"`
	SourceDateEpoch int64             `json:"sourceDateEpoch"`
	Dirty           bool              `json:"dirty"`
	Tools           map[string]string `json:"tools"`
	Files           []File            `json:"files"`
	Components      []Component       `json:"components"`
	Variant         string            `json:"variant,omitempty"`
	ParentSHA256    string            `json:"parentSHA256,omitempty"`
}

const WebUIManifest = "offline/webui-build.json"

func HasWebUI(root fs.FS) bool {
	_, err := fs.Stat(root, WebUIManifest)
	return err == nil
}

var revisionPattern = regexp.MustCompile(`^[0-9a-f]{40}$`)
var digestPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)
var versionPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

func Read(root fs.FS) (*Manifest, error) {
	raw, err := fs.ReadFile(root, Filename)
	if err != nil {
		return nil, err
	}
	type manifestFields Manifest
	var decoded struct {
		manifestFields
		Dirty *bool `json:"dirty"`
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&decoded); err != nil {
		return nil, fmt.Errorf("invalid source bundle: %w", err)
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return nil, fmt.Errorf("source bundle manifest has trailing data")
	}
	if decoded.Dirty == nil {
		return nil, fmt.Errorf("source bundle manifest must explicitly declare its dirty status")
	}
	result := Manifest(decoded.manifestFields)
	result.Dirty = *decoded.Dirty
	if err := result.Validate(); err != nil {
		return nil, err
	}
	return &result, nil
}

func (m *Manifest) Validate() error {
	if m.SchemaVersion != SchemaVersion || !revisionPattern.MatchString(m.Revision) ||
		!versionPattern.MatchString(m.Version) || m.SourceDateEpoch < 0 || len(m.Files) == 0 {
		return fmt.Errorf("incomplete or unsupported source bundle manifest")
	}
	if m.Variant != "" && m.Variant != "with-webui" ||
		m.Variant == "with-webui" && !digestPattern.MatchString(m.ParentSHA256) {
		return fmt.Errorf("invalid source bundle variant or parent identity")
	}
	previous := ""
	for _, file := range m.Files {
		if !SafeName(file.Name) || file.Name == Filename || file.Name <= previous ||
			!digestPattern.MatchString(file.SHA256) || file.Size < 0 ||
			file.Mode != 0644 && file.Mode != 0755 {
			return fmt.Errorf("invalid source bundle file %q", file.Name)
		}
		previous = file.Name
	}
	for _, component := range m.Components {
		if component.Name == "" || component.Version == "" || component.Source == "" ||
			component.LicenseDeclared == "" || len(component.LicenseFiles) == 0 {
			return fmt.Errorf("incomplete source bundle component %q", component.Name)
		}
		for _, name := range component.LicenseFiles {
			if _, found := m.Find(name); !found {
				return fmt.Errorf("component %q has missing license evidence %q", component.Name, name)
			}
		}
	}
	return nil
}

func SafeName(name string) bool {
	return fs.ValidPath(name) && name != "." && !strings.ContainsAny(name, "\\:\x00\r\n") &&
		!strings.HasPrefix(name, ".git/") && name != ".git"
}

func (m *Manifest) Find(name string) (File, bool) {
	index, found := slices.BinarySearchFunc(m.Files, name, func(file File, name string) int {
		return strings.Compare(file.Name, name)
	})
	if !found {
		return File{}, false
	}
	return m.Files[index], true
}

func (m *Manifest) VerifyFile(root fs.FS, name string) error {
	expected, found := m.Find(name)
	if !found {
		return fmt.Errorf("file %q is not part of the source bundle", name)
	}
	f, err := root.Open(name)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	hash := sha256.New()
	size, err := io.Copy(hash, f)
	if err != nil {
		return err
	}
	if size != expected.Size || hex.EncodeToString(hash.Sum(nil)) != expected.SHA256 {
		return fmt.Errorf("source bundle file %q changed", name)
	}
	return nil
}

// VerifyInputs binds generated assets to the same immutable source snapshot.
// An archive SHA256 must be checked before extraction; this is not a signature.
func (m *Manifest) VerifyInputs(root fs.FS, names []string) error {
	for _, name := range names {
		if err := m.VerifyFile(root, name); err != nil {
			return err
		}
	}
	return nil
}

// Included is shared by the archive extractor and CI's generated exclusions.
// All profiles preserve project sources, including documentation and test
// vectors. Only generated frontend dependency packs are profile-specific.
func Included(name, profile string) bool {
	switch profile {
	case "all", "frontend":
		return true
	case "backend":
		return !strings.HasPrefix(name, "offline/frontend/")
	default:
		return false
	}
}

func IncludedForHost(name, profile, host string) bool {
	if !Included(name, profile) {
		return false
	}
	if profile == "frontend" && host != "" && strings.HasPrefix(name, "offline/frontend/") {
		return name == "offline/frontend/"+host+".pack"
	}
	return true
}

func ValidProfile(profile string) bool {
	return slices.Contains([]string{"all", "frontend", "backend"}, profile)
}

// TarExcludes is generated from the same manifest/profile decision as the Go
// extractor. CI receives this small metadata with the archive digest, before
// the source-owned tasks/actions are available. No second profile is maintained
// in workflow shell code and no preliminary full decompression is necessary.
func (m *Manifest) TarExcludes(profile, host string) string {
	var result strings.Builder
	escape := strings.NewReplacer("[", "[[]", "*", "[*]", "?", "[?]")
	for _, file := range m.Files {
		include := IncludedForHost(file.Name, profile, host)
		if !include {
			result.WriteString(escape.Replace(file.Name))
			result.WriteByte('\n')
		}
	}
	return result.String()
}

func DigestFile(filename string) (string, error) {
	f, err := os.Open(filename)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	hash := sha256.New()
	if _, err := io.Copy(hash, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

func Resolve(root, name string) (string, error) {
	if !SafeName(name) || path.Clean(name) != name {
		return "", fmt.Errorf("unsafe source bundle path %q", name)
	}
	// os.Root is used for extraction as well; this check also protects callers
	// constructing paths for reading sources on Windows.
	return filepath.Join(root, filepath.FromSlash(name)), nil
}
