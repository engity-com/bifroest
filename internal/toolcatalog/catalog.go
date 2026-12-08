// Package toolcatalog reads the restricted, flat build-tool catalog shared with MISE.
// It uses only the standard library, including during source-bundle bootstrap.
package toolcatalog

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

var entryPattern = regexp.MustCompile(`^tool_version_([a-z][a-z0-9_]*):\s*"((?:v?[0-9]+)(?:\.[0-9]+)*(?:[-+][0-9A-Za-z.-]+)?)"\s*(?:#.*)?$`)
var goReleasePattern = regexp.MustCompile(`^go([0-9]+\.[0-9]+\.[0-9]+)(?:[-+ ][^\r\n]*)?$`)

// GoRelease extracts the upstream release number without losing the complete
// compiler identity stored separately in build metadata (including distro tags).
func GoRelease(version string) string {
	matches := goReleasePattern.FindStringSubmatch(version)
	if len(matches) != 2 {
		return ""
	}
	return matches[1]
}

// SkipVersionChecks permits distribution toolchains without weakening source,
// license, artifact-integrity or compiler/runtime-pairing checks.
func SkipVersionChecks() bool {
	return os.Getenv("BIFROEST_SKIP_TOOL_VERSION_CHECKS") == "1"
}

func Parse(raw []byte) (map[string]string, error) {
	result := map[string]string{}
	for line := range strings.SplitSeq(string(raw), "\n") {
		line = strings.TrimSuffix(line, "\r")
		if strings.TrimSpace(line) == "" || strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		entry := entryPattern.FindStringSubmatch(line)
		if entry == nil {
			return nil, fmt.Errorf("invalid entry in mise.tools.yaml: %q", line)
		}
		if _, found := result[entry[1]]; found {
			return nil, fmt.Errorf("duplicate tool %q in mise.tools.yaml", entry[1])
		}
		result[entry[1]] = entry[2]
	}
	if len(result) == 0 {
		return nil, fmt.Errorf("empty mise.tools.yaml")
	}
	return result, nil
}

func Read(root string) (map[string]string, error) {
	raw, err := os.ReadFile(filepath.Join(root, "mise.tools.yaml"))
	if err != nil {
		return nil, err
	}
	return Parse(raw)
}
