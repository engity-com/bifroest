// Package toolcatalog reads the deliberately restricted, flat MISE tool catalog.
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
