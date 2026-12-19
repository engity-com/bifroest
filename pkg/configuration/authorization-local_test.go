//go:build unix || windows

package configuration

import "testing"

func TestLocalForcedCommandClientEnvironmentYAML(t *testing.T) {
	testForcedCommandClientEnvironmentYAML(t, "type: local\n")
}
