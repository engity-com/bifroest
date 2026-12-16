//go:build helm_integration

package helm_test

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestHelmGatewayLogging(t *testing.T) {
	for _, tt := range []struct {
		name, os string
		logging  map[string]any
		flags    []string
		wantErr  string
	}{
		{name: "default"},
		{name: "text-color-on", logging: map[string]any{"format": "text", "color": "on"},
			flags: []string{"--log.format=text", "--log.colorMode=always"}},
		{name: "text-color-off", os: "windows", logging: map[string]any{"format": "text", "color": "off"},
			flags: []string{"--log.format=text", "--log.colorMode=never"}},
		{name: "only-color", logging: map[string]any{"color": true}, flags: []string{"--log.colorMode=always"}},
		{name: "boolean-off", logging: map[string]any{"color": false}, flags: []string{"--log.colorMode=never"}},
		{name: "only-level", logging: map[string]any{"level": "DEBUG"}, flags: []string{"--log.level=DEBUG"}},
		{name: "level-with-json", logging: map[string]any{"level": "WARN", "format": "json", "color": "off"},
			flags: []string{"--log.level=WARN", "--log.format=json"}},
		{name: "only-format", logging: map[string]any{"format": "json"}, flags: []string{"--log.format=json"}},
		{name: "json-color-off", logging: map[string]any{"format": "json", "color": "off"}, flags: []string{"--log.format=json"}},
		{name: "json-color-on", logging: map[string]any{"format": "json", "color": "on"},
			wantErr: "logging.color cannot be on when logging.format is json"},
		{name: "invalid-format", logging: map[string]any{"format": "xml"}, wantErr: "format"},
		{name: "invalid-color", logging: map[string]any{"color": "rainbow"}, wantErr: "color"},
		{name: "invalid-level", logging: map[string]any{"level": "VERBOSE"}, wantErr: "level"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			values := map[string]any{}
			if tt.os != "" {
				values["os"] = tt.os
			}
			if tt.logging != nil {
				values["logging"] = tt.logging
			}
			documents, err := helm(t, values)
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
			found := false
			for _, document := range documents {
				if document["kind"] != "StatefulSet" {
					continue
				}
				found = true
				spec := document["spec"].(map[string]any)
				pod := spec["template"].(map[string]any)["spec"].(map[string]any)
				args := pod["containers"].([]any)[0].(map[string]any)["args"].([]any)
				require.Equal(t, "run", args[0])
				require.Contains(t, args, "--watch=preserve")
				var flags []string
				for _, arg := range args {
					if value := arg.(string); strings.HasPrefix(value, "--log.") {
						flags = append(flags, value)
					}
				}
				require.Equal(t, tt.flags, flags)
			}
			require.True(t, found)
		})
	}
}
