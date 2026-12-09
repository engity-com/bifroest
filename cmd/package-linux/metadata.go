package main

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

const metadataOutputLimit = 64 * 1024

type metadataOutput struct {
	buffer bytes.Buffer
}

func (output *metadataOutput) Write(raw []byte) (int, error) {
	if output.buffer.Len()+len(raw) > metadataOutputLimit {
		return 0, fmt.Errorf("native version output exceeds size limit")
	}
	return output.buffer.Write(raw)
}

func verifyNativeMetadata(ctx context.Context, filename string, expected map[string]string) error {
	filename, err := filepath.Abs(filename)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, filename, "version", "--long=true")
	command.WaitDelay = time.Second
	var output metadataOutput
	command.Stdout, command.Stderr = &output, &output
	if err := command.Run(); err != nil {
		return fmt.Errorf("read native executable version: %w", err)
	}
	return verifyVersionOutput(output.buffer.String(), expected)
}

func verifyVersionOutput(output string, expected map[string]string) error {
	seen := map[string]bool{}
	for _, line := range strings.Split(output, "\n") {
		key, value, ok := strings.Cut(line, ":")
		key = strings.TrimSpace(key)
		want, required := expected[key]
		if !ok || !required {
			continue
		}
		if seen[key] || strings.TrimSpace(value) != want {
			return fmt.Errorf("native executable metadata mismatch: %s", key)
		}
		seen[key] = true
	}
	for key := range expected {
		if !seen[key] {
			return fmt.Errorf("native executable metadata missing: %s", key)
		}
	}
	return nil
}
