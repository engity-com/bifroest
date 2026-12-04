// SPDX-License-Identifier: Apache-2.0

// Package macos owns native Apple Installer construction, never installation.
package macos

import (
	"context"
	"errors"
	"fmt"
	"html"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

const ProgramDirectory = "Library/Engity/Bifroest"
const BinaryPath = ProgramDirectory + "/bifroest"

var ErrUnavailable = errors.New("native macOS packaging unavailable")

func Available() error {
	if runtime.GOOS != "darwin" {
		return ErrUnavailable
	}
	for _, tool := range []string{"pkgbuild", "productbuild", "pkgutil"} {
		if _, err := exec.LookPath(tool); err != nil {
			return fmt.Errorf("%w: %s", ErrUnavailable, tool)
		}
	}
	return nil
}

type BuildRequest struct {
	Stage, Output, Version, DisplayVersion, Architecture, Source string
}

func run(ctx context.Context, tool string, args ...string) error {
	cmd := exec.CommandContext(ctx, tool, args...)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s failed: %w", tool, err)
	}
	return nil
}

func Compile(ctx context.Context, r BuildRequest) error {
	if err := Available(); err != nil {
		return err
	}
	return compile(ctx, r, run)
}

func compile(ctx context.Context, r BuildRequest, invoke func(context.Context, string, ...string) error) error {
	if r.Architecture != "amd64" && r.Architecture != "arm64" {
		return fmt.Errorf("unsupported PKG architecture")
	}
	// Substitutions are build-owned data, never shell code. Escape display text.
	raw, err := os.ReadFile(filepath.Join(r.Source, "Distribution.xml"))
	if err != nil {
		return err
	}
	arch := r.Architecture
	if arch == "amd64" {
		arch = "x86_64"
	}
	display := r.DisplayVersion
	if display == "" {
		display = r.Version
	}
	raw = []byte(strings.NewReplacer("@VERSION@", r.Version, "@ARCH@", arch, "@DISPLAY_VERSION@", html.EscapeString(display)).Replace(string(raw)))
	distribution := filepath.Join(r.Stage, "Distribution.xml")
	if err := os.WriteFile(distribution, raw, 0644); err != nil {
		return err
	}
	core := filepath.Join(r.Stage, "core.pkg")
	if err := invoke(ctx, "pkgbuild", "--root", filepath.Join(r.Stage, "payload"), "--scripts", filepath.Join(r.Source, "core"),
		"--identifier", "com.engity.bifroest.pkg.core", "--version", r.Version,
		"--install-location", "/", "--ownership", "recommended", core); err != nil {
		return err
	}
	for _, name := range []string{"service", "start", "remove"} {
		if err := invoke(ctx, "pkgbuild", "--nopayload", "--scripts", filepath.Join(r.Source, name),
			"--identifier", "com.engity.bifroest.pkg."+name, "--version", r.Version,
			"--install-location", "/",
			filepath.Join(r.Stage, name+".pkg")); err != nil {
			return err
		}
	}
	return invoke(ctx, "productbuild", "--distribution", distribution, "--package-path", r.Stage,
		"--resources", r.Source, r.Output)
}

// Extract expands the final product without invoking installer or package scripts.
func Extract(ctx context.Context, file, output string) error {
	if err := Available(); err != nil {
		return err
	}
	return run(ctx, "pkgutil", "--expand-full", file, output)
}
