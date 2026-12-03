// SPDX-License-Identifier: Apache-2.0

// Package windows owns native Windows packaging. It is shared build machinery,
// not a shell/task wrapper, and can also be used by a standalone Windows worker.
package windows

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/engity-com/bifroest"
)

var ErrUnavailable = errors.New("packaging capability unavailable")

func unavailable(reason string) error { return fmt.Errorf("%w: %s", ErrUnavailable, reason) }

func Wix() (string, error) {
	if runtime.GOOS != "windows" {
		return "", unavailable("MSI compilation requires a native Windows process")
	}
	return tool("BIFROEST_WIX", "wix")
}

func tool(variable, name string) (string, error) {
	path := os.Getenv(variable)
	if path == "" {
		path = name
	}
	resolved, err := exec.LookPath(path)
	if err != nil {
		return "", unavailable(fmt.Sprintf("%s not found; provision it on PATH or set %s", name, variable))
	}
	return resolved, nil
}

type BuildRequest struct {
	Stage, Output, Architecture, ProductVersion, DisplayVersion string
}

func command(ctx context.Context, directory, executable string, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, executable, args...)
	cmd.Dir = directory
	cmd.Env = append(os.Environ(), "DOTNET_ROLL_FORWARD=LatestMajor", "DOTNET_CLI_TELEMETRY_OPTOUT=1")
	return cmd
}

func run(ctx context.Context, directory, executable string, args ...string) error {
	cmd := command(ctx, directory, executable, args...)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s %s: %w", filepath.Base(executable), strings.Join(args, " "), err)
	}
	return nil
}

func Compile(ctx context.Context, req BuildRequest) error {
	wix, err := Wix()
	if err != nil {
		return err
	}
	if req.Architecture != "x64" && req.Architecture != "arm64" {
		return fmt.Errorf("unsupported MSI architecture %q", req.Architecture)
	}
	version := bifroest.ToolVersion("wix")
	raw, err := command(ctx, "", wix, "--version").Output()
	if err != nil {
		return fmt.Errorf("cannot query WiX version: %w", err)
	}
	if actual := strings.TrimSpace(string(raw)); actual != version && !strings.HasPrefix(actual, version+"+") {
		return fmt.Errorf("WiX version %q does not match pinned %s", actual, version)
	}
	extension := "WixToolset.UI.wixext/" + version
	cached, err := command(ctx, "", wix, "extension", "list", "-g").CombinedOutput()
	found, err := wixUIExtensionCached(version, cached, err)
	if err != nil {
		return err
	}
	if !found {
		if err := run(ctx, "", wix, "extension", "add", "-g", extension); err != nil {
			return err
		}
	}
	base := os.TempDir()
	if info, err := os.Stat(`C:\development`); err == nil && info.IsDir() {
		base = `C:\development`
	}
	work, err := os.MkdirTemp(base, ".bifroest-msi-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(work) }()
	if err := os.CopyFS(work, os.DirFS(req.Stage)); err != nil {
		return err
	}
	if err := run(ctx, work, wix, "build", "Package.wxs", "Dialogs.wxs", "Licenses.wxs",
		"-arch", req.Architecture, "-ext", extension, "-culture", "en-us", "-loc", "Branding.wxl",
		"-d", "ProductVersion="+req.ProductVersion, "-d", "DisplayVersion="+req.DisplayVersion,
		"-o", "package.msi", "-pdbtype", "none", "-wx"); err != nil {
		return err
	}
	file := filepath.Join(work, "package.msi")
	if err := defaultMachineScope(file); err != nil {
		return err
	}
	// ICE105 alone cannot account for the execution conditions of a dual-scope
	// package's service tables. All other validation warnings remain fatal.
	if err := run(ctx, work, wix, "msi", "validate", file, "-sice", "ICE105", "-wx"); err != nil {
		return err
	}
	if err := Inspect(file, work); err != nil {
		return err
	}
	return copyFile(file, req.Output)
}

func wixUIExtensionCached(version string, output []byte, err error) (bool, error) {
	if err != nil {
		// WiX 5 returns 2, without output, when the list is empty. This is
		// normal on a fresh runner: Compile will add the pinned extension.
		var exit *exec.ExitError
		if errors.As(err, &exit) && exit.ExitCode() == 2 && strings.TrimSpace(string(output)) == "" {
			return false, nil
		}
		return false, fmt.Errorf("cannot inspect WiX extension cache: %w (output: %q)", err, strings.TrimSpace(string(output)))
	}
	for line := range strings.SplitSeq(string(output), "\n") {
		if strings.TrimSpace(line) == "WixToolset.UI.wixext "+version {
			return true, nil
		}
	}
	return false, nil
}

func copyFile(source, target string) (resultErr error) {
	in, err := os.Open(source)
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()
	if err := os.MkdirAll(filepath.Dir(target), 0755); err != nil {
		return err
	}
	out, err := os.Create(target)
	if err != nil {
		return err
	}
	defer func() {
		if err := out.Close(); resultErr == nil {
			resultErr = err
		}
	}()
	_, err = io.Copy(out, in)
	return err
}

// Extract reads the final MSI's cabinet without ever executing installation
// actions. WiX and 7-Zip are invoked directly, never through MISE or a shell.
func Extract(ctx context.Context, file, output string) error {
	entries, err := os.ReadDir(output)
	if err != nil {
		return err
	}
	if len(entries) != 0 {
		return fmt.Errorf("MSI extraction output must be empty")
	}
	file, err = filepath.Abs(file)
	if err != nil {
		return err
	}
	if runtime.GOOS != "windows" {
		executable, err := tool("BIFROEST_SEVENZIP", "7zz")
		if err != nil {
			return err
		}
		return run(ctx, "", executable, "x", "-bso0", "-y", "-o"+output, file)
	}
	wix, err := Wix()
	if err != nil {
		return err
	}
	work, err := os.MkdirTemp("", "bifroest-msi-extract-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(work) }()
	local := filepath.Join(work, "package.msi")
	if err := copyFile(file, local); err != nil {
		return err
	}
	// WiX 5 can warn about decompiled MsiLockPermissionsEx references. We use
	// only the exported File payload, never its reconstructed authoring; Inspect
	// checks the actual MSI permission references independently.
	if err := run(ctx, work, wix, "msi", "decompile", local, "-data", "-x", filepath.Join(work, "data"), "-o", filepath.Join(work, "package.wixout")); err != nil {
		return err
	}
	return os.CopyFS(output, os.DirFS(filepath.Join(work, "data", "File")))
}
