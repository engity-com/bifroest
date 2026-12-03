// SPDX-License-Identifier: Apache-2.0

package windows

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"
)

type Signing struct {
	Endpoint, Account, Profile, Subject string
}

func SigningFromEnvironment() Signing {
	return Signing{os.Getenv("BIFROEST_AZURE_SIGNING_ENDPOINT"), os.Getenv("BIFROEST_AZURE_SIGNING_ACCOUNT"),
		os.Getenv("BIFROEST_AZURE_SIGNING_PROFILE"), os.Getenv("BIFROEST_AZURE_SIGNING_SUBJECT")}
}

func (s Signing) Sign(ctx context.Context, file string) error {
	if runtime.GOOS != "windows" {
		return unavailable("Authenticode signing requires native Windows")
	}
	if runtime.GOARCH != "amd64" {
		return unavailable("Microsoft's signing client requires a Windows amd64 build host (both amd64/arm64 artifacts are supported)")
	}
	if s.Endpoint == "" || s.Account == "" || s.Profile == "" || s.Subject == "" {
		return unavailable("Azure signing endpoint/account/profile/subject are not configured")
	}
	if ext := strings.ToLower(filepath.Ext(file)); ext != ".exe" && ext != ".msi" {
		return fmt.Errorf("only EXE and MSI files may be signed")
	}
	signtool, err := signingTool()
	if err != nil {
		return err
	}
	dlib, err := signingLibrary()
	if err != nil {
		return err
	}
	if err := verifySignature(file, s.Subject); err == nil {
		return nil
	}
	if os.Getenv("GITHUB_ACTIONS") != "true" {
		if _, err := exec.LookPath("az"); err != nil {
			return unavailable("Azure CLI is not installed; no authorized CLI credential source available")
		}
	}
	credentials, err := prepareCredentials(ctx, &http.Client{Timeout: 30 * time.Second})
	if err != nil {
		return err
	}
	defer credentials.cleanup()
	metadata, err := os.CreateTemp("", "bifroest-signing-*.json")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(metadata.Name()) }()
	err = json.NewEncoder(metadata).Encode(map[string]any{
		"Endpoint": s.Endpoint, "CodeSigningAccountName": s.Account, "CertificateProfileName": s.Profile,
		"ExcludeCredentials": credentials.excluded,
	})
	closeErr := metadata.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	cmd := command(ctx, "", signtool, "sign", "/v", "/fd", "SHA256", "/tr", "http://timestamp.acs.microsoft.com",
		"/td", "SHA256", "/dlib", dlib, "/dmdf", metadata.Name(), file)
	cmd.Env = append(cmd.Env, credentials.environment...)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("SignTool signing failed: %w", err)
	}
	if err := run(ctx, "", signtool, "verify", "/pa", "/all", "/tw", file); err != nil {
		return err
	}
	return verifySignature(file, s.Subject)
}

// MISE adds the native client directory to PATH just like an executable's bin
// directory. DLLs are not commands, so exec.LookPath cannot resolve them.
func signingLibrary() (string, error) {
	if override := os.Getenv("BIFROEST_AZURE_SIGNING_DLIB"); override != "" {
		return regularSigningLibrary(override)
	}
	for _, directory := range filepath.SplitList(os.Getenv("PATH")) {
		if directory == "" || !filepath.IsAbs(directory) {
			continue
		}
		file := filepath.Join(directory, "Azure.CodeSigning.Dlib.dll")
		if info, err := os.Stat(file); err == nil && info.Mode().IsRegular() {
			return file, nil
		}
	}
	return "", unavailable("Azure signing client not found on PATH; use the MISE build task to provision it")
}

func regularSigningLibrary(file string) (string, error) {
	path, err := filepath.Abs(file)
	if err != nil {
		return "", err
	}
	if info, err := os.Stat(path); err != nil || !info.Mode().IsRegular() {
		return "", unavailable("Azure signing client override is not a regular file")
	}
	return path, nil
}

func signingTool() (string, error) {
	path, err := tool("BIFROEST_SIGNTOOL", "signtool")
	if err == nil || os.Getenv("BIFROEST_SIGNTOOL") != "" {
		return path, err
	}
	architecture := runtime.GOARCH
	if architecture == "amd64" {
		architecture = "x64"
	}
	base := os.Getenv("ProgramFiles(x86)")
	if base == "" {
		base = `C:\Program Files (x86)`
	}
	candidates, globErr := filepath.Glob(filepath.Join(base, "Windows Kits", "10", "bin", "*", architecture, "signtool.exe"))
	if globErr != nil || len(candidates) == 0 {
		return "", err
	}
	slices.Sort(candidates)
	return candidates[len(candidates)-1], nil
}
