package licensing

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/engity-com/bifroest/internal/build/browser"
	"github.com/engity-com/bifroest/internal/build/gotool"
	"github.com/engity-com/bifroest/internal/build/licensefiles"
	"github.com/engity-com/bifroest/internal/conpty"
	"github.com/engity-com/bifroest/internal/toolcatalog"
)

type LocalFile = licensefiles.File

func LocalFiles(root string) ([]LocalFile, error) {
	source, name, err := GoLicense(context.Background(), root)
	if err != nil {
		return nil, err
	}
	return licensefiles.CollectWithGoLicense(root, source, name)
}

// GoLicense selects the local source and distribution name for the Go license.
func GoLicense(ctx context.Context, root string) (source, name string, err error) {
	if toolcatalog.SkipVersionChecks() {
		compiler, err := gotool.ReadCompiler(ctx, root)
		if err != nil {
			return "", "", err
		}
		return compiler.License(root)
	}
	return filepath.Join(root, gotool.ReviewedLicensePath), gotool.LicenseFilename(goToolchainVersion), nil
}

func AppendLocal(target io.Writer, root string) error {
	files, err := LocalFiles(root)
	if err != nil {
		return err
	}
	for _, file := range files {
		raw, err := os.ReadFile(file.Source)
		if err != nil {
			return err
		}
		if _, err := fmt.Fprintf(target, "\n================================================================================\n%s\n\n%s\n", file.Name, raw); err != nil {
			return err
		}
	}
	return nil
}

func AppendBrowser(target io.Writer, root fs.FS) error {
	for _, name := range []string{"third-party-licenses.txt", "browser-key-licenses.txt", "browser-transfer-licenses.txt", "browser-evidence-licenses.txt"} {
		raw, err := fs.ReadFile(root, "pkg/webui/assets/"+name)
		if err != nil {
			return err
		}
		if _, err := fmt.Fprintf(target, "\n================================================================================\nBundled browser notices: %s\nSource inventory: %s (build metadata, not source attestation)\n\n%s\n", name, browser.ArchiveFilename, raw); err != nil {
			return err
		}
	}
	return nil
}

func AppendConpty(target io.Writer, binaryFile string, source fs.FS, policy Policy) error {
	if decision := policy.Decision("MIT"); decision != "allowed" {
		return fmt.Errorf("ConPTY license MIT is %s under the release license policy", decision)
	}
	binary, err := os.ReadFile(binaryFile)
	if err != nil {
		return err
	}
	for _, payload := range conpty.Payloads {
		raw, err := fs.ReadFile(source, payload.Filename())
		if err != nil {
			return err
		}
		if err := payload.Verify(raw); err != nil {
			return err
		}
		if !bytes.Contains(binary, raw) {
			return fmt.Errorf("built Windows binary does not embed pinned ConPTY %s", payload.Arch)
		}
	}
	if _, err := fmt.Fprintf(target, "\n%s %s (interface DLL subset; inbox console host)\nSource NuGet package: %s\nSource package SHA256: %s (not a shipped DLL digest)\n", conpty.Name, conpty.Version, conpty.PackageURL, conpty.PackageSHA256); err != nil {
		return err
	}
	for _, payload := range conpty.Payloads {
		if _, err := fmt.Fprintf(target, "Embedded %s: SHA256 %s\n", payload.Filename(), payload.SHA256); err != nil {
			return err
		}
	}
	_, err = fmt.Fprintln(target, conpty.License)
	return err
}
