package single

import (
	"context"
	"fmt"
	"os/exec"
	"strings"

	"github.com/engity-com/bifroest"
	"github.com/engity-com/bifroest/internal/build/licensing"
	"github.com/engity-com/bifroest/internal/sourcebundle"
	"github.com/engity-com/bifroest/internal/toolcatalog"
	"os"
)

// CheckTools fails before frontend installation or compilation. Versions belong
// to the embedded tool catalog, not to the shell/PowerShell bootstrap scripts.
func CheckTools(ctx context.Context) error {
	names := []string{"go"}
	if !sourcebundle.HasWebUI(os.DirFS(".")) {
		names = append(names, "bun")
	}
	for _, name := range names {
		if _, err := exec.LookPath(name); err != nil {
			return fmt.Errorf("missing required tool %q in PATH; see source-bundle.md: %w", name, err)
		}
	}
	for _, tool := range []struct {
		name, version string
		args          []string
	}{
		{"go", "go" + bifroest.ToolVersion("go"), []string{"env", "GOVERSION"}},
		{"bun", bifroest.ToolVersion("bun"), []string{"--version"}},
	} {
		if tool.name == "bun" && sourcebundle.HasWebUI(os.DirFS(".")) {
			continue
		}
		raw, err := exec.CommandContext(ctx, tool.name, tool.args...).CombinedOutput()
		if err != nil {
			return fmt.Errorf("cannot check %s version: %w: %s", tool.name, err, strings.TrimSpace(string(raw)))
		}
		if actual := strings.TrimSpace(string(raw)); !toolcatalog.SkipVersionChecks() && actual != tool.version {
			return fmt.Errorf("%s version mismatch: need %s, got %q; see source-bundle.md", tool.name, tool.version, actual)
		}
	}
	_, err := licensing.VerifyGoLicenses(ctx)
	if err != nil {
		return fmt.Errorf("cannot build vendored go-licenses: %w", err)
	}
	return nil
}
