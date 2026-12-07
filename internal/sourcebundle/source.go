package sourcebundle

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

type SourceOptions struct {
	Revision string
	Inputs   []string
	Files    bool
}

// SourceInfo describes either a verified bundle inventory, a Git checkout, or
// explicitly supplied revision metadata. Inputs are expected bundle fingerprints;
// callers compare them with the bytes they actually consume.
type SourceInfo struct {
	Kind            string   `json:"kind"`
	Revision        string   `json:"revision"`
	Dirty           bool     `json:"dirty"`
	SourceDateEpoch int64    `json:"sourceDateEpoch,omitempty"`
	Files           []string `json:"files,omitempty"`
	Inputs          []File   `json:"inputs,omitempty"`
}

// Inspect uses bundle metadata authoritatively. Only an absent manifest permits
// the checkout/provided-revision path; malformed metadata never falls back to Git.
func Inspect(ctx context.Context, root string, options SourceOptions) (SourceInfo, error) {
	var result SourceInfo
	if options.Revision != "" && !revisionPattern.MatchString(options.Revision) {
		return result, fmt.Errorf("invalid source revision: expected 40 lowercase hex digits")
	}
	for _, name := range options.Inputs {
		if !SafeName(name) {
			return result, fmt.Errorf("invalid project input %q", name)
		}
	}
	manifest, err := Read(os.DirFS(root))
	if err == nil {
		if options.Revision != "" && options.Revision != manifest.Revision {
			return result, fmt.Errorf("invalid or mismatched source bundle metadata: source revision differs")
		}
		result.Kind, result.Revision, result.Dirty = "bundle", manifest.Revision, manifest.Dirty
		result.SourceDateEpoch = manifest.SourceDateEpoch
		for _, name := range options.Inputs {
			file, found := manifest.Find(name)
			if !found {
				return SourceInfo{}, fmt.Errorf("browser input is not part of source bundle: %s", name)
			}
			result.Inputs = append(result.Inputs, file)
		}
		if options.Files {
			for _, file := range manifest.Files {
				if projectFile(file.Name) {
					result.Files = append(result.Files, file.Name)
				}
			}
		}
		return result, nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return result, fmt.Errorf("read source bundle metadata: %w", err)
	}
	git := func(args ...string) (string, error) {
		command := exec.CommandContext(ctx, "git", args...)
		command.Dir = root
		raw, err := command.Output()
		if err != nil {
			return "", fmt.Errorf("source checkout requires Git or an offline source bundle: %w", err)
		}
		return string(raw), nil
	}
	if options.Revision != "" {
		// An override is metadata, never evidence of a clean checkout.
		result.Kind, result.Revision, result.Dirty = "provided", options.Revision, true
	} else {
		result.Kind = "git"
		raw, err := git("rev-parse", "HEAD")
		if err != nil {
			return result, err
		}
		result.Revision = strings.TrimSpace(raw)
		if !revisionPattern.MatchString(result.Revision) {
			return result, fmt.Errorf("invalid Git source revision")
		}
		args := []string{"status", "--porcelain", "--untracked-files=all"}
		if len(options.Inputs) != 0 {
			args = append(append(args, "--"), options.Inputs...)
		}
		status, err := git(args...)
		if err != nil {
			return result, err
		}
		result.Dirty = strings.TrimSpace(status) != ""
		epoch, err := git("show", "-s", "--format=%ct", "HEAD")
		if err != nil {
			return result, err
		}
		result.SourceDateEpoch, err = strconv.ParseInt(strings.TrimSpace(epoch), 10, 64)
		if err != nil || result.SourceDateEpoch < 0 {
			return SourceInfo{}, fmt.Errorf("invalid Git source epoch")
		}
	}
	if options.Files {
		raw, err := git("ls-files", "--cached", "--others", "--exclude-standard", "-z")
		if err != nil {
			return result, err
		}
		for _, name := range strings.Split(raw, "\x00") {
			if name == "" || !projectFile(name) {
				continue
			}
			if !SafeName(name) {
				return SourceInfo{}, fmt.Errorf("invalid project file %q", name)
			}
			if _, err := os.Lstat(filepath.Join(root, filepath.FromSlash(name))); errors.Is(err, fs.ErrNotExist) {
				continue // A deleted checkout file is no longer a project input.
			} else if err != nil {
				return SourceInfo{}, fmt.Errorf("read project file %q: %w", name, err)
			}
			result.Files = append(result.Files, name)
		}
		slices.Sort(result.Files)
		result.Files = slices.Compact(result.Files)
	}
	return result, nil
}

func projectFile(name string) bool {
	return name != Filename && !strings.HasPrefix(name, "vendor/") && !strings.HasPrefix(name, "offline/")
}
