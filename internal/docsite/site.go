package docsite

import (
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/engity-com/bifroest/internal/toolcatalog"
)

const SiteURL = "https://bifroest.engity.org/"

// Snapshot of the public Worker response on 2026-12-10, for visual preview only.
//
//go:embed testdata/preview-versions-v2.json
var previewVersions json.RawMessage

// BuildSite renders the documentation without fetching release metadata or
// invoking the product build. Module acquisition is a separate install task.
func BuildSite(ctx context.Context, root, destination, baseURL string, release *ReleaseData) error {
	return runHugo(ctx, root, destination, baseURL, release, false)
}

// ServeSite uses the same validated inputs as the static build, including
// the platform support projection. Direct hugo server would omit that data.
func ServeSite(ctx context.Context, root, destination, baseURL string, release *ReleaseData) error {
	return runHugo(ctx, root, destination, baseURL, release, true)
}

func runHugo(ctx context.Context, root, destination, baseURL string, release *ReleaseData, serve bool) error {
	root, err := filepath.Abs(root)
	if err != nil {
		return err
	}
	destination, err = filepath.Abs(destination)
	if err != nil {
		return err
	}
	// Cleaning is limited to documentation output directories or an explicitly
	// selected external build directory. Never clean product or project sources.
	if relative, err := filepath.Rel(destination, root); err == nil &&
		relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		return fmt.Errorf("documentation destination must not contain the source checkout")
	}
	if relative, err := filepath.Rel(root, destination); err == nil &&
		relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		path := filepath.ToSlash(relative)
		if path != "var/doc" && path != "var/doc-preview" && path != "var/doc-production" &&
			!strings.HasPrefix(path, "var/docs-migration/") {
			return fmt.Errorf("in-checkout documentation output must use a dedicated directory under var")
		}
	}
	publication, err := url.Parse(baseURL)
	if err != nil || publication.Host == "" ||
		(publication.Scheme != "https" && publication.Scheme != "http") ||
		!strings.HasSuffix(publication.Path, "/") || publication.RawQuery != "" || publication.Fragment != "" {
		return fmt.Errorf("base URL must be an absolute HTTP(S) URL ending in /, without query or fragment")
	}
	if release != nil && strings.HasPrefix(publication.Path, "/v") && publication.Path != "/"+release.Version+"/" {
		return fmt.Errorf("publication URL %s does not match release %s", publication.Path, release.Version)
	}
	if release != nil && !release.Verified {
		return fmt.Errorf("release data must be validated before rendering")
	}
	tools, err := toolcatalog.Read(root)
	if err != nil {
		return err
	}
	version := exec.CommandContext(ctx, "hugo", "version")
	raw, err := version.Output()
	if err != nil {
		return fmt.Errorf("documentation requires Hugo (run mise run install:docs): %w", err)
	}
	if !strings.HasPrefix(string(raw), "hugo v"+tools["hugo"]+"-") &&
		!strings.HasPrefix(string(raw), "hugo v"+tools["hugo"]+" ") {
		return fmt.Errorf("expected Hugo %s, got %s", tools["hugo"], strings.TrimSpace(string(raw)))
	}
	renderURL := *publication
	if !serve {
		// The hosting path identifies the artifact, not its canonical SEO URL.
		// A root base also lets Hugo emit portable page-relative references.
		renderURL.Path, renderURL.RawPath = "/", ""
	}
	args := []string{
		"--source", filepath.Join(root, "docs", "tooling"),
		"--destination", destination,
		"--baseURL", renderURL.String(),
		"--noBuildLock", "--cleanDestinationDir",
	}
	if serve {
		// OINK's development CSS URLs are stable across edits.
		args = append([]string{"server", "--bind", "127.0.0.1", "--noHTTPCache"}, args...)
		if port := publication.Port(); port != "" {
			// A preview URL must not silently move to a random port while
			// its generated links still point at an older server.
			args = append(args, "--port", port)
		}
	} else {
		// Static builds own path-collision diagnostics. Hugo's watcher counts
		// the same targets again on incremental rebuilds, producing noise.
		args = append(args, "--environment", "production", "--printPathWarnings")
	}
	{
		cache := filepath.Join(root, ".cache", "docs")
		if err := os.MkdirAll(cache, 0755); err != nil {
			return err
		}
		config, err := os.CreateTemp(cache, "release-*.json")
		if err != nil {
			return err
		}
		defer func() { _ = os.Remove(config.Name()) }()
		version := strings.Trim(publication.Path, "/")
		label := version
		if version == "" {
			version, label = "development", "Development preview"
		} else if strings.HasPrefix(version, "pr-") {
			label = "PR-" + strings.TrimPrefix(version, "pr-")
		}
		latestURL := "https://bifroest.engity.org/latest/"
		if serve {
			latestURL = "https://bifroest.engity.org/"
		}
		params := map[string]any{
			"bifroest_release": release, "bifroest_support": SupportData(),
			// Let OINK render its own menu, including useful offline links.
			// Hosting metadata replaces only its choices at runtime.
			"version": version,
			"versions": []map[string]string{
				{"name": label, "version": version, "url": baseURL},
				{"name": "Latest stable", "version": "latest", "url": latestURL},
			},
		}
		if serve && publication.Path == "/" &&
			(publication.Hostname() == "localhost" || publication.Hostname() == "127.0.0.1") {
			params["bifroest_preview_versions"] = previewVersions
		}
		err = json.NewEncoder(config).Encode(map[string]any{"params": params})
		closeErr := config.Close()
		if err != nil {
			return err
		}
		if closeErr != nil {
			return closeErr
		}
		args = append(args, "--config", filepath.Join(root, "docs", "hugo.yaml")+","+config.Name())
	}
	if os.Getenv("BIFROEST_TEST_DOCS_HUGO") == "1" {
		args = append(args, "--buildDrafts")
	}
	command := exec.CommandContext(ctx, "hugo", args...)
	command.Env = ModuleEnvironment(root)
	command.Stdout, command.Stderr = os.Stdout, os.Stderr
	if err := command.Run(); err != nil {
		return fmt.Errorf("documentation build failed: %w", err)
	}
	return nil
}

func ModuleEnvironment(root string) []string {
	env := os.Environ()
	values := map[string]string{
		"GOMODCACHE":               filepath.Join(root, ".cache", "docs", "modules"),
		"HUGO_CACHEDIR":            filepath.Join(root, ".cache", "docs", "hugo"),
		"GOWORK":                   "off",
		"HUGO_MODULE_WORKSPACE":    "off",
		"HUGO_MODULE_REPLACEMENTS": "",
		// Builds use only the modules acquired by install:docs.
		"GOPROXY":     "off",
		"GOTOOLCHAIN": "local",
	}
	for key, value := range values {
		filtered := env[:0]
		for _, entry := range env {
			name, _, _ := strings.Cut(entry, "=")
			if !strings.EqualFold(name, key) {
				filtered = append(filtered, entry)
			}
		}
		env = filtered
		if value != "" {
			env = append(env, key+"="+value)
		}
	}
	return env
}

type SearchDocument struct {
	Ref      string `json:"ref"`
	Title    string `json:"title"`
	Body     string `json:"body"`
	Sections []struct {
		ID    string `json:"id"`
		Title string `json:"title"`
	} `json:"sections"`
}

func ReadSearchIndex(directory string) ([]SearchDocument, error) {
	files, err := filepath.Glob(filepath.Join(directory, "offline-search-index.*.json"))
	if err != nil {
		return nil, err
	}
	if len(files) != 1 {
		return nil, fmt.Errorf("expected one local search index, got %d", len(files))
	}
	raw, err := os.ReadFile(files[0])
	if err != nil {
		return nil, err
	}
	var result []SearchDocument
	err = json.Unmarshal(raw, &result)
	return result, err
}
