package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	gos "os"
	goexec "os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/BurntSushi/toml"
	"github.com/Masterminds/semver/v3"
	log "github.com/echocat/slf4g"
	"github.com/engity-com/bifroest/internal/build/gotool"
	modsemver "golang.org/x/mod/semver"
	"gopkg.in/yaml.v3"
)

const (
	dependencyToolsPath       = "mise.tools.yaml"
	dependencyMisePath        = "mise.toml"
	dependencySourceGuidePath = "source-bundle.md"
	toolVersionPrefix         = "tool_version_"
)

var (
	toolVersionKeyPattern = regexp.MustCompile(`^tool_version_[a-z][a-z0-9_]*$`)
	toolVersionPattern    = regexp.MustCompile(`^v?[0-9]+(\.[0-9]+)*([-+][0-9A-Za-z.-]+)?$`)
)

// These formats require literal versions rather than MISE variable references.
// Keep them in the same atomic update plan as their canonical catalog entries.
var dependencyToolCompanions = []struct {
	tool    string
	path    string
	pattern *regexp.Regexp
}{
	{"biome", "biome.json", regexp.MustCompile(`"\$schema"\s*:\s*"https://biomejs\.dev/schemas/([^"/]+)/schema\.json"`)},
	{"bun", "web/package.json", regexp.MustCompile(`"packageManager"\s*:\s*"bun@([^"]+)"`)},
	{"bun", dependencySourceGuidePath, regexp.MustCompile(`(?m)^\* \[Bun\]\(https://bun\.sh/docs/installation\) \x60([^\x60\r\n]+)\x60`)},
	{"go", dependencySourceGuidePath, regexp.MustCompile(`(?m)^\* \[Go\]\(https://go\.dev/dl/\) \x60([^\x60\r\n]+)\x60`)},
}

func dependencyToolPaths() []string {
	paths := []string{dependencyToolsPath, dependencyMisePath, gotool.ReviewedLicensePath}
	for _, companion := range dependencyToolCompanions {
		if !slices.Contains(paths, companion.path) {
			paths = append(paths, companion.path)
		}
	}
	return paths
}

type dependencyCompanionChange struct {
	path, tool string
}

func dependencyToolCompanionUpdates(catalog *dependencyToolCatalog, files map[string][]byte) (map[string][]byte, map[dependencyCompanionChange]bool, error) {
	updated := map[string][]byte{}
	changed := map[dependencyCompanionChange]bool{}
	for _, companion := range dependencyToolCompanions {
		version, exists := catalog.versions[companion.tool]
		if !exists {
			continue
		}
		raw := files[companion.path]
		if staged, exists := updated[companion.path]; exists {
			raw = staged
		}
		matches := companion.pattern.FindAllSubmatchIndex(raw, -1)
		if (strings.HasSuffix(companion.path, ".json") && !json.Valid(raw)) || len(matches) != 1 {
			return nil, nil, fmt.Errorf("%s must contain exactly one managed %s version reference", companion.path, companion.tool)
		}
		start, end := matches[0][2], matches[0][3]
		next := append([]byte{}, raw[:start]...)
		next = append(next, version.Value...)
		next = append(next, raw[end:]...)
		if !bytes.Equal(raw, next) {
			updated[companion.path] = next
			changed[dependencyCompanionChange{companion.path, companion.tool}] = true
		}
	}
	return updated, changed, nil
}

type dependencyMiseCommand func(context.Context, string, ...string) ([]byte, error)

type dependencyToolCatalog struct {
	document yaml.Node
	versions map[string]*yaml.Node
}

func parseDependencyToolCatalog(raw []byte) (*dependencyToolCatalog, error) {
	result := &dependencyToolCatalog{versions: map[string]*yaml.Node{}}
	decoder := yaml.NewDecoder(bytes.NewReader(raw))
	if err := decoder.Decode(&result.document); err != nil {
		return nil, fmt.Errorf("read %s: %w", dependencyToolsPath, err)
	}
	if err := decoder.Decode(new(yaml.Node)); err != io.EOF {
		return nil, fmt.Errorf("%s must contain exactly one YAML document", dependencyToolsPath)
	}
	if len(result.document.Content) != 1 || result.document.Content[0].Kind != yaml.MappingNode {
		return nil, fmt.Errorf("%s must be a flat mapping of tool_version_* strings", dependencyToolsPath)
	}
	mapping := result.document.Content[0]
	for i := 0; i < len(mapping.Content); i += 2 {
		key, value := mapping.Content[i], mapping.Content[i+1]
		if key.Kind != yaml.ScalarNode || key.Tag != "!!str" || !toolVersionKeyPattern.MatchString(key.Value) ||
			value.Kind != yaml.ScalarNode || value.Tag != "!!str" || !toolVersionPattern.MatchString(value.Value) ||
			key.Anchor != "" || value.Anchor != "" {
			return nil, fmt.Errorf("%s entry %q must be a tool_version_* key and a pinned version string", dependencyToolsPath, key.Value)
		}
		name := strings.TrimPrefix(key.Value, toolVersionPrefix)
		if _, exists := result.versions[name]; exists {
			return nil, fmt.Errorf("duplicate tool version %q", key.Value)
		}
		result.versions[name] = value
	}
	if len(result.versions) == 0 {
		return nil, fmt.Errorf("%s contains no tool versions", dependencyToolsPath)
	}
	return result, nil
}

func (this *dependencyToolCatalog) manifest(configuration []byte) ([]byte, map[string]string, error) {
	var source struct {
		Aliases map[string]string `toml:"tool_alias"`
	}
	if _, err := toml.Decode(string(configuration), &source); err != nil {
		return nil, nil, fmt.Errorf("read MISE tool aliases: %w", err)
	}
	tools := make(map[string]string, len(this.versions))
	for name, version := range this.versions {
		if name == "go_licenses" {
			continue // Vendored Go tool, not installed or resolved by MISE.
		}
		tools[name] = version.Value
	}
	var result bytes.Buffer
	err := toml.NewEncoder(&result).Encode(struct {
		Aliases map[string]string `toml:"tool_alias"`
		Tools   map[string]string `toml:"tools"`
	}{source.Aliases, tools})
	return result.Bytes(), source.Aliases, err
}

// MISE owns backend resolution and version precision. This command only checks
// metadata: unlike upgrade it does not install the proposed toolchain.
func runDependencyMise(ctx context.Context, directory string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	command := goexec.CommandContext(ctx, "mise", args...)
	command.Dir = directory
	// Do not inherit task-scoped version overrides or user/system configuration.
	// Retain authentication/proxy environment, but keep all MISE state temporary.
	for _, entry := range gos.Environ() {
		key, _, _ := strings.Cut(entry, "=")
		if !strings.HasPrefix(strings.ToUpper(key), "MISE_") || key == "MISE_GITHUB_TOKEN" {
			command.Env = append(command.Env, entry)
		}
	}
	command.Env = append(command.Env,
		"MISE_CONFIG_DIR="+filepath.Join(directory, "config"),
		"MISE_GLOBAL_CONFIG_FILE="+filepath.Join(directory, "global.toml"),
		"MISE_SYSTEM_CONFIG_FILE="+filepath.Join(directory, "system.toml"),
		"MISE_CEILING_PATHS="+filepath.Dir(directory),
		"MISE_DATA_DIR="+filepath.Join(directory, "data"),
		"MISE_CACHE_DIR="+filepath.Join(directory, "cache"),
		"MISE_STATE_DIR="+filepath.Join(directory, "state"),
		"MISE_TRUSTED_CONFIG_PATHS="+directory,
		"MISE_AUTO_INSTALL=false",
		"MISE_YES=1",
	)
	var stderr bytes.Buffer
	command.Stderr = &stderr
	result, err := command.Output()
	if err != nil {
		return nil, fmt.Errorf("mise %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return result, nil
}

func (this *dependencies) applyToolUpdates(ctx context.Context, files map[string][]byte) ([]dependencyCheck, error) {
	catalog, err := parseDependencyToolCatalog(files[dependencyToolsPath])
	if err != nil {
		return nil, err
	}
	manifest, aliases, err := catalog.manifest(files[dependencyMisePath])
	if err != nil {
		return nil, err
	}
	directory, err := gos.MkdirTemp("", "bifroest-mise-updates-*")
	if err != nil {
		return nil, err
	}
	defer func() { _ = gos.RemoveAll(directory) }()
	if err := gos.WriteFile(filepath.Join(directory, "mise.toml"), manifest, 0o600); err != nil {
		return nil, err
	}
	raw, err := this.miseCommand(ctx, directory, "outdated", "--bump", "--json")
	if err != nil {
		return nil, err
	}
	var resolved map[string]struct {
		Name      string  `json:"name"`
		Requested string  `json:"requested"`
		Bump      *string `json:"bump"`
		Latest    string  `json:"latest"`
	}
	if err := json.Unmarshal(raw, &resolved); err != nil {
		return nil, fmt.Errorf("decode MISE outdated results: %w", err)
	}
	miseCount := len(catalog.versions)
	if catalog.versions["go_licenses"] != nil {
		miseCount--
	}
	if len(resolved) != miseCount {
		return nil, fmt.Errorf("MISE returned %d tools, expected %d", len(resolved), miseCount)
	}
	names := make([]string, 0, len(catalog.versions))
	for name := range catalog.versions {
		names = append(names, name)
	}
	slices.Sort(names)
	checks := make([]dependencyCheck, 0, len(names))
	changed := false
	for _, name := range names {
		version := catalog.versions[name]
		if name == "go_licenses" {
			resolve := this.goLicensesLatest
			if resolve == nil {
				resolve = resolveGoLicensesVersion
			}
			latest, err := resolve(ctx)
			if err != nil {
				return nil, fmt.Errorf("resolve vendored go-licenses: %w", err)
			}
			current := "v" + strings.TrimPrefix(version.Value, "v")
			if !modsemver.IsValid(latest) || modsemver.Major(latest) != "v2" {
				return nil, fmt.Errorf("invalid go-licenses module version %q", latest)
			}
			next := current
			if modsemver.Compare(latest, current) > 0 {
				next = latest
			}
			check := dependencyCheck{
				name: "Go build tool go-licenses", source: gotool.Module,
				previous: version.Value, current: strings.TrimPrefix(next, "v"),
				files: []string{dependencyToolsPath}, changed: next != current,
			}
			checks = append(checks, check)
			changed = changed || check.changed
			version.Value = check.current
			continue
		}
		result, exists := resolved[name]
		if !exists || result.Name != name || result.Requested != version.Value || !toolVersionPattern.MatchString(result.Latest) {
			return nil, fmt.Errorf("unexpected MISE result for %q", name)
		}
		current := version.Value
		if result.Bump != nil {
			current = *result.Bump
			if !toolVersionPattern.MatchString(current) {
				return nil, fmt.Errorf("invalid MISE bump for %q: %q", name, current)
			}
		}
		source := name
		if alias, exists := aliases[name]; exists {
			source = alias
		}
		check := dependencyCheck{
			name: "MISE " + name, source: source, previous: version.Value, current: current,
			files: []string{dependencyToolsPath}, changed: current != version.Value,
		}
		switch name {
		case "go":
			if check.changed {
				if err := this.verifyGoUpdate(ctx, files[gotool.ReviewedLicensePath], &check); err != nil {
					return nil, err
				}
			}
		case "wix":
			check.current, check.details, err = this.reviewedWixUpdate(ctx, directory, version.Value, current)
			if err != nil {
				return nil, err
			}
			check.changed = check.current != version.Value
		}
		checks = append(checks, check)
		changed = changed || check.changed
		version.Value = check.current
	}
	companionUpdates, companionChanges, err := dependencyToolCompanionUpdates(catalog, files)
	if err != nil {
		return nil, err
	}
	configuration, packageUpdates, err := this.dependencyToolPackageUpdates(ctx, catalog, files[dependencyMisePath])
	if err != nil {
		return nil, err
	}
	for i, name := range names {
		for _, companion := range dependencyToolCompanions {
			if companion.tool != name {
				continue
			}
			checks[i].files = append(checks[i].files, companion.path)
			if companionChanges[dependencyCompanionChange{companion.path, name}] {
				checks[i].changed = true
			}
		}
		if update, exists := packageUpdates[name]; exists {
			checks[i].files = append(checks[i].files, dependencyMisePath)
			checks[i].details = append(checks[i].details, update.details...)
			checks[i].changed = checks[i].changed || update.changed
		}
	}
	if changed {
		var updated bytes.Buffer
		encoder := yaml.NewEncoder(&updated)
		encoder.SetIndent(2)
		if err := encoder.Encode(&catalog.document); err != nil {
			return nil, err
		}
		// Publish into the plan only after every result has passed validation.
		files[dependencyToolsPath] = updated.Bytes()
	}
	for path, raw := range companionUpdates {
		files[path] = raw
	}
	files[dependencyMisePath] = configuration
	return checks, nil
}

// A WiX major migration can introduce a new OSMF EULA. Keep automatic updates
// within the explicitly pinned major, but still discover its patch releases.
func (this *dependencies) reviewedWixUpdate(ctx context.Context, directory, previous, proposed string) (string, []string, error) {
	pinned, err := semver.NewVersion(previous)
	if err != nil {
		return "", nil, fmt.Errorf("invalid pinned WiX version: %w", err)
	}
	next, err := semver.NewVersion(proposed)
	if err != nil {
		return "", nil, fmt.Errorf("invalid proposed WiX version: %w", err)
	}
	if next.Major() == pinned.Major() {
		return proposed, nil, nil
	}
	raw, err := this.miseCommand(ctx, directory, "latest", fmt.Sprintf("wix@%d", pinned.Major()))
	if err != nil {
		return "", nil, err
	}
	current := strings.TrimSpace(string(raw))
	resolved, err := semver.NewVersion(current)
	if err != nil || !toolVersionPattern.MatchString(current) || resolved.Major() != pinned.Major() ||
		resolved.LessThan(pinned) || resolved.Prerelease() != "" {
		return "", nil, fmt.Errorf("unexpected MISE version for reviewed WiX major: %q", current)
	}
	return current, []string{
		"Upstream release: `" + proposed + "`; automatic WiX updates stay within the pinned major. Major migrations require a separate compatibility/EULA review.",
	}, nil
}

// Only Go module metadata is fetched; this never installs or executes the tool.
func resolveGoLicensesVersion(ctx context.Context) (string, error) {
	directory, err := gos.MkdirTemp("", "bifroest-go-tool-version-")
	if err != nil {
		return "", err
	}
	defer func() { _ = gos.RemoveAll(directory) }()
	cmd := goexec.CommandContext(ctx, "go", "list", "-m", "-json", gotool.Module+"@latest")
	cmd.Dir, cmd.Env = directory, gotool.Environment(gos.Environ(), false)
	raw, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("%s: %w\n%s", cmd, err, raw)
	}
	var result struct{ Path, Version string }
	if err := json.Unmarshal(raw, &result); err != nil {
		return "", err
	}
	if result.Path != gotool.Module {
		return "", fmt.Errorf("unexpected Go tool module")
	}
	return result.Version, nil
}

func (this *dependencies) checkToolUpdates(ctx context.Context) error {
	files := map[string][]byte{}
	for _, path := range dependencyToolPaths() {
		raw, err := gos.ReadFile(path)
		if err != nil {
			return err
		}
		files[path] = raw
	}
	checks, err := this.applyToolUpdates(ctx, files)
	if err != nil {
		return err
	}
	for _, check := range checks {
		check.warnIfReviewRequired()
		log.With("tool", check.name).With("previous", check.previous).With("resolved", check.current).With("changed", check.changed).Info("MISE tool update preview")
	}
	return nil
}
