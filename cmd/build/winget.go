// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"embed"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	goexec "os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"text/template"
	"time"

	cli "github.com/echocat/cli4g"
	"github.com/google/go-github/v65/github"
	"github.com/santhosh-tekuri/jsonschema/v6"
	"gopkg.in/yaml.v3"
	sigsyaml "sigs.k8s.io/yaml"
)

const (
	wingetPackage       = "Engity.Bifroest"
	wingetRepository    = "engity-com/bifroest"
	wingetSchemaVersion = "1.28.0"
	wingetSchemaSource  = "https://raw.githubusercontent.com/microsoft/winget-cli/dafe5e7795c6b36e2a8cea86aa9fddec898df795/schemas/JSON/manifests/v" + wingetSchemaVersion
)

//go:embed winget-manifest/*.tmpl
var wingetTemplates embed.FS

var (
	wingetStableTag = regexp.MustCompile(`^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`)
	wingetRevision  = regexp.MustCompile(`^[0-9a-f]{40}$`)
	wingetGUID      = regexp.MustCompile(`^\{[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}\}$`)
	wingetManifests = []struct{ name, kind string }{
		{wingetPackage + ".yaml", "version"},
		{wingetPackage + ".locale.en-US.yaml", "defaultLocale"},
		{wingetPackage + ".installer.yaml", "installer"},
	}
	wingetMSITargets = []struct{ arch, wingetArch, upgradeCode string }{
		{"amd64", "x64", "{97B6B544-F748-4DC4-ACB3-78BB75F81B95}"},
		{"arm64", "arm64", "{5E43BA8D-64DE-4544-BC0D-B4F65FEC1BB5}"},
	}
)

type wingetRenderOptions struct {
	Tag, Revision, ReleaseDate, ReleaseDir, SchemaDir, Output string
}

type wingetPrepareOptions struct {
	Tag      string `flag:"tag" required:"true"`
	Revision string `flag:"revision"`
	Output   string `flag:"output" required:"true"`
}

type wingetMSI struct {
	Architecture  string `yaml:"Architecture"`
	InstallerType string `yaml:"InstallerType"`
	Locale        string `yaml:"InstallerLocale"`
	InstallerSHA  string `yaml:"InstallerSha256"`
	ProductCode   string `yaml:"ProductCode"`
	Apps          []struct {
		DisplayName    string `yaml:"DisplayName"`
		Publisher      string `yaml:"Publisher"`
		DisplayVersion string `yaml:"DisplayVersion"`
		ProductCode    string `yaml:"ProductCode"`
		UpgradeCode    string `yaml:"UpgradeCode"`
	} `yaml:"AppsAndFeaturesEntries"`
}

type wingetInstaller struct {
	Architecture, URL, SHA256, ProductCode, UpgradeCode, DisplayVersion string
}

func wingetCommand(repository *repo) cli.CommandRequirementLike {
	return cli.NewSimpleCommand("winget", "Manage WinGet release manifests.").WithCommand(
		cli.NewCommand[wingetPrepareOptions]("prepare", "Download and verify the release MSIs and prepare WinGet manifests.").
			WithHandler(func(ctx context.Context, o wingetPrepareOptions) error {
				ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
				defer cancel()
				return o.prepare(ctx, repository.client(), wingetDownloadClient(), inspectWingetMSI)
			}),
		cli.NewCommand[wingetSubmitOptions]("submit", "Submit prepared manifests as engity-bot.").
			WithHandler(func(ctx context.Context, o wingetSubmitOptions) error {
				token := os.Getenv("WINGET_PAT")
				if token == "" {
					return fmt.Errorf("set WINGET_PAT to an engity-bot token")
				}
				ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
				defer cancel()
				message, err := o.submit(ctx, github.NewClient(nil).WithAuthToken(token))
				if err != nil {
					return err
				}
				fmt.Println(message)
				if summary := os.Getenv("GITHUB_STEP_SUMMARY"); summary != "" {
					file, err := os.OpenFile(summary, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
					if err != nil {
						return err
					}
					defer func() { _ = file.Close() }()
					_, err = fmt.Fprintln(file, message)
					return err
				}
				return nil
			}),
	)
}

func (o wingetPrepareOptions) prepare(ctx context.Context, api *github.Client, downloads *http.Client, inspect func(context.Context, string) (wingetMSI, error)) error {
	if !wingetStableTag.MatchString(o.Tag) || o.Revision != "" && !wingetRevision.MatchString(o.Revision) {
		return fmt.Errorf("WinGet requires a stable release tag and, if specified, a full Git revision")
	}
	release, _, err := api.Repositories.GetReleaseByTag(ctx, "engity-com", "bifroest", o.Tag)
	if err != nil {
		return fmt.Errorf("retrieve release %s: %w", o.Tag, err)
	}
	published := release.GetPublishedAt().Time
	if release.GetTagName() != o.Tag || release.GetDraft() || release.GetPrerelease() || published.IsZero() {
		return fmt.Errorf("WinGet requires a published stable release: %s", o.Tag)
	}
	revision, _, err := api.Repositories.GetCommitSHA1(ctx, "engity-com", "bifroest", o.Tag, "")
	if err != nil {
		return fmt.Errorf("resolve release tag %s: %w", o.Tag, err)
	}
	revision = strings.TrimSpace(revision)
	if !wingetRevision.MatchString(revision) || o.Revision != "" && o.Revision != revision {
		return fmt.Errorf("release tag %s does not point to the expected revision", o.Tag)
	}
	dir, err := os.MkdirTemp("", "bifroest-winget-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	if err := downloadWingetFile(ctx, downloads, wingetReleaseURL(o.Tag, releaseManifestFilename), filepath.Join(dir, releaseManifestFilename), 2<<20); err != nil {
		return err
	}
	for _, target := range wingetMSITargets {
		name := wingetMSIName(target.arch)
		if err := downloadWingetFile(ctx, downloads, wingetReleaseURL(o.Tag, name), filepath.Join(dir, name), 256<<20); err != nil {
			return err
		}
	}
	for _, manifest := range wingetManifests {
		name := wingetSchemaFile(manifest.kind)
		if err := downloadWingetFile(ctx, downloads, wingetSchemaSource+"/"+name, filepath.Join(dir, name), 1<<20); err != nil {
			return err
		}
	}
	render := wingetRenderOptions{
		Tag: o.Tag, Revision: revision, ReleaseDate: published.UTC().Format(time.DateOnly),
		ReleaseDir: dir, SchemaDir: dir, Output: o.Output,
	}
	return render.render(ctx, inspect)
}

func wingetMSIName(arch string) string {
	return "bifroest-windows-" + arch + "-generic.msi"
}

func wingetReleaseURL(tag, name string) string {
	return "https://github.com/" + wingetRepository + "/releases/download/" + tag + "/" + name
}

func wingetSchemaFile(kind string) string {
	return "manifest." + kind + "." + wingetSchemaVersion + ".json"
}

func wingetDownloadClient() *http.Client {
	return &http.Client{Timeout: time.Minute, CheckRedirect: func(request *http.Request, via []*http.Request) error {
		u := request.URL
		if len(via) >= 10 || u.Scheme != "https" || u.User != nil || u.Port() != "" && u.Port() != "443" {
			return fmt.Errorf("unsafe WinGet download redirect")
		}
		switch u.Hostname() {
		case "github.com", "release-assets.githubusercontent.com", "objects.githubusercontent.com", "raw.githubusercontent.com":
			return nil
		default:
			return fmt.Errorf("unexpected WinGet download host %q", u.Hostname())
		}
	}}
}

func downloadWingetFile(ctx context.Context, client *http.Client, url, file string, maximum int64) error {
	name := filepath.Base(file)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return fmt.Errorf("prepare download of %s: %w", name, err)
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("download %s: %w", name, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("download %s: HTTP %d", name, resp.StatusCode)
	}
	f, err := os.Create(file)
	if err != nil {
		return err
	}
	written, err := io.Copy(f, io.LimitReader(resp.Body, maximum+1))
	closeErr := f.Close()
	if err != nil {
		return fmt.Errorf("save %s: %w", name, err)
	}
	if written > maximum {
		return fmt.Errorf("download of %s exceeds size limit", name)
	}
	return closeErr
}

func inspectWingetMSI(ctx context.Context, path string) (wingetMSI, error) {
	command := goexec.CommandContext(ctx, "komac", "analyse", path)
	// Analyse is local and has no reason to receive GitHub credentials.
	for _, entry := range os.Environ() {
		switch key, _, _ := strings.Cut(entry, "="); strings.ToUpper(key) {
		case "GITHUB_TOKEN", "GH_TOKEN", "GH_ENTERPRISE_TOKEN", "GITHUB_ENTERPRISE_TOKEN", "WINGET_PAT", "KOMAC_NO_UPDATE_NOTIFIER":
		default:
			command.Env = append(command.Env, entry)
		}
	}
	command.Env = append(command.Env, "KOMAC_NO_UPDATE_NOTIFIER=1")
	var msi wingetMSI
	raw, err := command.Output()
	if err != nil {
		return msi, fmt.Errorf("komac analyse: %w", err)
	}
	return msi, yaml.Unmarshal(raw, &msi)
}

func (o wingetRenderOptions) render(ctx context.Context, inspect func(context.Context, string) (wingetMSI, error)) error {
	if !wingetStableTag.MatchString(o.Tag) || !wingetRevision.MatchString(o.Revision) {
		return fmt.Errorf("WinGet requires a stable release tag and full Git revision")
	}
	if _, err := time.Parse(time.DateOnly, o.ReleaseDate); err != nil {
		return fmt.Errorf("invalid release date: %w", err)
	}
	var manifest releaseManifest
	raw, err := os.ReadFile(filepath.Join(o.ReleaseDir, releaseManifestFilename))
	if err != nil {
		return err
	}
	if err := json.Unmarshal(raw, &manifest); err != nil {
		return fmt.Errorf("read Bifröst release manifest: %w", err)
	}
	if manifest.SchemaVersion != 2 || manifest.Project != wingetRepository || manifest.Version != o.Tag ||
		manifest.Revision != o.Revision || manifest.ManifestAsset != releaseManifestFilename {
		return fmt.Errorf("Bifröst release manifest does not match the requested release and revision")
	}
	displayVersion, err := installerVersion(o.Tag)
	if err != nil {
		return err
	}
	var installers []wingetInstaller
	productCodes := make(map[string]bool)
	for _, target := range wingetMSITargets {
		name := wingetMSIName(target.arch)
		digest, err := wingetMSIDigest(manifest, target.arch, name)
		if err != nil {
			return err
		}
		path := filepath.Join(o.ReleaseDir, name)
		actual, err := wingetFileSHA256(path)
		if err != nil {
			return fmt.Errorf("hash %s: %w", name, err)
		}
		if digest != "sha256:"+actual {
			return fmt.Errorf("%s does not match the release manifest SHA-256", name)
		}
		msi, err := inspect(ctx, path)
		if err != nil {
			return fmt.Errorf("inspect %s: %w", name, err)
		}
		if msi.Architecture != target.wingetArch || msi.InstallerType != "wix" || msi.Locale != "en-US" ||
			msi.InstallerSHA != strings.ToUpper(actual) || !wingetGUID.MatchString(msi.ProductCode) ||
			productCodes[msi.ProductCode] || len(msi.Apps) != 1 {
			return fmt.Errorf("unexpected MSI metadata for %s", name)
		}
		app := msi.Apps[0]
		if app.DisplayName != "Engity's Bifröst" || app.Publisher != "Engity GmbH" || app.DisplayVersion != displayVersion ||
			app.ProductCode != msi.ProductCode || app.UpgradeCode != target.upgradeCode {
			return fmt.Errorf("unexpected Windows Apps & Features or upgrade metadata for %s", name)
		}
		productCodes[msi.ProductCode] = true
		installers = append(installers, wingetInstaller{
			Architecture: target.wingetArch, URL: wingetReleaseURL(o.Tag, name),
			SHA256: msi.InstallerSHA, ProductCode: msi.ProductCode, UpgradeCode: app.UpgradeCode, DisplayVersion: app.DisplayVersion,
		})
	}
	return o.writeManifests(installers)
}

func wingetMSIDigest(manifest releaseManifest, arch, name string) (string, error) {
	count := 0
	for _, v := range manifest.Variants {
		if v.Os == "windows" && v.Architecture == arch && v.Edition == "generic" {
			if v.Installer != name {
				return "", fmt.Errorf("unexpected release installer %q for windows/%s", v.Installer, arch)
			}
			count++
		}
	}
	if count != 1 {
		return "", fmt.Errorf("expected exactly one Generic Windows release variant for %s", arch)
	}
	var digest string
	for _, a := range manifest.Assets {
		if a.Name == name {
			if digest != "" || a.Digest == "" || a.MediaType != "application/x-msi" {
				return "", fmt.Errorf("invalid or duplicate release asset %s", name)
			}
			digest = a.Digest
		}
	}
	if digest == "" {
		return "", fmt.Errorf("missing release asset %s", name)
	}
	return digest, nil
}

func wingetFileSHA256(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer func() { _ = file.Close() }()
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", hash.Sum(nil)), nil
}

func (o wingetRenderOptions) writeManifests(installers []wingetInstaller) error {
	templates, err := template.ParseFS(wingetTemplates, "winget-manifest/*.tmpl")
	if err != nil {
		return err
	}
	data := struct {
		Tag, Version, ReleaseDate string
		Installers                []wingetInstaller
	}{o.Tag, strings.TrimPrefix(o.Tag, "v"), o.ReleaseDate, installers}
	files := map[string][]byte{}
	for _, manifest := range wingetManifests {
		name := manifest.name
		var output bytes.Buffer
		if err := templates.ExecuteTemplate(&output, manifest.kind+".tmpl", data); err != nil {
			return err
		}
		if err := validateWingetManifest(o.SchemaDir, manifest.kind, output.Bytes()); err != nil {
			return fmt.Errorf("validate %s: %w", name, err)
		}
		files[name] = output.Bytes()
	}
	if err := os.Mkdir(o.Output, 0o755); err != nil {
		return err
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(o.Output, name), content, 0o644); err != nil {
			return err
		}
	}
	return nil
}

func validateWingetManifest(schemaDir, kind string, content []byte) error {
	raw, err := os.ReadFile(filepath.Join(schemaDir, wingetSchemaFile(kind)))
	if err != nil {
		return err
	}
	url := "https://aka.ms/winget-manifest." + kind + "." + wingetSchemaVersion + ".schema.json"
	schemaDoc, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
	if err != nil {
		return err
	}
	compiler := jsonschema.NewCompiler()
	if err := compiler.AddResource(url, schemaDoc); err != nil {
		return err
	}
	schema, err := compiler.Compile(url)
	if err != nil {
		return err
	}
	jsonContent, err := sigsyaml.YAMLToJSONStrict(content)
	if err != nil {
		return err
	}
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(jsonContent))
	if err != nil {
		return err
	}
	return schema.Validate(doc)
}
