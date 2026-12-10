// Command docs builds, inventories and compares static documentation without invoking
// Python, Node, the WebUI build, or GitHub.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/engity-com/bifroest/internal/docsite"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: docs inventory|snapshot|compare|build [options]")
	}
	flags := flag.NewFlagSet(args[0], flag.ContinueOnError)
	root := flags.String("root", ".", "repository root")
	site := flags.String("site", "var/doc", "static output directory")
	output := flags.String("output", "", "JSON output file (default stdout)")
	baseURL := flags.String("base-url", docsite.SiteURL, "publication URL (origin for SEO, path for the artifact mount)")
	manifest := flags.String("manifest", "", "local release manifest; requires --assets and --version")
	assets := flags.String("assets", "", "local published asset-name inventory or saved GitHub release JSON")
	version := flags.String("version", "", "expected release tag, including v")
	serve := flags.Bool("serve", false, "start a local Hugo preview (build only)")
	serveProduction := flags.Bool("serve-production", false, "serve a local production preview at root and its version (build only)")
	previewRelease := flags.String("preview-release", "", "optional local release capture for a development preview")
	before := flags.String("before", "", "previous site snapshot for compare")
	if err := flags.Parse(args[1:]); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return fmt.Errorf("unexpected arguments: %v", flags.Args())
	}
	if (*serve || *serveProduction) && args[0] != "build" || *serve && *serveProduction {
		return fmt.Errorf("--serve and --serve-production are mutually exclusive build options")
	}
	var value any
	var contractError error
	switch args[0] {
	case "build":
		destination := *output
		if destination == "" {
			destination = filepath.Join(*root, "var", "doc")
			if *serve {
				destination += "-preview"
			} else if *serveProduction {
				destination += "-production"
			}
		}
		if *previewRelease != "" {
			if !*serve || *manifest != "" || *assets != "" || *version != "" {
				return fmt.Errorf("--preview-release requires --serve without explicit release inputs")
			}
			*manifest, *assets, *version, contractError = previewCapture(*root, *previewRelease)
			if contractError != nil {
				return contractError
			}
		}
		var release *docsite.ReleaseData
		if *manifest != "" || *assets != "" || *version != "" {
			if *manifest == "" || *assets == "" || *version == "" {
				return fmt.Errorf("release builds require --manifest, --assets and --version together")
			}
			raw, err := os.ReadFile(*manifest)
			if err != nil {
				return err
			}
			inventory, err := os.ReadFile(*assets)
			if err != nil {
				return err
			}
			names, err := docsite.PublishedAssetNames(inventory)
			if err != nil {
				return err
			}
			release, err = docsite.ValidateRelease(raw, names, *version)
			if err != nil {
				return err
			}
		}
		if *serveProduction {
			return docsite.ServeProductionPreview(context.Background(), *root, destination, *baseURL, release)
		}
		if *serve {
			return docsite.ServeSite(context.Background(), *root, destination, *baseURL, release)
		}
		return docsite.BuildSite(context.Background(), *root, destination, *baseURL, release)
	case "inventory":
		inventory, err := docsite.InventorySources(*root)
		if err != nil {
			return err
		}
		value = inventory
	case "snapshot", "compare":
		snapshot, err := docsite.SnapshotSite(*site)
		if err != nil {
			return err
		}
		if args[0] == "snapshot" {
			value = snapshot
		} else {
			if *before == "" {
				return fmt.Errorf("compare requires --before <snapshot.json>")
			}
			raw, err := os.ReadFile(*before)
			if err != nil {
				return err
			}
			var previous docsite.Snapshot
			if err := json.Unmarshal(raw, &previous); err != nil {
				return err
			}
			if len(previous.Pages) == 0 {
				return fmt.Errorf("reference snapshot contains no HTML pages")
			}
			missing := docsite.MissingContracts(&previous, snapshot)
			value = map[string]any{"missing": missing}
			if len(missing) > 0 {
				contractError = fmt.Errorf("%d public page/anchor/download contracts are not preserved", len(missing))
			}
		}
	default:
		return fmt.Errorf("unknown command %q", args[0])
	}
	writer := os.Stdout
	if *output != "" {
		file, err := os.Create(*output)
		if err != nil {
			return err
		}
		defer func() { _ = file.Close() }()
		writer = file
	}
	encoder := json.NewEncoder(writer)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(value); err != nil {
		return err
	}
	return contractError
}

func previewCapture(root, tag string) (manifest, assets, version string, err error) {
	if !docsite.ValidReleaseTag(tag) {
		return "", "", "", fmt.Errorf("invalid preview release tag %q", tag)
	}
	directory := filepath.Join(root, "var", "docs-migration", "releases", tag)
	manifest, assets = filepath.Join(directory, "manifest.json"), filepath.Join(directory, "release.json")
	_, manifestErr := os.Stat(manifest)
	_, assetsErr := os.Stat(assets)
	if os.IsNotExist(manifestErr) && os.IsNotExist(assetsErr) {
		return "", "", "", nil
	}
	if manifestErr != nil || assetsErr != nil {
		return "", "", "", fmt.Errorf("incomplete preview capture for %s: manifest=%v, assets=%v", tag, manifestErr, assetsErr)
	}
	return manifest, assets, tag, nil
}
