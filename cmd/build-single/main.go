package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	bib "github.com/engity-com/bifroest/internal/build"
	"github.com/engity-com/bifroest/internal/build/browsergo"
	"github.com/engity-com/bifroest/internal/build/licensing"
	"github.com/engity-com/bifroest/internal/build/single"
	"github.com/engity-com/bifroest/internal/sourcebundle"
	"github.com/engity-com/bifroest/internal/toolcatalog"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	single.CleanEnvironment()
	if err := run(ctx, os.Args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return
		}
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string) error {
	if len(args) > 0 && args[0] == "browser-go" {
		flags := flag.NewFlagSet("browser-go", flag.ContinueOnError)
		output := flags.String("output", "pkg/webui/assets", "Browser asset directory.")
		kind := flags.String("kind", "", "key, transfer or evidence.")
		if err := flags.Parse(args[1:]); err != nil {
			return err
		}
		if flags.NArg() != 0 {
			return fmt.Errorf("unexpected browser-go arguments")
		}
		if err := browsergo.Build(ctx, *output, *kind); err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(true)
	}
	if len(args) > 0 && args[0] == "source-info" {
		flags := flag.NewFlagSet("source-info", flag.ContinueOnError)
		root := flags.String("root", ".", "Project root.")
		options := sourcebundle.SourceOptions{}
		flags.StringVar(&options.Revision, "revision", "", "Optional source revision metadata.")
		flags.BoolVar(&options.Files, "files", false, "Include the project-owned source file inventory.")
		flags.Func("input", "One fingerprinted project input; may be repeated.", func(name string) error {
			options.Inputs = append(options.Inputs, name)
			return nil
		})
		if err := flags.Parse(args[1:]); err != nil {
			return err
		}
		if flags.NArg() != 0 {
			return fmt.Errorf("unexpected source-info arguments")
		}
		info, err := sourcebundle.Inspect(ctx, *root, options)
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(info)
	}
	if len(args) > 0 && args[0] == "check-tools" {
		if len(args) != 1 {
			return fmt.Errorf("check-tools accepts no arguments")
		}
		return single.CheckTools(ctx)
	}
	if len(args) > 0 && (args[0] == "tool-versions" || args[0] == "check-bun") {
		flags := flag.NewFlagSet(args[0], flag.ContinueOnError)
		root := flags.String("root", ".", "Project root.")
		name := flags.String("name", "", "One tool name; otherwise return the catalog.")
		version := flags.String("version", "", "Actual Bun runtime version.")
		if err := flags.Parse(args[1:]); err != nil {
			return err
		}
		if flags.NArg() != 0 {
			return fmt.Errorf("unexpected tool-catalog arguments")
		}
		tools, err := toolcatalog.Read(*root)
		if err != nil {
			return err
		}
		var result any = tools
		if args[0] == "check-bun" {
			if tools["bun"] == "" || !toolcatalog.SkipVersionChecks() && tools["bun"] != *version {
				return fmt.Errorf("tests/builds require the MISE-pinned Bun %s runtime", tools["bun"])
			}
			result = true
		} else if *name != "" {
			value, found := tools[*name]
			if !found {
				return fmt.Errorf("missing tool version %s in mise.tools.yaml", *name)
			}
			result = value
		}
		return json.NewEncoder(os.Stdout).Encode(result)
	}
	if len(args) > 0 && args[0] == "browser-licenses" {
		flags := flag.NewFlagSet("browser-licenses", flag.ContinueOnError)
		entry := flags.String("package", "", "Go/WASM entry package.")
		if err := flags.Parse(args[1:]); err != nil {
			return err
		}
		if *entry == "" || flags.NArg() != 0 {
			return fmt.Errorf("one --package is required")
		}
		inventory, err := licensing.CollectBrowserLicenses(ctx, *entry)
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(inventory)
	}
	options := single.Options{}
	flags := flag.NewFlagSet("build-single", flag.ContinueOnError)
	flags.StringVar(&options.OS, "os", target("GOOS", bib.Goos.String()), "One target GOOS.")
	flags.StringVar(&options.Arch, "arch", target("GOARCH", bib.Goarch.Bare()), "One target GOARCH.")
	flags.StringVar(&options.ARM, "arm", target("GOARM", ""), "GOARM variant.")
	flags.StringVar(&options.Edition, "edition", "generic", "generic or extended.")
	flags.StringVar(&options.Version, "version", "", "Version metadata.")
	flags.StringVar(&options.Revision, "revision", "", "Source commit, or the source bundle's revision.")
	flags.StringVar(&options.Vendor, "vendor", "unknown", "Vendor metadata.")
	flags.StringVar(&options.Output, "output", "", "Output binary.")
	flags.BoolVar(&options.SkipWebInstall, "skip-web-install", false, "Use provided node_modules.")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return fmt.Errorf("unexpected build arguments")
	}
	return single.Run(ctx, options)
}

func target(name, fallback string) string {
	if value := os.Getenv("BIFROEST_TARGET_" + name); value != "" {
		return value
	}
	if value := os.Getenv(name); value != "" {
		return value
	}
	return fallback
}
