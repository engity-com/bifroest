// source-bundle is intentionally independent of cmd/build and Bifröst runtime
// packages. Its only non-SDK dependency is klauspost/compress/zstd.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"syscall"

	"github.com/engity-com/bifroest/internal/sourcebundle"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: source-bundle prepare|extract|verify [options]")
	}
	switch args[0] {
	case "with-webui":
		flags := flag.NewFlagSet("with-webui", flag.ContinueOnError)
		root := flags.String("root", ".", "Verified source snapshot with built frontend and installed npm sources.")
		output := flags.String("output", "", "Output .tzst (defaults to var/dist/"+sourcebundle.WebUIArchiveFilename+").")
		parent := flags.String("source-sha256", os.Getenv("BIFROEST_SOURCE_BUNDLE_SHA256"), "Complete source input SHA256.")
		if err := flags.Parse(args[1:]); err != nil {
			return err
		}
		if flags.NArg() != 0 {
			return fmt.Errorf("unexpected with-webui arguments")
		}
		return withWebUI(ctx, *root, *output, *parent)
	case "verify-go":
		if _, err := os.Stat("source-bundle.json"); os.IsNotExist(err) {
			cmd := exec.CommandContext(ctx, "go", "mod", "download")
			cmd.Stdout, cmd.Stderr, cmd.Stdin = os.Stdout, os.Stderr, os.Stdin
			return cmd.Run()
		} else if err != nil {
			return err
		}
		manifest, err := sourcebundle.Read(os.DirFS("."))
		if err != nil {
			return err
		}
		for _, name := range []string{"go.mod", "go.sum", filepath.ToSlash(filepath.Join("vendor", "modules.txt"))} {
			if err := manifest.VerifyFile(os.DirFS("."), name); err != nil {
				return err
			}
		}
		return nil
	case "prepare":
		flags := flag.NewFlagSet("prepare", flag.ContinueOnError)
		var options prepareOptions
		flags.StringVar(&options.root, "root", ".", "Source checkout.")
		flags.StringVar(&options.output, "output", "", "Output .tzst (defaults to var/dist/"+sourcebundle.ArchiveFilename+").")
		flags.StringVar(&options.version, "version", "development", "Version metadata.")
		flags.StringVar(&options.cache, "cache", "", "Dependency acquisition cache, separate from the tool's Go caches.")
		flags.BoolVar(&options.allowDirty, "allow-dirty", false, "Allow an explicitly marked development snapshot.")
		flags.StringVar(&options.platforms, "platforms", "linux,darwin,win32", "Bun build-host operating systems.")
		var epoch int64
		if raw := os.Getenv("SOURCE_DATE_EPOCH"); raw != "" {
			var err error
			epoch, err = strconv.ParseInt(raw, 10, 64)
			if err != nil || epoch < 0 {
				return fmt.Errorf("invalid SOURCE_DATE_EPOCH %q", raw)
			}
		}
		flags.Int64Var(&options.epoch, "epoch", epoch, "SOURCE_DATE_EPOCH; defaults to the source commit time.")
		if err := flags.Parse(args[1:]); err != nil {
			return err
		}
		if flags.NArg() != 0 {
			return fmt.Errorf("unexpected prepare arguments")
		}
		return prepare(ctx, options)
	case "extract":
		flags := flag.NewFlagSet("extract", flag.ContinueOnError)
		archive := flags.String("archive", "", "Input .tzst.")
		digest := flags.String("sha256", "", "Required expected archive SHA256.")
		output := flags.String("output", ".", "Empty destination directory.")
		profile := flags.String("profile", "all", "all, frontend or backend.")
		host := flags.String("host", bunHost(), "Frontend build host: linux, darwin or win32.")
		if err := flags.Parse(args[1:]); err != nil {
			return err
		}
		return extractForHost(*archive, *digest, *output, *profile, *host)
	case "verify":
		flags := flag.NewFlagSet("verify", flag.ContinueOnError)
		root := flags.String("root", ".", "Extracted source bundle.")
		profile := flags.String("profile", "all", "Extraction profile.")
		host := flags.String("host", bunHost(), "Frontend build host.")
		if err := flags.Parse(args[1:]); err != nil {
			return err
		}
		return verifyForHost(*root, *profile, *host)
	case "--help", "-h", "help":
		fmt.Println("source-bundle prepare|extract|verify; use COMMAND --help for options")
		return nil
	default:
		return fmt.Errorf("unknown source-bundle command %q", args[0])
	}
}

func bunHost() string {
	if runtime.GOOS == "windows" {
		return "win32"
	}
	return runtime.GOOS
}
