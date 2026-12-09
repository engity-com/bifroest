//go:build linux

package linux

import (
	"context"
	"flag"
	"fmt"
	"os"
	"strings"
	"testing"

	linuxservice "github.com/engity-com/bifroest/internal/service/linux"
)

// The already compiled test executable is our tiny package fixture. This
// exercises the real registration engine inside disposable containers without
// compiling or installing the product or running its SSH server.
func TestMain(m *testing.M) {
	fixtureMode := os.Getenv("BIFROEST_NATIVE_SERVICE_FIXTURE") == "1"
	// APK intentionally sanitizes maintainer-script environments. An explicit
	// sentinel in the disposable container keeps its helper on the fixture path.
	if !fixtureMode {
		executable, _ := os.Executable()
		if executable == linuxservice.PackageExecutable {
			_, err := os.Stat("/bifroest-fixture-container")
			fixtureMode = err == nil
		}
	}
	if !fixtureMode {
		os.Exit(m.Run())
	}
	if len(os.Args) == 1 {
		raw, err := os.ReadFile("/usr/share/bifroest-fixture/version")
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Print(string(raw))
		os.Exit(0)
	}
	if err := fixtureService(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	os.Exit(0)
}

func fixtureService(args []string) error {
	if len(args) < 2 || args[0] != "service" {
		return fmt.Errorf("invalid fixture invocation")
	}
	log, err := os.OpenFile("/fixture-calls", os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	_, writeErr := fmt.Fprintln(log, strings.Join(args, " "))
	closeErr := log.Close()
	if writeErr != nil {
		return writeErr
	}
	if closeErr != nil {
		return closeErr
	}
	flags := flag.NewFlagSet("fixture service", flag.ContinueOnError)
	name := flags.String("serviceName", "bifroest", "")
	backend := flags.String("serviceManager", "auto", "")
	scope := flags.String("serviceScope", "system", "")
	config := flags.String("configuration", linuxservice.DefaultConfiguration, "")
	directory := flags.String("serviceDirectory", "", "")
	start, enabled := flags.Bool("start", true, ""), flags.Bool("enabled", true, "")
	if err := flags.Parse(args[2:]); err != nil {
		return err
	}
	manager, err := linuxservice.New()
	if err != nil {
		return err
	}
	target := linuxservice.Target{Name: *name, Manager: *backend, Scope: *scope}
	if args[1] == "install" {
		return manager.Install(context.Background(), linuxservice.InstallRequest{
			Definition: linuxservice.Definition{Target: target, Executable: linuxservice.PackageExecutable, Configuration: *config, Watch: "off"},
			Directory:  *directory, Start: *start, Enabled: *enabled,
		})
	}
	return manager.Control(context.Background(), target, args[1])
}
