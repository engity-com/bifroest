//go:build linux

package service

import (
	"context"
	"fmt"
	"os"
	"path/filepath"

	cli "github.com/echocat/cli4g"

	linuxservice "github.com/engity-com/bifroest/internal/service/linux"
	"github.com/engity-com/bifroest/pkg/cli/common"
	"github.com/engity-com/bifroest/pkg/configuration"
	"github.com/engity-com/bifroest/pkg/sys"
)

type linuxServiceOptions struct {
	ServiceName    string `flag:"serviceName" default:"bifroest" description:"Name of the Linux service, without a .service suffix."`
	ServiceManager string `flag:"serviceManager" default:"auto" enum:"auto|systemd|openrc" description:"Linux service manager; auto uses the saved registration or the active init system."`
	ServiceScope   string `flag:"serviceScope" default:"system" enum:"system|user" description:"Install/manage a system service or a service of the current user."`
}

func (o linuxServiceOptions) target() linuxservice.Target {
	return linuxservice.Target{Name: o.ServiceName, Manager: o.ServiceManager, Scope: o.ServiceScope}
}

type linuxServiceInstallOptions struct {
	linuxServiceOptions
	configuration.EmptyStrOpts
	common.ServiceRunOptions
	ServiceDirectory string `flag:"serviceDirectory" description:"Directory for the unit/OpenRC script; does not copy or move the executable."`
	Enabled          bool   `flag:"enabled" default:"true" description:"Enable automatic startup after explicit installation; false does not disable existing autostart."`
	Start            bool   `flag:"start" default:"true" description:"Start the service immediately after explicit installation."`
}

func CreateCommands(_ sys.Version) []cli.CommandRequirementLike {
	service := cli.NewSimpleCommand("service").WithProfiles(common.ProfileExecutable).
		WithCommand(cli.NewCommand[linuxServiceInstallOptions]("install", "Installs a Linux service.").
			WithProfiles(common.ProfileExecutable).
			WithHandler(func(ctx context.Context, o linuxServiceInstallOptions) error {
				manager, err := linuxservice.New()
				if err != nil {
					return err
				}
				config := o.Configuration
				if config == "" {
					config = configuration.DefaultFilename
					if o.ServiceScope == linuxservice.User {
						dir, err := os.UserConfigDir()
						if err != nil {
							return err
						}
						config = filepath.Join(dir, "engity", "bifroest", "configuration.yaml")
					}
				}
				config, err = filepath.Abs(config)
				if err != nil {
					return err
				}
				executable, err := os.Executable()
				if err != nil {
					return fmt.Errorf("cannot locate the current executable: %w", err)
				}
				executable, err = filepath.EvalSymlinks(executable)
				if err != nil {
					return err
				}
				return manager.Install(ctx, linuxservice.InstallRequest{
					Definition: linuxservice.Definition{Target: o.target(), Executable: executable,
						Configuration: config, Watch: o.Watch.String()},
					Directory: o.ServiceDirectory, Enabled: o.Enabled, Start: o.Start,
				})
			}))
	for _, command := range []struct{ action,description string }{
		{"start","Starts the service without changing automatic startup."},
		{"stop","Stops the service without changing automatic startup."},
		{"enable","Enables automatic startup without starting the service."},
		{"disable","Disables automatic startup without stopping the service."},
		{"remove","Stops/disables the service and removes its CLI-owned registration, preserving data."},
	} {
		action := command.action
		service = service.WithCommand(cli.NewCommand[linuxServiceOptions](action, command.description).
			WithProfiles(common.ProfileExecutable).
			WithHandler(func(ctx context.Context, o linuxServiceOptions) error {
				manager, err := linuxservice.New()
				if err != nil {
					return err
				}
				return manager.Control(ctx, o.target(), action)
			}))
	}
	return []cli.CommandRequirementLike{service}
}
