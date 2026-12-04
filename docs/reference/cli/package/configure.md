---
description: Explicitly configure the optional system SSH service of a macOS PKG installation.
---

# `bifroest package configure`

Configures the optional system SSH service of an existing macOS PKG installation. Requires root, the executable in `/Library/Engity/Bifroest`, and an explicit `--service` flag. User installations cannot register a system service.

## Syntax

<<cli_syntax("package configure")>>

## Arguments

None.

## Flags {: #package-configure-flags }

Includes [all general flags](../index.md#general-flags).

<<flag("service", "bool", default=False, id_prefix="package-configure-", heading=3)>>
Explicitly select system service configuration. The command refuses to proceed without this flag. An independently installed LaunchDaemon is not adopted.

<<flag("start", "bool", default=False, id_prefix="package-configure-", heading=3)>>
Enable and start the service after configuration. Without this flag, installs it stopped and disabled. Before starting a service that is not already loaded, checks whether its configured SSH listener addresses are available. Never disables Apple's Remote Login.

## Output

Creates `/Library/Application Support/Engity/Bifroest/configuration.yaml` from the package's example only when absent, then validates it and installs the package-managed LaunchDaemon. Existing configuration, host keys, state and logs are preserved. Reconfiguration retains an existing package-managed service's configuration path and watch option.

There is no structured output; errors return a nonzero exit status.

## Examples

### Install the service without starting it

```shell
sudo /Library/Engity/Bifroest/bifroest package configure --service --start=false
```

Review the configuration and arrange an alternative way to access the Mac before enabling SSH. Resolve any port conflict deliberately; the command never changes Apple's Remote Login settings.

### Enable and start the configured service

```shell
sudo /Library/Engity/Bifroest/bifroest package configure --service --start=true
```

For subsequent start/stop operations without reconfiguration, use [`service start`](../service/start.md) and [`service stop`](../service/stop.md).

## Availability

<<cli_availability(linux=False, windows=False)>>

System PKG installations only; requires root.
