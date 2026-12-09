---
description: Install Bifröst through Linux systemd/OpenRC, Windows SCM or macOS launchd.
---

# `bifroest service install`

Installs the service, enables autostart and starts it by default.

## Syntax

<<cli_syntax("service install")>>

## Arguments

None.

## Flags {: #service-install-flags }

Includes [all general flags](../index.md#general-flags).

<<flag("serviceName", "string", default="<os specific>", id_prefix="service-install-", heading=3)>>
Service name:

* Linux: `bifroest` (without `.service`)
* macOS: unavailable; fixed label `com.engity.bifroest`
* Windows: `engity-bifroest`

<<flag("serviceManager", "auto | systemd | openrc", default="auto", id_prefix="service-install-", heading=3)>>
Linux only. `auto` reuses the saved manager or detects the active init system. Select explicitly for offline installation.

<<flag("serviceScope", "system | user", default="system", id_prefix="service-install-", heading=3)>>
Linux only. `system` requires root; `user` manages the current user's service without elevation. See [user-service prerequisites](../../../setup/linux.md#named-instances-and-user-services).

<<flag("serviceDirectory", "File Path", default="<backend and scope specific>", id_prefix="service-install-", heading=3)>>
Linux only. Unit/init-script directory; the executable stays in place.

| Manager | System default | User default |
| --- | --- | --- |
| systemd | `/etc/systemd/system` | `$XDG_CONFIG_HOME/systemd/user` |
| OpenRC | `/etc/init.d` | `$XDG_CONFIG_HOME/rc/init.d` |

`XDG_CONFIG_HOME` defaults to `~/.config`. If omitted, package-owned definitions are reused where available. Changing an existing registration's settings requires removal/reinstallation.

<<flag("displayName", "string", default="Engity's Bifröst", id_prefix="service-install-", heading=3)>>
Windows only. Display name in service listings.

<<flag("configuration", ref("File Path", "../../data-type.md#file-path", ref("Configuration", "../../configuration.md")), default="<os specific>", aliases=["c"], id_prefix="service-install-", heading=3)>>
Configuration file used by the service. Defaults:

* Linux (system): `/etc/engity/bifroest/configuration.yaml`
* Linux (user): `$XDG_CONFIG_HOME/engity/bifroest/configuration.yaml`
* macOS: `/Library/Application Support/Engity/Bifroest/configuration.yaml`
* Windows: `C:\ProgramData\Engity\Bifroest\configuration.yaml`

See the platform's [installation guide](../../../setup/index.md) for ownership and permission requirements.

<<flag("enabled", "bool", default=True, id_prefix="service-install-", heading=3)>>
Enables autostart independently of `--start`. False leaves a new service without autostart; on Linux it preserves an existing instance's policy. To disable autostart explicitly, use [`service disable`](disable.md).

On Windows, false selects **Manual**, not Disabled, allowing explicit startup.

<<flag("start", "bool", default=True, id_prefix="service-install-", heading=3)>>
Starts the service immediately. False skips startup independently of `--enabled`.

<<flag("watch", "off | preserve | reconnect | reuse", default="off", id_prefix="service-install-", heading=3)>>
Stores the [watch mode](../serve.md#run-flag-watch) in the service arguments. A bare flag selects `preserve`.

## Output

Errors go to stderr and return a nonzero exit status.

## Examples

Install a Linux user service without enabling or starting it:

```sh
bifroest service install --serviceScope=user --serviceManager=systemd --serviceName=bifroest-dev --enabled=false --start=false
```

## Availability

<<cli_availability()>>

* Linux: root for system scope; current user for user scope
* macOS: root
* Windows: elevated Administrator terminal
