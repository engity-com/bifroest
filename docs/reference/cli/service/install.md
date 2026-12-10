---
description: Install Bifröst through Linux systemd/OpenRC, Windows SCM or macOS launchd.
title: install
heading_title: bifroest service install
heading_id: bifroest-service-install
linkTitle: install
---

Installs the service, enables autostart and starts it by default.

## Syntax {#syntax}

{{% cli-syntax command="service install" %}}

## Arguments {#arguments}

None.

## Flags { #service-install-flags }

Includes [all general flags](../index.md#general-flags).

{{% flag name="serviceName" typeJSON="{\"title\":\"string\"}" idPrefix="service-install-" heading="3" defaultJSON="\"<os specific>\"" %}}
Service name:

* Linux: `bifroest` (without `.service`)
* macOS: unavailable; fixed label `com.engity.bifroest`
* Windows: `engity-bifroest`

{{% flag name="serviceManager" typeJSON="{\"title\":\"auto | systemd | openrc\"}" idPrefix="service-install-" heading="3" defaultJSON="\"auto\"" %}}
Linux only. `auto` reuses the saved manager or detects the active init system. Select explicitly for offline installation.

{{% flag name="serviceScope" typeJSON="{\"title\":\"system | user\"}" idPrefix="service-install-" heading="3" defaultJSON="\"system\"" %}}
Linux only. `system` requires root; `user` manages the current user's service without elevation. See [user-service prerequisites](../../../setup/linux.md#named-instances-and-user-services).

{{% flag name="serviceDirectory" typeJSON="{\"title\":\"File Path\"}" idPrefix="service-install-" heading="3" defaultJSON="\"<backend and scope specific>\"" %}}
Linux only. Unit/init-script directory; the executable stays in place.

| Manager | System default | User default |
| --- | --- | --- |
| systemd | `/etc/systemd/system` | `$XDG_CONFIG_HOME/systemd/user` |
| OpenRC | `/etc/init.d` | `$XDG_CONFIG_HOME/rc/init.d` |

`XDG_CONFIG_HOME` defaults to `~/.config`. If omitted, package-owned definitions are reused where available. Changing an existing registration's settings requires removal/reinstallation.

{{% flag name="displayName" typeJSON="{\"title\":\"string\"}" idPrefix="service-install-" heading="3" defaultJSON="\"Engity's Bifröst\"" %}}
Windows only. Display name in service listings.

{{% flag name="configuration" typeJSON="{\"title\":\"File Path\",\"ref\":\"../../data-type.md#file-path\",\"args\":[{\"title\":\"Configuration\",\"ref\":\"../../configuration.md\"}]}" idPrefix="service-install-" heading="3" defaultJSON="\"<os specific>\"" aliases="c" %}}
Configuration file used by the service. Defaults:

* Linux (system): `/etc/engity/bifroest/configuration.yaml`
* Linux (user): `$XDG_CONFIG_HOME/engity/bifroest/configuration.yaml`
* macOS: `/Library/Application Support/Engity/Bifroest/configuration.yaml`
* Windows: `C:\ProgramData\Engity\Bifroest\configuration.yaml`

See the platform's [installation guide](../../../setup/index.md) for ownership and permission requirements.

{{% flag name="enabled" typeJSON="{\"title\":\"bool\"}" idPrefix="service-install-" heading="3" defaultJSON="true" %}}
Enables autostart independently of `--start`. False leaves a new service without autostart; on Linux it preserves an existing instance's policy. To disable autostart explicitly, use [`service disable`](disable.md).

On Windows, false selects **Manual**, not Disabled, allowing explicit startup.

{{% flag name="start" typeJSON="{\"title\":\"bool\"}" idPrefix="service-install-" heading="3" defaultJSON="true" %}}
Starts the service immediately. False skips startup independently of `--enabled`.

{{% flag name="watch" typeJSON="{\"title\":\"off | preserve | reconnect | reuse\"}" idPrefix="service-install-" heading="3" defaultJSON="\"off\"" %}}
Stores the [watch mode](../serve.md#run-flag-watch) in the service arguments. A bare flag selects `preserve`.

## Output {#output}

Errors go to stderr and return a nonzero exit status.

## Examples {#examples}

Install a Linux user service without enabling or starting it:

```sh
bifroest service install --serviceScope=user --serviceManager=systemd --serviceName=bifroest-dev --enabled=false --start=false
```

## Availability {#availability}

{{% cli-availability %}}

* Linux: root for system scope; current user for user scope
* macOS: root
* Windows: elevated Administrator terminal
