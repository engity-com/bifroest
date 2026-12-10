---
description: Manage Bifröst through systemd, OpenRC, Windows SCM or macOS launchd.
title: bifroest service
heading_title: bifroest service
heading_id: service
linkTitle: service
---

Service commands install and control Bifröst through Linux **systemd/OpenRC**, the Windows Service Control Manager or macOS `launchd`.

## Commands {#commands}

| Command | Purpose |
| --- | --- |
| [`install`](install.md) | Install the platform service and optionally start it. |
| [`remove`](remove.md) | Remove the service registration. |
| [`start`](start.md) | Start an installed service. |
| [`stop`](stop.md) | Stop the service through the platform manager. |
| [`enable`](enable.md) | Enable automatic startup without starting it now. |
| [`disable`](disable.md) | Disable automatic startup without stopping it now. |

Autostart (`enable`/`disable`) and runtime state (`start`/`stop`) are independent. See [`install`](install.md) for flags and platform defaults.

For direct foreground startup, see [`serve`](../serve.md).

## Examples {#examples}

Follow [host installation](../../../setup/index.md) for configuration and privileges.
