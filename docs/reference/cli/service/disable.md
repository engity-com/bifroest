---
description: Disable automatic Bifröst service startup without stopping it now.
---

# `bifroest service disable`

Disables automatic startup of an installed service. **A running service keeps running.** Use [`service stop`](stop.md) to stop it now.

## Syntax

<<cli_syntax("service disable")>>

## Flags {: #service-disable-flags }

Includes [all general flags](../index.md#general-flags).

<<flag("serviceName", "string", default="<os specific>", id_prefix="service-disable-", heading=3)>>
Service name:

* Linux: `bifroest`
* macOS: unavailable; fixed label `com.engity.bifroest`
* Windows: `engity-bifroest`

<<flag("serviceManager", "auto | systemd | openrc", default="auto", id_prefix="service-disable-", heading=3)>>
Linux only. `auto` reuses the saved manager or detects the active init system.

<<flag("serviceScope", "system | user", default="system", id_prefix="service-disable-", heading=3)>>
Linux only. Selects the system or current user's service.

## Behavior

* Linux: disables the systemd unit (without masking) or removes the OpenRC service from its runlevels
* macOS: disables the launchd label without unloading it
* Windows: selects **Manual**, not Disabled, allowing explicit startup

## Availability

<<cli_availability()>>

* Linux: root for system scope; current user for user scope
* macOS: root
* Windows: elevated Administrator terminal
