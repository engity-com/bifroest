---
description: Enable automatic Bifröst service startup without starting it now.
---

# `bifroest service enable`

Enables automatic startup of an installed service. **It does not start or restart the service.** Use [`service start`](start.md) for immediate startup.

## Syntax

<<cli_syntax("service enable")>>

## Flags {: #service-enable-flags }

Includes [all general flags](../index.md#general-flags).

<<flag("serviceName", "string", default="<os specific>", id_prefix="service-enable-", heading=3)>>
Service name:

* Linux: `bifroest`
* macOS: unavailable; fixed label `com.engity.bifroest`
* Windows: `engity-bifroest`

<<flag("serviceManager", "auto | systemd | openrc", default="auto", id_prefix="service-enable-", heading=3)>>
Linux only. `auto` reuses the saved manager or detects the active init system.

<<flag("serviceScope", "system | user", default="system", id_prefix="service-enable-", heading=3)>>
Linux only. Selects the system or current user's service.

## Behavior

* Linux: enables the systemd unit or adds the OpenRC service to the `default` runlevel
* macOS: enables the launchd label
* Windows: selects Automatic, preserving delayed-start and other settings

## Availability

<<cli_availability()>>

* Linux: root for system scope; current user for user scope
* macOS: root
* Windows: elevated Administrator terminal
