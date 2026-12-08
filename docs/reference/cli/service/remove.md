---
description: Remove a Bifröst Linux, Windows or macOS service.
---

# `bifroest service remove`

Removes an installed Bifröst service without deleting configuration, keys, recordings or logs.

## Syntax

<<cli_syntax("service remove")>>

## Arguments

None.

## Flags {: #service-remove-flags }

Includes [all general flags](../index.md#general-flags).

<<flag("serviceName", "string", default="<os specific>", id_prefix="service-remove-", heading=3)>>
Service name:

* Linux: `bifroest`
* macOS: unavailable; fixed label `com.engity.bifroest`
* Windows: `engity-bifroest`

<<flag("serviceManager", "auto | systemd | openrc", default="auto", id_prefix="service-remove-", heading=3)>>
Linux only. `auto` reuses the saved manager or detects the active init system.

<<flag("serviceScope", "system | user", default="system", id_prefix="service-remove-", heading=3)>>
Linux only. Selects the system or current user's service.

<<flag("stop", "bool", default=True, id_prefix="service-remove-", heading=3)>>
Windows only. Stops the service before removal; false skips that request. Linux and macOS always stop it first.

## Output

Errors go to stderr and return a nonzero exit status.

## Examples

```shell
bifroest service remove
```

## Availability

<<cli_availability()>>

* Linux: root for system scope; current user for user scope
* macOS: root
* Windows: elevated Administrator terminal
