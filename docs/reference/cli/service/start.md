---
description: Start a Bifröst service without changing automatic startup.
---

# `bifroest service start`

Starts an installed Bifröst service **without changing its autostart policy**. This also starts a service installed with `--enabled=false`.

## Syntax

<<cli_syntax("service start")>>

## Arguments

None.

## Flags {: #service-start-flags }

Includes [all general flags](../index.md#general-flags).

<<flag("serviceName", "string", default="<os specific>", id_prefix="service-start-", heading=3)>>
Service name:

* Linux: `bifroest`
* macOS: unavailable; fixed label `com.engity.bifroest`
* Windows: `engity-bifroest`

<<flag("serviceManager", "auto | systemd | openrc", default="auto", id_prefix="service-start-", heading=3)>>
Linux only. `auto` reuses the saved manager or detects the active init system.

<<flag("serviceScope", "system | user", default="system", id_prefix="service-start-", heading=3)>>
Linux only. Selects the system or current user's service.

## Output

Errors go to stderr and return a nonzero exit status.

## Examples

```shell
bifroest service start
```

## Availability

<<cli_availability()>>

* Linux: root for system scope; current user for user scope
* macOS: root
* Windows: elevated Administrator terminal
