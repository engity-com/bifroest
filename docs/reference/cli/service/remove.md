---
description: Remove a Bifröst Linux, Windows or macOS service.
title: remove
heading_title: bifroest service remove
heading_id: bifroest-service-remove
linkTitle: remove
---

Removes an installed Bifröst service without deleting configuration, keys, recordings or logs.

## Syntax {#syntax}

{{% cli-syntax command="service remove" %}}

## Arguments {#arguments}

None.

## Flags { #service-remove-flags }

Includes [all general flags](../index.md#general-flags).

{{% flag name="serviceName" typeJSON="{\"title\":\"string\"}" idPrefix="service-remove-" heading="3" defaultJSON="\"<os specific>\"" %}}
Service name:

* Linux: `bifroest`
* macOS: unavailable; fixed label `com.engity.bifroest`
* Windows: `engity-bifroest`

{{% flag name="serviceManager" typeJSON="{\"title\":\"auto | systemd | openrc\"}" idPrefix="service-remove-" heading="3" defaultJSON="\"auto\"" %}}
Linux only. `auto` reuses the saved manager or detects the active init system.

{{% flag name="serviceScope" typeJSON="{\"title\":\"system | user\"}" idPrefix="service-remove-" heading="3" defaultJSON="\"system\"" %}}
Linux only. Selects the system or current user's service.

{{% flag name="stop" typeJSON="{\"title\":\"bool\"}" idPrefix="service-remove-" heading="3" defaultJSON="true" %}}
Windows only. Stops the service before removal; false skips that request. Linux and macOS always stop it first.

## Output {#output}

Errors go to stderr and return a nonzero exit status.

## Examples {#examples}

```shell
bifroest service remove
```

## Availability {#availability}

{{% cli-availability %}}

* Linux: root for system scope; current user for user scope
* macOS: root
* Windows: elevated Administrator terminal
