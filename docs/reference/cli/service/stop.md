---
description: Stop a Bifröst service without changing automatic startup.
title: stop
heading_title: bifroest service stop
heading_id: bifroest-service-stop
linkTitle: stop
---

Stops an installed Bifröst service if it is running. **Its autostart policy is unchanged.**

## Syntax {#syntax}

{{% cli-syntax command="service stop" %}}

## Arguments {#arguments}

None.

## Flags { #service-stop-flags }

Includes [all general flags](../index.md#general-flags).

{{% flag name="serviceName" typeJSON="{\"title\":\"string\"}" idPrefix="service-stop-" heading="3" defaultJSON="\"<os specific>\"" %}}
Service name:

* Linux: `bifroest`
* macOS: unavailable; fixed label `com.engity.bifroest`
* Windows: `engity-bifroest`

{{% flag name="serviceManager" typeJSON="{\"title\":\"auto | systemd | openrc\"}" idPrefix="service-stop-" heading="3" defaultJSON="\"auto\"" %}}
Linux only. `auto` reuses the saved manager or detects the active init system.

{{% flag name="serviceScope" typeJSON="{\"title\":\"system | user\"}" idPrefix="service-stop-" heading="3" defaultJSON="\"system\"" %}}
Linux only. Selects the system or current user's service.

## Output {#output}

Errors go to stderr and return a nonzero exit status.

## Examples {#examples}

```shell
bifroest service stop
```

## Availability {#availability}

{{% cli-availability %}}

* Linux: root for system scope; current user for user scope
* macOS: root
* Windows: elevated Administrator terminal
