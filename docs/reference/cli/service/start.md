---
description: Start a Bifröst service without changing automatic startup.
title: start
heading_title: bifroest service start
heading_id: bifroest-service-start
linkTitle: start
---

Starts an installed Bifröst service **without changing its autostart policy**. This also starts a service installed with `--enabled=false`.

## Syntax {#syntax}

{{% cli-syntax command="service start" %}}

## Arguments {#arguments}

None.

## Flags { #service-start-flags }

Includes [all general flags](../index.md#general-flags).

{{% flag name="serviceName" typeJSON="{\"title\":\"string\"}" idPrefix="service-start-" heading="3" defaultJSON="\"<os specific>\"" %}}
Service name:

* Linux: `bifroest`
* macOS: unavailable; fixed label `com.engity.bifroest`
* Windows: `engity-bifroest`

{{% flag name="serviceManager" typeJSON="{\"title\":\"auto | systemd | openrc\"}" idPrefix="service-start-" heading="3" defaultJSON="\"auto\"" %}}
Linux only. `auto` reuses the saved manager or detects the active init system.

{{% flag name="serviceScope" typeJSON="{\"title\":\"system | user\"}" idPrefix="service-start-" heading="3" defaultJSON="\"system\"" %}}
Linux only. Selects the system or current user's service.

## Output {#output}

Errors go to stderr and return a nonzero exit status.

## Examples {#examples}

```shell
bifroest service start
```

## Availability {#availability}

{{% cli-availability %}}

* Linux: root for system scope; current user for user scope
* macOS: root
* Windows: elevated Administrator terminal
