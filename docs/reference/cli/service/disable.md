---
description: Disable automatic Bifröst service startup without stopping it now.
title: disable
heading_title: bifroest service disable
heading_id: bifroest-service-disable
linkTitle: disable
---

Disables automatic startup of an installed service. **A running service keeps running.** Use [`service stop`](stop.md) to stop it now.

## Syntax {#syntax}

{{% cli-syntax command="service disable" %}}

## Flags { #service-disable-flags }

Includes [all general flags](../index.md#general-flags).

{{% flag name="serviceName" typeJSON="{\"title\":\"string\"}" idPrefix="service-disable-" heading="3" defaultJSON="\"<os specific>\"" %}}
Service name:

* Linux: `bifroest`
* macOS: unavailable; fixed label `com.engity.bifroest`
* Windows: `engity-bifroest`

{{% flag name="serviceManager" typeJSON="{\"title\":\"auto | systemd | openrc\"}" idPrefix="service-disable-" heading="3" defaultJSON="\"auto\"" %}}
Linux only. `auto` reuses the saved manager or detects the active init system.

{{% flag name="serviceScope" typeJSON="{\"title\":\"system | user\"}" idPrefix="service-disable-" heading="3" defaultJSON="\"system\"" %}}
Linux only. Selects the system or current user's service.

## Behavior {#behavior}

* Linux: disables the systemd unit (without masking) or removes the OpenRC service from its runlevels
* macOS: disables the launchd label without unloading it
* Windows: selects **Manual**, not Disabled, allowing explicit startup

## Availability {#availability}

{{% cli-availability %}}

* Linux: root for system scope; current user for user scope
* macOS: root
* Windows: elevated Administrator terminal
