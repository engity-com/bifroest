---
description: Enable automatic Bifröst service startup without starting it now.
title: enable
heading_title: bifroest service enable
heading_id: bifroest-service-enable
linkTitle: enable
---

Enables automatic startup of an installed service. **It does not start or restart the service.** Use [`service start`](start.md) for immediate startup.

## Syntax {#syntax}

{{% cli-syntax command="service enable" %}}

## Flags { #service-enable-flags }

Includes [all general flags](../index.md#general-flags).

{{% flag name="serviceName" typeJSON="{\"title\":\"string\"}" idPrefix="service-enable-" heading="3" defaultJSON="\"<os specific>\"" %}}
Service name:

* Linux: `bifroest`
* macOS: unavailable; fixed label `com.engity.bifroest`
* Windows: `engity-bifroest`

{{% flag name="serviceManager" typeJSON="{\"title\":\"auto | systemd | openrc\"}" idPrefix="service-enable-" heading="3" defaultJSON="\"auto\"" %}}
Linux only. `auto` reuses the saved manager or detects the active init system.

{{% flag name="serviceScope" typeJSON="{\"title\":\"system | user\"}" idPrefix="service-enable-" heading="3" defaultJSON="\"system\"" %}}
Linux only. Selects the system or current user's service.

## Behavior {#behavior}

* Linux: enables the systemd unit or adds the OpenRC service to the `default` runlevel
* macOS: enables the launchd label
* Windows: selects Automatic, preserving delayed-start and other settings

## Availability {#availability}

{{% cli-availability %}}

* Linux: root for system scope; current user for user scope
* macOS: root
* Windows: elevated Administrator terminal
