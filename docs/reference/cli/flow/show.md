---
description: Inspect one Bifröst flow's redacted configuration settings.
title: show
heading_title: bifroest flow show
heading_id: bifroest-flow-show
linkTitle: show
---

Shows the settings of one configured flow.

```shell
bifroest flow show local
```

## Syntax {#syntax}

{{% cli-syntax command="flow show" arguments="[flags] <name>" %}}

{{% cli-syntax command="flow show" arguments="[flags] <name>" remote=true %}}

## Arguments {#arguments}

### `name` { #argument-name }

`name` is the required flow name, as returned by [`flow ls`](ls.md).

## Flags { #flow-show-flags }

Includes [all general flags](../index.md#general-flags).

{{% flag name="configuration" typeJSON="{\"title\":\"File Path\",\"ref\":\"../../data-type.md#file-path\"}" idPrefix="flow-show-" heading="3" aliases="c" %}}
Local configuration file; defaults to the [platform path](../usage.md#configuration). Unavailable with `@target` or direct SSH.

{{% flag name="format" typeJSON="{\"title\":\"string\"}" idPrefix="flow-show-" heading="3" defaultJSON="\"table\"" %}}
Result format: `table`, `json`, `yaml` or `cbor`.

## Output {#output}

Key/value settings by default, or a structured settings object. Arbitrary strings are redacted, including image references, Kubernetes name templates, commands, environment variables and SSH certificate extension values. Structural flow/auditlog names, authorization/environment types, non-string settings and fixed image-pull policies remain visible.

Local inspection always uses this redacted view. Remote inspection requires `flows.read`; [`access.flows.credentials`](../../environment/management.md#property-access) additionally permits unredacted `flow show` output. It is not a client flag and does not affect audit-log detail redaction. A missing flow produces an error.

## Examples {#examples}

### Check how an administration connection is routed {#check-how-an-administration-connection-is-routed}

1. Configure the two distinct flows in [the management guide](../../../guides/management.md).
2. Inspect the administration flow:

    ```shell
    bifroest @bifroest-admin flow show administration --format=yaml
    ```

    The output identifies the management environment and selected administration audit log. Redacted values do not mean that the corresponding setting is absent.

## Availability {#availability}

{{% cli-availability remote=true direct_ssh=true %}}

The selected local configuration or remote service must contain the named flow.
