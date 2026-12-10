---
description: Show redacted configuration settings for one Bifröst audit log.
title: show
heading_title: bifroest audit show
heading_id: bifroest-audit-show
linkTitle: show
---

Shows the settings of one named audit log without exporting its events.

```shell
bifroest audit show default
```

## Syntax {#syntax}

{{% cli-syntax command="audit show" arguments="[flags] <name>" %}}

{{% cli-syntax command="audit show" arguments="[flags] <name>" remote=true %}}

## Arguments {#arguments}

### `name` { #argument-name }

`name` is the required configured auditlog name, as returned by [`audit ls`](ls.md).

## Flags { #audit-show-flags }

Includes [all general flags](../index.md#general-flags).

{{% flag name="configuration" typeJSON="{\"title\":\"File Path\",\"ref\":\"../../data-type.md#file-path\"}" idPrefix="audit-show-" heading="3" aliases="c" %}}
Local configuration file; defaults to the [platform path](../usage.md#configuration). Unavailable with `@target` or direct SSH.

{{% flag name="format" typeJSON="{\"title\":\"string\"}" idPrefix="audit-show-" heading="3" defaultJSON="\"table\"" %}}
Result format: `table`, `json`, `yaml` or `cbor`.

## Output {#output}

Redacted settings, including the auditlog name, journal and Recording configuration and delivery targets. Declared target names and types remain visible; arbitrary strings such as paths, endpoints, credentials and templates are redacted. Audit-log settings remain redacted even when the management flow grants `flows.credentials` for `flow show`. Remote inspection requires `auditlogs.read`.

## Examples {#examples}

### Check the selected Recording and delivery policy {#check-the-selected-recording-and-delivery-policy}

1. Enable and configure [session recording](../../auditlog/recording.md#examples) on a named audit log.
2. Inspect that entry:

    ```shell
    bifroest audit show default --format=yaml
    ```

    Use the original configuration reference for the meaning of individual properties; redacted values cannot be recovered from this view.

## Availability {#availability}

{{% cli-availability remote=true direct_ssh=true %}}

Artifact-transfer permission is not required.
