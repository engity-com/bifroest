---
description: Show verified repository metadata for one sealed Bifröst Recording.
title: show
heading_title: bifroest recording show
heading_id: bifroest-recording-show
linkTitle: show
---

Shows verified metadata for one sealed Recording selected by auditlog name and UUID.

```shell
bifroest recording show default RECORDING_UUID
```

## Syntax {#syntax}

{{% cli-syntax command="recording show" arguments="[flags] <auditlogName> <id>" %}}

{{% cli-syntax command="recording show" arguments="[flags] <auditlogName> <id>" remote=true %}}

## Arguments {#arguments}

### `auditlogName` { #argument-auditlogName }

Required configured auditlog name with Recording enabled.

### `id` { #argument-id }

Required Recording UUID, as returned by [`recording ls`](ls.md).

## Flags { #recording-show-flags }

Includes [all general flags](../index.md#general-flags).

{{% flag name="configuration" typeJSON="{\"title\":\"File Path\",\"ref\":\"../../data-type.md#file-path\"}" idPrefix="recording-show-" heading="3" aliases="c" %}}
Local configuration file; defaults to the [platform path](../usage.md#configuration). Unavailable with `@target` or direct SSH.

{{% flag name="format" typeJSON="{\"title\":\"string\"}" idPrefix="recording-show-" heading="3" defaultJSON="\"table\"" %}}
Result format: `table`, `json`, `yaml` or `cbor`.

## Output {#output}

Details include Recording ID, auditlog, producer ID, format, status, timestamps, encryption state, verification scope, container size and chunk count. Encrypted Recordings expose signed outer metadata; status and other outer-seal claims do not replace full inner-Cast verification. This command does not accept a decryption identity; use [`recording verify`](verify.md) for full verification.

A missing artifact, invalid signature or ID mismatch produces an error instead of metadata.

## Examples {#examples}

### Inspect a Recording found remotely {#inspect-a-recording-found-remotely}

1. List a repository through the [configured management alias](../../../guides/management.md):

    ```shell
    bifroest @bifroest-admin recording ls workload
    ```

2. Replace `RECORDING_UUID` with a returned ID:

    ```shell
    bifroest @bifroest-admin recording show workload RECORDING_UUID --format=yaml
    ```

    This reads metadata without downloading the Recording to the workstation.

## Availability {#availability}

{{% cli-availability remote=true direct_ssh=true %}}

Remote metadata access requires `access.recordings.read`, but no download permission. For a copied file, use [`recording inspect`](inspect.md).
