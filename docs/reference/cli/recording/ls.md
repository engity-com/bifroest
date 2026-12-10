---
description: Stream one bounded page of verified session Recording metadata.
title: ls
heading_title: bifroest recording ls
heading_id: bifroest-recording-ls
linkTitle: ls
---

Lists sealed Recordings in one audit log, streaming entries after verification.

```shell
bifroest recording ls default --limit=20
```

## Syntax {#syntax}

{{% cli-syntax command="recording ls" arguments="[flags] <auditlogName>" %}}

{{% cli-syntax command="recording ls" arguments="[flags] <auditlogName>" remote=true %}}

## Arguments {#arguments}

### `auditlogName` { #argument-auditlogName }

`auditlogName` is the required configured auditlog name. Its Recording repository must be enabled. Only sealed originals are listed; active sessions are listed with [`session ls`](../session/ls.md).

## Flags { #recording-ls-flags }

Includes [all general flags](../index.md#general-flags).

{{% flag name="configuration" typeJSON="{\"title\":\"File Path\",\"ref\":\"../../data-type.md#file-path\"}" idPrefix="recording-ls-" heading="3" aliases="c" %}}
Local configuration file; defaults to the [platform path](../usage.md#configuration). Unavailable with `@target` or direct SSH.

{{% flag name="format" typeJSON="{\"title\":\"string\"}" idPrefix="recording-ls-" heading="3" defaultJSON="\"table\"" %}}
Result format: `table`, `json`, `yaml` or `cbor`.

{{% flag name="limit" typeJSON="{\"title\":\"uint\"}" idPrefix="recording-ls-" heading="3" defaultJSON="100" %}}
Maximum entries in this page, from **1 through 1,000**. `0` is invalid, not an unlimited listing.

{{% flag name="after" typeJSON="{\"title\":\"Recording UUID\"}" idPrefix="recording-ls-" heading="3" %}}
Exclusive Recording-ID cursor. Use the last returned ID to request the next page.

## Output {#output}

The table shows ID, auditlog, signed status, start time and verification scope. Structured output contains the corresponding metadata entries. Clear Recordings receive full verification; encrypted Recordings receive outer verification without a decryption key. Outer metadata does not establish that the encrypted Cast can be decrypted and fully verified.

### Pagination {#pagination}

Entries are ordered by ascending Recording ID, independently of start time. Each returned entry is cryptographically verified.

The repository can change between pages. A newly created ID before the current cursor appears on a fresh listing; retention can remove an artifact during a request, causing an error and requiring a retry.

### Streaming {#streaming}

Streaming is the default, including when `--limit` is set. The limit controls the entry count. Entries appear as they are verified; JSON, YAML and CBOR form one result array or sequence when the command completes successfully.

A later verification, connection or output error aborts with nonzero status and leaves already emitted entries as partial output. JSON or CBOR may be unfinished. Check the command's exit status before treating a page as complete. See [Output and errors](../output.md#completion-and-errors).

## Examples {#examples}

### Find a Recording and continue a listing {#find-a-recording-and-continue-a-listing}

1. Generate a sealed Recording using [the recording guide](../../../guides/recording.md).
2. Read a page:

    ```shell
    bifroest recording ls default --limit=20 --format=json
    ```

3. Replace `LAST_RECORDING_UUID` with the last returned ID and continue:

    ```shell
    bifroest recording ls default --limit=20 --after=LAST_RECORDING_UUID --format=json
    ```

    Through management, prefix the same command with `@bifroest-admin`. Use a returned ID with [`recording show`](show.md) or [`recording play`](play.md).

## Availability {#availability}

{{% cli-availability remote=true direct_ssh=true %}}

Remote metadata queries require `access.recordings.read`, but no download permission or decryption key.
