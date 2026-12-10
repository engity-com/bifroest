---
description: Verify and replay captured Bifröst session output in the terminal.
title: play
heading_title: bifroest recording play
heading_id: bifroest-recording-play
linkTitle: play
---

Verifies a Recording and replays its captured terminal output at the selected speed.

```shell
bifroest recording play --with-sensitive default RECORDING_UUID
```

## Syntax {#syntax}

{{% cli-syntax command="recording play" arguments="[flags] <auditlogName> <recording-uuid>" %}}

{{% cli-syntax command="recording play" arguments="[flags] --expectedProducerId ID <file>" %}}

{{% cli-syntax command="recording play" arguments="[flags] <auditlogName> <recording-uuid>" remote=true %}}

## Arguments {#arguments}

### `auditlogName` { #argument-auditlogName }

Configured auditlog name for repository selection. Used together with `recording-uuid`, locally or through `@target`.

### `recording-uuid` { #argument-recording-uuid }

Recording UUID returned by [`recording ls`](ls.md) for the selected auditlog.

### `file` { #argument-file }

One local `.bcast`, `.becast` or signed `.cast` file, as an alternative to repository selection. File inputs cannot be combined with `@target`.

## Flags { #recording-play-flags }

Includes [all general flags](../index.md#general-flags).

{{% flag name="configuration" typeJSON="{\"title\":\"File Path\",\"ref\":\"../../data-type.md#file-path\"}" idPrefix="recording-play-" heading="3" aliases="c" %}}
Local repository configuration; defaults to the [platform path](../usage.md#configuration). Cannot be combined with a file input, `@target` or direct SSH.

{{% flag name="with-sensitive" typeJSON="{\"title\":\"bool\"}" idPrefix="recording-play-" heading="3" defaultJSON="false" %}}
Required before reading any Recording content. Playback is complete and never redacted.

{{% flag name="expectedProducerId" typeJSON="{\"title\":\"string\"}" idPrefix="recording-play-" heading="3" %}}
Independently trusted 64-hex producer ID for copied or downloaded evidence. The client can use `X-ExpectedProducerId`. Configured local selection uses its signing identity instead; direct SSH does not accept this flag.

{{% flag name="decryptionIdentityFile" typeJSON="{\"title\":\"File Path\",\"ref\":\"../../data-type.md#file-path\"}" idPrefix="recording-play-" heading="3" %}}
Matching local private key for `.becast`; repeatable. The client can use `X-RecordingPrivateKey`. Keys stay on the CLI machine. Unavailable over direct SSH.

{{% flag name="allowUntrusted" typeJSON="{\"title\":\"bool\"}" idPrefix="recording-play-" heading="3" defaultJSON="false" %}}
Explicitly accept only cryptographic self-consistency for copied or downloaded content. Cannot be combined with an expected producer ID or configured local repository selection. See [producer trust](../verification.md#trust-a-producer).

{{% flag name="speed" typeJSON="{\"title\":\"float\"}" idPrefix="recording-play-" heading="3" defaultJSON="1" %}}
Playback-speed multiplier, greater than zero and at most `100`. `2` plays twice as fast. Available in all supported execution modes.

## Output {#output}

Replayed terminal content on stdout. The input is verified before playback begins. It is not an asciicast file; [`recording export`](export.md) writes that representation. `play` does not accept `--format`, `--output` or `--force`.

Remote playback requires `recordings.download`. The integrated client verifies the downloaded original against the trusted producer and requested Recording ID before reading its content. Cancellation or an output failure stops playback with an error. See [protected destinations](../verification.md#protected-destinations).

## Examples {#examples}

### Replay a session recorded on the host {#replay-a-session-recorded-on-the-host}

1. Enable Recording and generate a session as described in [the recording guide](../../../guides/recording.md).
2. Find its ID:

    ```shell
    bifroest recording ls default
    ```

3. Replay the selected Recording at twice the original speed:

    ```shell
    bifroest recording play --with-sensitive --speed=2 default RECORDING_UUID
    ```

### Replay encrypted evidence on a workstation {#replay-encrypted-evidence-on-a-workstation}

Follow [the encrypted-evidence guide](../../../guides/evidence.md) to configure the server's public recipient key, independent producer trust and local private key. Then run:

```shell
bifroest @bifroest-admin recording play --with-sensitive evidence RECORDING_UUID
```

## Availability {#availability}

{{% cli-availability remote=true direct_ssh=true %}}

Local invocation supports configured repositories and copied files. Direct SSH can play clear Recordings with `--with-sensitive` and the management flow's artifact-transfer permission. For encrypted content, the integrated client downloads and decrypts the original on the workstation.
