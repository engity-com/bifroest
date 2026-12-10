---
description: Configure fail-closed SSH session recording, storage, delivery, and retention.
title: Session recording
heading_title: Session recording
heading_id: session-recording
linkTitle: Session recording
---

Session recording is disabled by default. Configure it under a selected [audit log](index.md) to capture one signed [asciicast v3](https://docs.asciinema.org/manual/asciicast/v3/) for each SSH or browser shell or exec task, alongside the audit journal.

## Properties {#properties}

{{% property name="enabled" typeJSON="{\"title\":\"bool\"}" defaultJSON="false" %}}
Enables session recording for flows that select this audit log. The journal is already active for a selected logger; this flag adds the Recording repository and signed output artifacts.

{{% property name="directory" typeJSON="{\"title\":\"File Path\",\"ref\":\"../data-type.md#file-path\"}" defaultJSON="\"<os specific>\"" %}}
Local recording repository. Keep it on an access-controlled filesystem, separate from session storage, audit journals and key files. Bifröst manages it exclusively; do not modify it or rotate its files externally.

The default depends on the operating system:

* Linux: `/var/lib/engity/bifroest/recordings`
* macOS: `/Library/Application Support/Engity/Bifroest/recordings`
* Windows: `C:\ProgramData\Engity\Bifroest\recordings`

The local filesystem is trusted; repository signatures do not protect against an operator or attacker who can alter managed paths concurrently.

{{% property name="compression" typeJSON="{\"title\":\"Compression\",\"ref\":\"#compression\"}" %}}
Compression profile for recorded event chunks.

{{% property name="chunkSizeBytes" typeJSON="{\"title\":\"uint64\"}" defaultJSON="262144" %}}
Target chunk size before compression, from `1` to `1048577` bytes. An indivisible event group can exceed this target.

{{% property name="flushInterval" typeJSON="{\"title\":\"Duration\",\"ref\":\"../data-type.md#duration\"}" defaultJSON="\"2s\"" %}}
Maximum time between checkpoints while content is pending; must be positive.

{{% property name="flushSizeBytes" typeJSON="{\"title\":\"uint64\"}" defaultJSON="1048576" %}}
Pending output threshold for a checkpoint; must be positive.

{{% property name="maximumSpoolBytes" typeJSON="{\"title\":\"uint64\"}" defaultJSON="107374182400" %}}
Maximum local spool, including active and sealed recordings, receipts, and recovery work (default 100 GiB). Must be at least `chunkSizeBytes` and `flushSizeBytes`. If the spool is full, recording fails closed; startup never deletes evidence just to fit the limit.

{{% property name="retainFor" typeJSON="{\"title\":\"Duration\",\"ref\":\"../data-type.md#duration\"}" defaultJSON="\"720h\"" %}}
How long an eligible sealed recording remains locally (default 30 days). `0s` stops new automatic deletions but not one already begun. See [retention](#remote-delivery-and-retention).

{{% property name="notice" typeJSON="{\"title\":\"String\",\"ref\":\"../templating/index.md#string\"}" defaultJSON="\"\"" %}}
Optional notice before an interactive PTY shell. It can use `{{.recording.id}}` and `{{.recording.startedAt}}`; Bifröst adds no newline. The notice becomes recorded output and does not appear for exec or non-PTY tasks. Do not rely on it as the only notice where policy requires one for those tasks.

{{% property name="targets" typeJSON="{\"title\":\"Array\",\"args\":[{\"title\":\"Remote target\",\"ref\":\"remote-targets/index.md\"}]}" defaultJSON="\"inherit\"" %}}
Selects remote destinations for sealed recordings:

* `inherit` uses every target configured in the parent audit log.
* `false` disables remote recording delivery while leaving audit-log target delivery unchanged.
* A nonempty list defines independent recording targets using the same [S3, SFTP, and WebDAV schemas](remote-targets/index.md) as the audit log.

Every selected target is required. Settle outstanding delivery before changing destinations or disabling Recording; otherwise pending artifacts remain in the local spool. See [remote target behavior](remote-targets/index.md#delivery-behavior).

## Compression {#compression}

{{% property name="level" typeJSON="{\"title\":\"string\"}" idPrefix="compression-" heading="3" defaultJSON="\"default\"" %}}
Compression profile for chunked Zstandard encoding. `default` is currently the only supported value.

## Captured data and privacy {#captured-data-and-privacy}

* PTY tasks capture terminal output and resize events; non-PTY tasks capture stdout and stderr. SFTP and forwarding payloads are not recorded. A forced command is recorded as an exec task.
* Raw keyboard input is not captured. **Echoed commands and secrets printed by programs can still appear in the output.** Treat recordings and exported Casts as sensitive; encrypted containers also expose public metadata.
* Recording is terminal playback, not a byte-for-byte SSH capture. With the default `failurePolicy: strict`, a local recording failure aborts the affected task. With `bestEffort`, Bifröst disables the audit log and recording until restart. See [failure policy](index.md#property-failurePolicy).

## Formats and keys {#formats-and-keys}

Recording inherits its signing identity and optional age recipient from the parent audit log. These keys may be shared across audit logs; each Recording repository must still have its own directory. See the [audit-log key configuration](index.md#property-identityFile).

* Without `encryptionPublicKey` or `encryptionPublicKeyFile`, Bifröst stores signed, compressed native `.bcast` artifacts.
* With an encryption recipient, Bifröst stores signed CBOR `.becast` artifacts whose compressed event groups are independently encrypted with age.

Encrypted inspection or verification without the private age key checks only the signed outer envelope, **not** decrypted content or claimed status. [`recording verify`](../cli/recording/verify.md) with a matching key checks the full content without exporting a Cast; `--require-full` fails rather than accepting outer-only verification. Full export also verifies the content. Even encrypted artifacts expose metadata such as recording ID and timing; protect them. See the [native format](../../formats/recording.md) and [test vectors](../../formats/recording-vectors.md) for wire details.

Switching between `.bcast` and `.becast` requires a new empty Recording directory. Changing the audit recipient also requires a new empty audit-log directory. Older recording-only repositories cannot switch to audited recording in place: use a new empty Recording directory. Preserve old evidence and decryption keys. If the signing key is lost, Bifröst refuses to regenerate it over existing history.

## Storage and recovery {#storage-and-recovery}

* `active/` holds in-progress recordings; `sealed/` holds immutable `.bcast` or `.becast` files. Startup seals interrupted recordings as `incomplete`. Integrity failures in accepted evidence fail closed; there is no manual repair command.
* `quarantine/` and `.bifroest-work/` hold rejected and in-progress recovery work. Do not manually move these files into `sealed/`.
* `.delivery/` holds signed receipts. Its `receipt.lifecycle` outbox holds signed, **unencrypted** flow names, correlation IDs and digests until the event is recorded. Protect the entire repository and its backups with filesystem permissions/ACLs; signatures protect integrity, not confidentiality.

Recovery replays pending terminal audit events at least once; a crash after commit can produce an identical duplicate. See [recording lifecycle events](events.md#sessionrecordingincomplete).

## Remote delivery and retention {#remote-delivery-and-retention}

Signed receipts bind sealed bytes to selected remote targets. Delivery retries asynchronously; changing a target cannot redirect an outstanding artifact. See [remote delivery](remote-targets/index.md#delivery-behavior).

With targets, `retainFor` begins after the last durable acknowledgement and requires success-audit markers. Without targets, it begins at sealing. Bifröst deletes only local recordings, not remote copies; set remote retention separately. `retainFor: 0s` stops new automatic deletions.

## Export and playback {#export-and-playback}

* [`recording ls`](../cli/recording/ls.md) and [`recording show`](../cli/recording/show.md) read verified metadata from a configured repository locally or through the SSH management flow. Lists use bounded pages and stream verified entries by default.
* [`recording export`](../cli/recording/export.md) verifies the signature and content before writing a full, **never redacted** Cast; `--with-sensitive` is required. Protect `session.cast` and open it with an [asciicast v3 player](https://docs.asciinema.org/manual/asciicast/v3/).
* [`recording play`](../cli/recording/play.md) verifies and replays captured terminal output directly, with `--with-sensitive` and optional `--speed`.
* [`recording verify`](../cli/recording/verify.md) checks a locally selected UUID against the configured signing identity, or an offline or downloaded original against an independently trusted producer ID, without outputting Cast content. It reports whether verification was outer or full.
* The [management client](../cli/management.md) downloads signed originals for client-side verification, export and playback when the authorized flow grants `recordings.download`. Remote delivery targets store sealed originals, not plaintext Casts. For offline metadata without export, use [`recording inspect`](../cli/recording/inspect.md); see the [native format](../../formats/recording.md) for verification details.

## Examples {#examples}

### Clear recording {#clear-recording}

1. Add recording to the explicitly defined `default` logger. Flows use it unless they select another audit log:

    ```yaml {title="/etc/engity/bifroest/configuration.yaml"}
    auditlogs:
      default:
        recording:
          enabled: true
    ```

2. Start Bifröst and use a shell or exec task. After it ends, find `<recording-uuid>.bcast` under `recording.directory/sealed/`. An optional [recording notice](#property-notice) shows the ID **only for interactive PTY shells**. The logger also writes [audit events](events.md#sessionrecordingstarted) correlating the Recording with its session.

3. On the **running** Bifröst host, export the already sealed `.bcast` to a file **outside** the repository. The local signing identity is used automatically; no configuration path or producer ID needs to be repeated:

    ```shell
    bifroest recording export \
      --with-sensitive \
      --output session.cast \
      default <recording-uuid>
    ```

    To verify it without a Cast export, run `bifroest recording verify default <recording-uuid>`.

### Encrypted recording {#encrypted-recording}

1. For **new, empty** audit and Recording directories, configure an [offline age recipient](index.md#encrypted-audit-events) on the parent entry. Bifröst then writes `.becast` instead of `.bcast` and an encrypted `.beaudit` journal:

    ```yaml {title="/etc/engity/bifroest/configuration.yaml"}
    auditlogs:
      default:
        encryptionPublicKeyFile: /etc/engity/bifroest/audit-recipient.pub
        recording:
          enabled: true
    ```

2. On the Bifröst host, get the signing producer ID from the **local signing key** and transfer it independently to the offline workstation. Copy the already sealed `.becast` there **without stopping Bifröst**; do not copy the signing private key:

    ```shell
    bifroest audit producer-id default
    # Independently retain this 64-hex ID; do not take it from the .becast file.
    ```

3. On the offline workstation, decrypt and export the copied artifact. **The recipient's private key stays offline:**

    ```shell
    bifroest recording export \
      --expectedProducerId "<trusted-64-hex-producer-id>" \
      --decryptionIdentityFile /srv/audit-keys/recipient-key \
      --with-sensitive \
      --output session.cast \
      session.becast
    ```

    To verify the encrypted original without creating a Cast, run `bifroest recording verify --expectedProducerId "<trusted-64-hex-producer-id>" --decryptionIdentityFile /srv/audit-keys/recipient-key --require-full session.becast`. Without the private key, verification is outer-only unless `--require-full` makes it fail.
