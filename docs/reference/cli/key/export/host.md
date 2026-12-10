---
description: Export Bifröst host keys as known_hosts entries.
title: host
heading_title: bifroest key export host
heading_id: bifroest-key-export-host
linkTitle: host
---

Exports `known_hosts` entries for the supplied address. Locally, `--identityFile` selects a key to load or create; otherwise the configured host keys are loaded or created. With `@target` or direct SSH, the running server's active host keys are exported without creating or changing any key.

## Syntax {#syntax}

{{% cli-syntax command="key export host" %}}

{{% cli-syntax command="key export host" arguments="[flags]" remote=true %}}

`--address` labels the exported entries; it does not connect to that address. A remote invocation connects only to the management target.

## Arguments {#arguments}

None.

## Flags { #key-export-host-flags }

Includes [all general flags](../../index.md#general-flags).

{{% flag name="configuration" typeJSON="{\"title\":\"File Path\",\"ref\":\"../../../data-type.md#file-path\"}" idPrefix="key-export-host-" heading="3" aliases="c" %}}
Local configuration to load when `identityFile` is absent. Defaults to the [platform path](../../usage.md#configuration). Not accepted with `@target` or direct SSH.

{{% flag name="identityFile" typeJSON="{\"title\":\"File Path\",\"ref\":\"../../../data-type.md#file-path\"}" idPrefix="key-export-host-" heading="3" %}}
Specific local host private-key file to load or create. This cannot be combined with `configuration` and is not accepted with `@target` or direct SSH.

{{% flag name="address" typeJSON="{\"title\":\"string\"}" idPrefix="key-export-host-" heading="3" required=true %}}
Host represented by the generated entries. Port `22` can be omitted; non-default IPv6 ports use `[address]:port`.

{{% flag name="output" typeJSON="{\"title\":\"File Path\",\"ref\":\"../../../data-type.md#file-path\"}" idPrefix="key-export-host-" heading="3" defaultJSON="\"-\"" %}}
Output file on the CLI machine. `-` writes to stdout. Direct SSH always writes to stdout and does not accept `output` or `force`.

{{% flag name="force" typeJSON="{\"title\":\"bool\"}" idPrefix="key-export-host-" heading="3" defaultJSON="false" %}}
Replaces an existing output file.

## Output {#output}

OpenSSH `known_hosts` entries on stdout or in the requested file. Remote export returns the keys already used by the running Bifröst server; it is not a host-key discovery or unknown-key acceptance command.

## Examples {#examples}

### Provision trusted host keys for a management workstation {#provision-trusted-host-keys-for-a-management-workstation}

1. On the Bifröst host, use its actual configuration and address:

    ```shell
    bifroest key export host \
      --address bifroest.example.org \
      --output /srv/ssh-trust/bifroest-known-hosts
    ```

2. Transfer the public entries over an independently trusted channel and import them on the workstation with [`key import host`](../import/host.md).

    The [management guide](../../../../guides/management.md) uses these entries for SSH host-key checking. See [Bifröst delegation](../../../authorization/bifroest.md) for a complete host-key bootstrap sequence.

### Export active host keys over an already trusted connection {#export-active-host-keys-over-an-already-trusted-connection}

1. Provision management SSH trust and configure the workstation alias as in [the management guide](../../../../guides/management.md).
2. Export the server's active public keys:

    ```shell {title="Administrator workstation"}
    bifroest @bifroest-admin key export host \
      --address bifroest.example.org \
      --output bifroest-known-hosts
    ```

    The initial management connection still needs a trusted `known_hosts` entry. This command cannot bootstrap its own unknown host key. Direct SSH supports `ssh management@bifroest.example.org 'key export host --address=bifroest.example.org'`.

## Availability {#availability}

{{% cli-availability remote=true direct_ssh=true %}}
