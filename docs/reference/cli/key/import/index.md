---
description: Validate and import public SSH trust material into local trust files.
title: bifroest key import
heading_title: bifroest key import
heading_id: bifroest-key-import
linkTitle: import
---

Validate public SSH trust material and merge it into the selected trust file. An expected fingerprint can verify that the material matches a key obtained through an independent trusted channel.

## Commands {#commands}

| Command | Purpose |
| --- | --- |
| [`ca`](ca.md) | Import SSH certificate-authority public keys. |
| [`host`](host.md) | Import OpenSSH host trust entries from a file, stdin or a server. |

The command pages document accepted inputs, destinations and fingerprint checks. A failed validation leaves the destination unchanged.

Imports are local bootstrap commands. Select the destination with `--trustedCAsFile` or `--knownHostsFile` on the CLI machine.

## Examples {#examples}

Follow [Bifröst delegation](../../../authorization/bifroest.md) for a complete trust exchange, or the [SSH-environment example](../../../environment/ssh.md#openssh-certificate-authentication) to provision target trust.
