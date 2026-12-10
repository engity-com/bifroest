---
description: Export the SSH certificate authority of a Bifröst flow.
title: ca
heading_title: bifroest key export ca
heading_id: bifroest-key-export-ca
linkTitle: ca
---

Exports the public SSH certificate authority of the selected flow. Locally, Bifröst loads the selected configuration and creates a missing private CA. With `@target` or direct SSH, it exports the running flow's existing CA without creating or changing a key. No `.pub` companion file is created on the server.

## Syntax {#syntax}

{{% cli-syntax command="key export ca" arguments="[flags] <flowName>" %}}

{{% cli-syntax command="key export ca" arguments="[flags] <flowName>" remote=true %}}

## Arguments {#arguments}

### `flowName` { #argument-flowName }

`flowName` is the name of an SSH-environment flow with certificate authentication enabled.

## Flags { #key-export-ca-flags }

Includes [all general flags](../../index.md#general-flags).

{{% flag name="configuration" typeJSON="{\"title\":\"File Path\",\"ref\":\"../../../data-type.md#file-path\"}" idPrefix="key-export-ca-" heading="3" aliases="c" %}}
Local configuration to load; defaults to the [platform path](../../usage.md#configuration). Not accepted with `@target` or direct SSH.

{{% flag name="output" typeJSON="{\"title\":\"File Path\",\"ref\":\"../../../data-type.md#file-path\"}" idPrefix="key-export-ca-" heading="3" defaultJSON="\"-\"" %}}
Output file on the CLI machine. `-` writes exactly one LF-terminated OpenSSH public-key line to stdout. Direct SSH always writes to stdout and does not accept `output` or `force`.

{{% flag name="force" typeJSON="{\"title\":\"bool\"}" idPrefix="key-export-ca-" heading="3" defaultJSON="false" %}}
Replaces an existing output file.

## Output {#output}

One OpenSSH CA public-key line, on stdout or in the requested file. Only a local bootstrap invocation can generate a missing effective private CA.

## Examples {#examples}

### Export the CA of an SSH-environment flow {#export-the-ca-of-an-ssh-environment-flow}

1. Configure the certificate-authenticated `openssh` flow in [the SSH-environment example](../../../environment/ssh.md#openssh-certificate-authentication).
2. Export the effective public CA:

    ```shell
    bifroest key export ca openssh --output /srv/ssh-trust/bifroest-ca.pub
    ```

    Use the actual configured flow name and an existing output directory. Continue with the target's CA setup in that example, or the full [Bifröst delegation workflow](../../../authorization/bifroest.md).

### Export the running server's CA {#export-the-running-servers-ca}

1. Configure the `gateway` flow and management alias in [the public-key export guide](../../../../guides/keys.md).
2. Export its active CA to a file on the workstation:

    ```shell {title="Administrator workstation"}
    bifroest @bifroest-admin key export ca gateway --output gateway-ca.pub
    ```

    The management flow must grant `keys.read`. Direct SSH supports `ssh management@bifroest.example.org 'key export ca gateway'`.

## Availability {#availability}

{{% cli-availability remote=true direct_ssh=true %}}
