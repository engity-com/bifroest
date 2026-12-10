---
description: Import trusted SSH certificate authorities.
title: ca
heading_title: bifroest key import ca
heading_id: bifroest-key-import-ca
linkTitle: ca
---

Validates and merges plain OpenSSH certificate-authority public keys into a local trust file. Certificates, private keys, and authorized-key options are rejected. A fingerprint mismatch leaves the destination unchanged.

## Syntax {#syntax}

{{% cli-syntax command="key import ca" %}}

## Arguments {#arguments}

None.

## Flags { #key-import-ca-flags }

Includes [all general flags](../../index.md#general-flags).

{{% flag name="trustedCAsFile" typeJSON="{\"title\":\"File Path\",\"ref\":\"../../../data-type.md#file-path\"}" idPrefix="key-import-ca-" heading="3" required=true %}}
Public-key file containing the trusted SSH certificate authorities to update.

{{% flag name="input" typeJSON="{\"title\":\"File Path\",\"ref\":\"../../../data-type.md#file-path\"}" idPrefix="key-import-ca-" heading="3" defaultJSON="\"-\"" %}}
File containing the public CA keys. `-` reads from stdin. Input is limited to 4 MiB.

{{% flag name="expectedFingerprint" typeJSON="{\"title\":\"string\"}" idPrefix="key-import-ca-" heading="3" %}}
Expected OpenSSH SHA256 fingerprint of every imported CA, or `unknown`. Omission implies `unknown`.

## Output {#output}

A CA trust file containing the successfully imported public keys. Input validation or fingerprint failure leaves the destination unchanged; no private key is imported.

## Examples {#examples}

### Import a separately provisioned CA {#import-a-separately-provisioned-ca}

1. Obtain the CA public key and its SHA256 fingerprint through a trusted channel, as in [the delegation example](../../../authorization/bifroest.md).
2. Import it, replacing `CA_FINGERPRINT` with that value:

    ```shell
    bifroest key import ca \
      --trustedCAsFile /etc/engity/bifroest/trusted-cas.pub \
      --input /srv/ssh-trust/bifroest-ca.pub \
      --expectedFingerprint CA_FINGERPRINT
    ```

    The service user needs write access to the destination's parent directory.

## Availability {#availability}

{{% cli-availability %}}
