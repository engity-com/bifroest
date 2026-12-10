---
description: List configured audit logs and their journal, Recording and encryption
  settings.
title: ls
heading_title: bifroest audit ls
heading_id: bifroest-audit-ls
linkTitle: ls
---

Lists the named entries in the selected configuration's `auditlogs` map.

```shell
bifroest audit ls
```

## Syntax {#syntax}

{{% cli-syntax command="audit ls" %}}

{{% cli-syntax command="audit ls" remote=true %}}

## Arguments {#arguments}

None.

## Flags { #audit-ls-flags }

Includes [all general flags](../index.md#general-flags).

{{% flag name="configuration" typeJSON="{\"title\":\"File Path\",\"ref\":\"../../data-type.md#file-path\"}" idPrefix="audit-ls-" heading="3" aliases="c" %}}
Local configuration file; defaults to the [platform path](../usage.md#configuration). Unavailable with `@target` or direct SSH.

{{% flag name="format" typeJSON="{\"title\":\"string\"}" idPrefix="audit-ls-" heading="3" defaultJSON="\"table\"" %}}
Result format: `table`, `json`, `yaml` or `cbor`.

## Output {#output}

One row per auditlog name, ordered by name, indicating whether the audit journal, session recording and encryption are configured. This describes settings, not journal verification or delivery health. Use [`audit verify`](verify.md) to verify a journal.

## Examples {#examples}

### Inspect separate workload and administration logs {#inspect-separate-workload-and-administration-logs}

1. Configure the two named entries in [the management guide](../../../guides/management.md).
2. Read their settings summary:

    ```shell
    bifroest @bifroest-admin audit ls --format=json
    ```

3. Select `workload` or `administration` with [`audit show`](show.md).

## Availability {#availability}

{{% cli-availability remote=true direct_ssh=true %}}

Remote queries require `access.auditlogs.read`, but no download permission.
