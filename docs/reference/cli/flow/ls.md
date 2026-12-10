---
description: List configured Bifröst flows locally or through a management connection.
title: ls
heading_title: bifroest flow ls
heading_id: bifroest-flow-ls
linkTitle: ls
---

Lists configured flows in ascending name order.

```shell
bifroest flow ls
```

## Syntax {#syntax}

{{% cli-syntax command="flow ls" %}}

{{% cli-syntax command="flow ls" remote=true %}}

## Arguments {#arguments}

None.

## Flags { #flow-ls-flags }

Includes [all general flags](../index.md#general-flags).

{{% flag name="configuration" typeJSON="{\"title\":\"File Path\",\"ref\":\"../../data-type.md#file-path\"}" idPrefix="flow-ls-" heading="3" aliases="c" %}}
Local configuration file; defaults to the [platform path](../usage.md#configuration). Unavailable with `@target` or direct SSH.

{{% flag name="format" typeJSON="{\"title\":\"string\"}" idPrefix="flow-ls-" heading="3" defaultJSON="\"table\"" %}}
Result format: `table`, `json`, `yaml` or `cbor`.

## Output {#output}

One row per flow, with its name, selected auditlog, authorization type and environment type. This is a configuration listing, not a count of active sessions.

## Examples {#examples}

### Inspect the configured flows remotely {#inspect-the-configured-flows-remotely}

1. Use the server configuration and SSH alias from [the management guide](../../../guides/management.md).
2. List the `administration` and `local` flows:

    ```shell
    bifroest @bifroest-admin flow ls --format=json
    ```

3. Select a returned name with [`flow show`](show.md).

## Availability {#availability}

{{% cli-availability remote=true direct_ssh=true %}}

Local use reads a configuration file; remote use reads the service's loaded configuration and requires `access.flows.read`. See [Invocation and data sources](../usage.md).
