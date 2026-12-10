---
description: List and filter Bifröst session metadata.
title: ls
heading_title: bifroest session ls
heading_id: bifroest-session-ls
linkTitle: ls
---

Lists authorized, non-expired sessions by default.

```shell
bifroest session ls
```

## Syntax {#syntax}

{{% cli-syntax command="session ls" %}}

{{% cli-syntax command="session ls" remote=true %}}

## Arguments {#arguments}

None.

## Flags { #session-ls-flags }

Includes [all general flags](../index.md#general-flags).

{{% flag name="configuration" typeJSON="{\"title\":\"File Path\",\"ref\":\"../../data-type.md#file-path\"}" idPrefix="session-ls-" heading="3" aliases="c" %}}
Local configuration file; defaults to the [platform path](../usage.md#configuration). Unavailable with `@target` or direct SSH.

{{% flag name="format" typeJSON="{\"title\":\"string\"}" idPrefix="session-ls-" heading="3" defaultJSON="\"table\"" %}}
Result format: `table`, `json`, `yaml` or `cbor`.

{{% flag name="flow" typeJSON="{\"title\":\"string\"}" idPrefix="session-ls-" heading="3" %}}
Select sessions whose flow name matches exactly.

{{% flag name="user" typeJSON="{\"title\":\"string\"}" idPrefix="session-ls-" heading="3" %}}
Select sessions whose requesting user matches exactly.

{{% flag name="state" typeJSON="{\"title\":\"string\"}" idPrefix="session-ls-" heading="3" defaultJSON="\"active\"" %}}
`active` selects `authorized` sessions whose validity has not expired. `new`, `authorized` and `disposed` match that lifecycle state directly; `authorized` can therefore include expired sessions. `all` disables state filtering. Retained state depends on the repository's lifecycle and cleanup.

## Output {#output}

Rows contain session ID, flow, state, requesting user and creation time, ordered by creation time and then ID. Structured results additionally contain available remote, last-access and validity metadata. Repository inspection can report unreadable entries on stderr.

## Examples {#examples}

### Find a user's sessions in one flow {#find-a-users-sessions-in-one-flow}

1. Configure and use the `local` flow from [the management guide](../../../guides/management.md).
2. From the administrator's workstation, query that flow:

    ```shell
    bifroest @bifroest-admin session ls --flow=local --user=alice --state=all --format=json
    ```

    Replace `alice` with the requesting SSH username. `--flow=local` excludes the separate administration session.
3. Use a returned ID with [`session show`](show.md).

## Availability {#availability}

{{% cli-availability remote=true direct_ssh=true %}}

Local inspection supports filesystem session storage; management queries the running repository and requires `access.sessions.read`.
