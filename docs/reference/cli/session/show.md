---
description: Show metadata for one Bifröst session UUID.
title: show
heading_title: bifroest session show
heading_id: bifroest-session-show
linkTitle: show
---

Shows one session's metadata without applying the list command's default active-state filter.

```shell
bifroest session show SESSION_UUID
```

## Syntax {#syntax}

{{% cli-syntax command="session show" arguments="[flags] <id>" %}}

{{% cli-syntax command="session show" arguments="[flags] <id>" remote=true %}}

## Arguments {#arguments}

### `id` { #argument-id }

`id` is the required session UUID returned by [`session ls`](ls.md). A session ID is distinct from an SSH connection ID or Recording ID.

## Flags { #session-show-flags }

Includes [all general flags](../index.md#general-flags).

{{% flag name="configuration" typeJSON="{\"title\":\"File Path\",\"ref\":\"../../data-type.md#file-path\"}" idPrefix="session-show-" heading="3" aliases="c" %}}
Local configuration file; defaults to the [platform path](../usage.md#configuration). Unavailable with `@target` or direct SSH.

{{% flag name="format" typeJSON="{\"title\":\"string\"}" idPrefix="session-show-" heading="3" defaultJSON="\"table\"" %}}
Result format: `table`, `json`, `yaml` or `cbor`.

## Output {#output}

Session ID, flow, lifecycle state, requesting user, remote endpoint and creation time, plus last-access and validity timestamps where available. A missing session or an ID found in multiple flows produces an error.

## Examples {#examples}

### Inspect a session found in a listing {#inspect-a-session-found-in-a-listing}

1. Find the session:

    ```shell
    bifroest @bifroest-admin session ls --flow=local --state=all
    ```

2. Replace `SESSION_UUID` with a returned ID:

    ```shell
    bifroest @bifroest-admin session show SESSION_UUID --format=yaml
    ```

    A session may disappear between the two calls if it is removed by normal cleanup.

## Availability {#availability}

{{% cli-availability remote=true direct_ssh=true %}}

Local inspection supports filesystem session storage; management queries the running repository and requires `access.sessions.read`.
