---
description: Revoke a Bifröst session, disconnect its SSH connections and run configured
  cleanup.
title: dispose
heading_title: bifroest session dispose
heading_id: bifroest-session-dispose
linkTitle: dispose
---

Revokes the selected session, closes all associated SSH connections and runs the normal environment and authorization disposal. The disposed session cannot be reused. Its stored metadata, audit logs and Recordings remain subject to their existing retention rules.

This revokes the session, not the user's login credentials. A new authorized login can create a new session.

> [!WARNING] Disposal can remove resources
> Depending on the environment configuration, disposal can remove containers, Pods or managed accounts and their home directories. The command takes effect immediately, without a confirmation prompt. To close only current connections, use [`session disconnect`](disconnect.md).
>

## Syntax {#syntax}

{{% cli-syntax command="session dispose" arguments="[flags] <id>" remote=true %}}

## Arguments {#arguments}

### `id` { #argument-id }

Required session UUID from [`session ls`](ls.md), not an SSH connection or Recording ID. A missing session, an ID found in multiple flows, or the session executing this management command produces an error before disposal starts.

## Flags { #session-dispose-flags }

Includes [general flags](../index.md#general-flags) supported in the selected invocation mode. Local `--configuration` is not available.

{{% flag name="format" typeJSON="{\"title\":\"string\"}" idPrefix="session-dispose-" heading="3" defaultJSON="\"table\"" %}}
Result format: `table`, `json`, `yaml` or `cbor`. A successful result contains `id`, `flow` and `action: dispose`.

## Examples {#examples}

```shell
bifroest @bifroest-admin session dispose SESSION_UUID
ssh management@bifroest.example.org 'session dispose SESSION_UUID --format=json'
```

Requires `access.sessions.dispose` in the management flow. It permits disposal across flows without granting `sessions.read`. The action is audited in the management flow and target flow according to their audit configuration.

Cleanup failure returns an error, not a success result. Connections are already closed and new connections to this session are rejected by the running service. Resource cleanup starts only after the disposed state has been persisted. Retry the command to finish incomplete cleanup; if persisting the session state itself failed, retry before restarting the service. Repeating disposal of a retained, already disposed session is safe.

## Availability {#availability}

{{% cli-availability local=false remote=true direct_ssh=true %}}
