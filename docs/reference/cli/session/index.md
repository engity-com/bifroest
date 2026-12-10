---
description: Inspect Bifröst sessions and remotely disconnect or dispose of them.
title: bifroest session
heading_title: bifroest session
heading_id: bifroest-session
linkTitle: session
---

Inspect session metadata: identity, requesting user, flow, lifecycle state and timestamps. A Bifröst session can be reused by multiple SSH connections; this listing is not a process or network-connection list.

## Commands {#commands}

| Command | Purpose |
| --- | --- |
| [`ls`](ls.md) | List sessions, with flow, user and state filters. |
| [`show`](show.md) | Show one session selected by UUID. |
| [`disconnect`](disconnect.md) | Close a session's current SSH connections without revoking it. |
| [`dispose`](dispose.md) | Revoke and disconnect a session, then run its configured cleanup. |

Local inspection reads configured filesystem session storage. Remote queries use the running service's session repository. See [session configuration](../../session/index.md) for storage and reuse behavior.

Session control is available through `@target` or direct management SSH and requires `sessions.disconnect` or `sessions.dispose`. These rights apply across flows but do not imply `sessions.read`. A command cannot target its own executing management session.

## Examples {#examples}

[Manage a Bifröst host remotely](../../../guides/management.md) sets up a local-account flow and a separate administration connection, then uses `session ls` to find the workload session.
