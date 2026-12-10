---
description: Reference of Bifröst, how it can be configured and operated.
title: Introduction
heading_title: Introduction
heading_id: introduction
linkTitle: Reference
---

## Concept {#concept}

Bifröst does have the following important entities:

1. [**Connection**](connection/index.md) which is established by an SSH client or the HTTPS browser interface.

2. [**Authorization**](authorization/index.md) are used to authorize the user and acquire more relevant information, needed for successful execution.

3. [**Environment**](environment/index.md) is the place where the user's session is executed in; the target shell where to user executes its tasks.

4. The [**Session**](session/index.md) will be created for the user when the [authorization](authorization/index.md) was successful and an [environment](environment/index.md) **can** be created. It is used to identify the current [connection](connection/index.md) and any subsequent session.

5. Bifröst can have one or more [**Flows**](flow.md). This can define different combinations of [authorizations](authorization/index.md) and [environments](environment/index.md) based on different rules. This is comparable with [Virtual hosting](https://en.wikipedia.org/wiki/Virtual_hosting) like HTTP server are already providing it for years.

6. [**Configuration tests**](testing/index.md) check how flow requirements, identity mapping and environment settings work together for a request. They use the same configuration you intend to deploy, with supplied authentication results and account facts. No login or session is started.

## Next topics {#next-topics}

1. [Installation](../setup/index.md)
2. [Configuration](configuration.md)
3. [Command line interface (CLI)](cli/index.md)
4. [Testing configurations](testing/index.md) and the [first-test guide](../guides/testing.md)
5. [Transports](transports/index.md)
