---
description: Rendering context for current environment requests and tasks.
title: Environment
heading_title: Context Environment
heading_id: context-environment
linkTitle: Environment
---

Used while accepting, preparing or executing an environment.

## Properties {#properties}

{{% property name="connection" typeJSON="{\"title\":\"Connection\",\"ref\":\"connection.md\"}" %}}

The incoming connection.

{{% property name="remote" typeJSON="{\"title\":\"Remote\",\"ref\":\"remote.md\"}" %}}

The requesting peer and original username.

{{% property name="authentication" typeJSON="{\"title\":\"Authentication\",\"ref\":\"authentication.md\"}" %}}

The current authentication candidate.

{{% property name="authorization" typeJSON="{\"title\":\"Authorization\",\"ref\":\"authorization.md\"}" %}}

The authorization candidate or result.

{{% property name="session" typeJSON="{\"title\":\"Session\"}" %}}

The associated session, when available.
