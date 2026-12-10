---
description: How to access context information about an user's connection within Bifröst.
title: Connection
heading_title: Context Connection
heading_id: context-connection
linkTitle: Connection
---

Information about the incoming connection, available as `.connection`.

## Properties {#properties}

{{% property name="id" typeJSON="{\"title\":\"string\"}" %}}

The connection UUID, distinct from the session ID.

{{% property name="transport" typeJSON="{\"title\":\"string\"}" %}}

Incoming transport: `ssh` or `http`.

{{% property name="remote" typeJSON="{\"title\":\"Remote\",\"ref\":\"remote.md\"}" %}}

The requesting username and direct peer IP address.

{{% property name="http" typeJSON="{\"title\":\"object\"}" optional=true %}}

Present for HTTP and null for SSH:

| Property | Meaning |
| --- | --- |
| `.connection.http.host` | Incoming HTTP hostname, without its port. |
| `.connection.http.slug` | Selected slug, case-sensitive; empty for the root. |
