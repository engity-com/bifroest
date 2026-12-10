---
description: How to access context information about a Docker/OCI container within
  Bifröst.
title: Container
heading_title: Context Container
heading_id: context-container
linkTitle: Container
---

Represents a Docker/OCI container.

## Properties {#properties}

{{% property name="id" typeJSON="{\"title\":\"string\"}" %}}

The given ID of the container.

{{% property name="image" typeJSON="{\"title\":\"string\"}" %}}

The actual image of the container.

{{% property name="name" typeJSON="{\"title\":\"string\"}" optional=true %}}

The given name of the container.

{{% property name="flow" typeJSON="{\"title\":\"Flow Name\",\"ref\":\"../data-type.md#flow-name\"}" optional=true %}}

The flow this container is connected to. It can be absent if this container isn't and never was connected to any flow.
