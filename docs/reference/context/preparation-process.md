---
description: How to access context information of a Preparation Process of Bifröst.
title: Preparation Process
heading_title: Context Preparation Process
heading_id: context-preparation-process
linkTitle: Preparation Process
---

Holds the information about a [Preparation Process](../connection/ssh.md#preparationMessages) of Bifröst.

## Properties {#properties}

{{% property name="connection" typeJSON="{\"title\":\"Connection\",\"ref\":\"connection.md\"}" %}}

The current incoming connection inherited from the environment request. Its
transport remains `http` for browser execution; it is not the transport of a
downstream SSH, Docker or Kubernetes target.

{{% property name="id" typeJSON="{\"title\":\"string\"}" %}}

Each preparation process has its own unique ID (like [`pull-image`](../environment/docker.md#preparationProcess-pull-image) of the [docker environment](../environment/docker.md)).

Please refer the documentation of the supported [environments](../environment/index.md) for their preparation process kinds.

{{% property name="flow" typeJSON="{\"title\":\"string\"}" %}}

Holds the [name of flow](../flow.md#property-name) which context holds this preparation process.

{{% property name="progress" typeJSON="{\"title\":\"float32\"}" optional=true %}}

In case of update events, this holds the current progress of the whole process in `0.0` to `1.0`.

{{% property name="percentage" typeJSON="{\"title\":\"float32\"}" optional=true %}}

Same as [`progress`](#property-progress) but multiplied with `100.0` to be able to be used directly as percentage value. Therefore, the value can be `0.0` to `100.0`.

{{% property name="error" typeJSON="{\"title\":\"any\"}" optional=true %}}

In case of error events, this holds the full error information.

> [!DANGER]
>  Should usually not be displayed to end-users because it can contain sensitive system information which should only be exposed inside of log files.
>
>  This property should only be used for evaluation what should be displayed instead of displaying itself.
>

{{% property name="*" typeJSON="{\"title\":\"any\"}" optional=true %}}

Each preparation process can provide other information, like [`image` in case of a docker `pull-image` process](../environment/docker.md#preparationProcess-pull-image-property-image).

Please refer the documentation of the supported [environments](../environment/index.md) for their process kinds.
