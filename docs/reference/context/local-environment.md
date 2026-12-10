---
description: Template context used by the local environment.
title: Local Environment
heading_title: Context Local Environment
heading_id: context-local-environment
linkTitle: Local Environment
---

Used by the [local environment](../environment/local.md) when evaluating account-management templates.

## Properties {#properties}

Includes the [Environment context](environment.md), plus:

{{% property name="user" typeJSON="{\"title\":\"Local User\",\"ref\":\"local-user.md\"}" optional=true %}}

The [Local User](local-user.md) candidate, or null if none is available.
