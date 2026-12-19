---
description: Template context for deciding whether to accept a client environment variable.
title: Client Environment Variable
heading_title: Context Client Environment Variable
heading_id: context-client-environment-variable
linkTitle: Client Environment Variable
---

Used by `clientVariableAllowed` and `forcedCommandClientVariableAllowed` when an execution is prepared, not during login. Each evaluation checks one client variable.

Both settings are templated booleans, like `loginAllowed`. Omit a setting or use `null` to retain its default. Use a boolean expression rather than returning the raw client value. For a [forced command](../data-type.md#authorized-keys-forced-command-client-environment), both settings must allow the variable.

## Properties {#properties}

Includes the [Environment context](environment.md), plus:

{{% property name="name" typeJSON="{\"title\":\"Environment Variable Name\",\"ref\":\"../data-type.md#environment-variable-name\"}" %}}

The client variable's name, uppercased on Windows targets.

{{% property name="value" typeJSON="{\"title\":\"string\"}" %}}

The value supplied by the client.
