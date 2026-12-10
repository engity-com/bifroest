---
toc_depth: 4
description: How to enable users to access Bifröst without any kind of password or
  SSH key.
title: None
heading_title: None authorization
heading_id: none-authorization
linkTitle: None
---

Always authorizes a user regardless of the password used, even if no password or SSH key is provided.

> [!DANGER]
>  This authorization enables a high security risk.
>
>   There are only very rare cases where this makes sense. Only in cases like creating a demo server does it make sense to use it. See [our demonstration/training use case as a ligable example](../../usecases.md#demos)
>

## Properties {#properties}

_None._

## Context {#context}

This authorization will produce a context of type [Authorization Simple](../context/authorization.md#simple).

## Examples {#examples}

```yaml
type: none
```

## Compatibility {#compatibility}

| {{% dist os="linux" %}} | {{% dist os="darwin" %}} | {{% dist os="windows" %}} |
| - | - | - |
| {{< compatibility-editions generic="true" extended="true" os="linux" >}} | {{< compatibility-editions generic="true" extended="none" os="darwin" >}} | {{< compatibility-editions generic="true" extended="none" os="windows" >}} |
