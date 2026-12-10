---
description: How to access context information about an user's token of its successful
  authorization done via OpenID Connect (OIDC).
title: OIDC Token
heading_title: Context OpenID Connect (OIDC) Token
heading_id: context-openid-connect-oidc-token
linkTitle: OIDC Token
---

Holds the main information about a user who was authorized via [OIDC](../authorization/oidc/index.md).

## Properties {#properties}

{{% property name="accessToken" typeJSON="{\"title\":\"string\"}" %}}

Contains the `access_token` as defined via [RFC](https://openid.net/specs/openid-connect-basic-1_0.html).

{{% property name="tokenType" typeJSON="{\"title\":\"string\"}" %}}

Contains the `token_type` as defined via [RFC](https://openid.net/specs/openid-connect-basic-1_0.html).

{{% property name="refreshToken" typeJSON="{\"title\":\"string\"}" optional=true %}}

**Can** contain the `refresh_token` as defined via [RFC](https://openid.net/specs/openid-connect-basic-1_0.html).

{{% property name="expiry" typeJSON="{\"title\":\"datetime\"}" optional=true %}}

**Can** contain the `expires_in` as defined via [RFC](https://openid.net/specs/openid-connect-basic-1_0.html).
