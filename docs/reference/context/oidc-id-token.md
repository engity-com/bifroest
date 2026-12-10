---
description: How to access context information about a user's ID Token of its successful
  authorization done via OpenID Connect (OIDC).
title: OIDC ID Token
heading_title: Context OpenID Connect (OIDC) ID Token
heading_id: context-openid-connect-oidc-id-token
linkTitle: OIDC ID Token
---

Holds the ID information about a user who was authorized via [OIDC](../authorization/oidc/index.md), if configured and available.

## Properties {#properties}

{{% property name="issuer" typeJSON="{\"title\":\"string\"}" %}}

Holds the `iss` property of the [ID Token](https://openid.net/specs/openid-connect-basic-1_0.html#rfc.section.2.2).

{{% property name="audience" typeJSON="{\"title\":\"string\"}" %}}

Holds the `aud` property of the [ID Token](https://openid.net/specs/openid-connect-basic-1_0.html#rfc.section.2.2).

{{% property name="subject" typeJSON="{\"title\":\"string\"}" %}}

Holds the `sub` property of the [ID Token](https://openid.net/specs/openid-connect-basic-1_0.html#rfc.section.2.2).

{{% property name="expiry" typeJSON="{\"title\":\"datetime\"}" %}}

Date when this token will expire. You will never get a token where this value is in the past.

{{% property name="issuedAt" typeJSON="{\"title\":\"datetime\"}" %}}

Holds the `iat` property of the [ID Token](https://openid.net/specs/openid-connect-basic-1_0.html#rfc.section.2.2).

{{% property name="nonce" typeJSON="{\"title\":\"string\"}" optional=true %}}

**Can** hold the `nonce` property of the [ID Token](https://openid.net/specs/openid-connect-basic-1_0.html#rfc.section.2.2).

{{% property name="accessTokenHash" typeJSON="{\"title\":\"string\"}" optional=true %}}

**Can** hold the `at_hash` property of the [ID Token](https://openid.net/specs/openid-connect-basic-1_0.html#rfc.section.2.2).

{{% property name="*" typeJSON="{\"title\":\"any\"}" optional=true %}}

Any other possible value which was added to the ID Token can be referenced. Like: `idToken.groups` or `idToken.tid`. This depends on the Identity Provider itself, see IdP specific documentation.
