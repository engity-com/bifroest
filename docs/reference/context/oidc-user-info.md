---
description: How to access context information about a user's UserInfo of its successful
  authorization done via OpenID Connect (OIDC).
title: OIDC User Info
heading_title: Context OpenID Connect (OIDC) UserInfo
heading_id: context-openid-connect-oidc-userinfo
linkTitle: OIDC User Info
---

Holds the full user information about a user who was authorized via [OIDC](../authorization/oidc/index.md), if configured and if available.

## Properties {#properties}

{{% property name="subject" typeJSON="{\"title\":\"string\"}" %}}

Subject - Identifier for the End-User at the Issuer (see [spec](https://openid.net/specs/openid-connect-basic-1_0.html#rfc.section.2.5) for more details).

{{% property name="profile" typeJSON="{\"title\":\"string\"}" optional=true %}}

RL of the End-User's profile page. The contents of this web page SHOULD be about the End-User (see [spec](https://openid.net/specs/openid-connect-basic-1_0.html#rfc.section.2.5) for more details).

{{% property name="email" typeJSON="{\"title\":\"email\"}" optional=true %}}

End-User's preferred e-mail address (see [spec](https://openid.net/specs/openid-connect-basic-1_0.html#rfc.section.2.5) for more details).

{{% property name="emailVerified" typeJSON="{\"title\":\"bool\"}" optional=true %}}

True if the End-User's e-mail address has been verified, false otherwise. When this Claim Value is true, this means that the OP took affirmative steps to ensure that this e-mail address was controlled by the End-User at the time the verification was performed. The means by which an e-mail address is verified is context specific and dependent upon the trust framework or contractual agreements on which the parties are operating (see [spec](https://openid.net/specs/openid-connect-basic-1_0.html#rfc.section.2.5) for more details).
