---
description: How to access context information about an authorized user with Bifröst.
title: Authorization
heading_title: Context Authorization
heading_id: context-authorization
linkTitle: Authorization
---

Represents a fully authorized connection of a user.

There are more specialized variants of the authorization available, based on which authorization type was used:

| Variant                        | Authorization                                     |
|--------------------------------|---------------------------------------------------|
| [Bifröst](#bifroest)           | [Bifröst delegation](../authorization/bifroest.md) |
| [Htpasswd](#htpasswd)          | [Htpasswd](../authorization/htpasswd.md)          |
| [Local](#local)                | [Local](../authorization/local.md)                |
| [OpenID Connect (OIDC)](#oidc) | [OpenID Connect (OIDC)](../authorization/oidc/index.md) |
| [SAML](#saml)                  | [SAML 2.0](../authorization/saml.md)               |
| [Simple](#simple)              | [Simple](../authorization/simple.md)              |
| [None](#none)                  | [None](../authorization/none.md)                  |

## Bifröst { #bifroest}

Is the result of a successful certificate-based delegation from another [Bifröst authorization](../authorization/bifroest.md). The common authorization `remote` remains the immediately connected SSH peer; use `origin` for the unchanged original identity.

### Properties {#properties}

{{% property name="origin" typeJSON="{\"title\":\"object\"}" idPrefix="bifroest-" heading="4" %}}
The original `user`, `host` and `authorizationKind` from the first Bifröst instance.

{{% property name="peer" typeJSON="{\"title\":\"object\"}" idPrefix="bifroest-" heading="4" %}}
The final, immediately verified hop. It contains the CA and subject-key fingerprints, serial, key ID, upstream session ID and flow, authorization kind, audience, target user, validity boundaries, and effective capability booleans.

{{% property name="hops" typeJSON="{\"title\":\"list of objects\"}" idPrefix="bifroest-" heading="4" %}}
The complete normalized delegation path. Each object has the same fields as `peer`. The list has at most eight entries.

{{% property name="policy" typeJSON="{\"title\":\"object\"}" idPrefix="bifroest-" heading="4" %}}
The effective `ptyAllowed`, `portForwardingAllowed` and `agentForwardingAllowed` values after all hops.

Passwords, tokens, unrestricted identity-provider claims and arbitrary environment maps are never included in this context.

## Htpasswd {#htpasswd}

Is the result of a successful authorization via [Htpasswd authorization](../authorization/htpasswd.md).

### Properties {#properties_1}

{{% property name="user" typeJSON="{\"title\":\"string\"}" idPrefix="htpasswd-" heading="4" %}}

Holds the user(name) of the successfully authorized user.

## Local {#local}

Is the result of a successful authorization via [Local authorization](../authorization/local.md).

### Properties {#properties_2}

{{% property name="user" typeJSON="{\"title\":\"Local User\",\"ref\":\"local-user.md\"}" idPrefix="local-" heading="4" %}}

Holds the successfully authorized user.

## OpenID Connect (OIDC) { #oidc}

Is the result of a successful authorization via [OpenID Connect (OIDC) authorization](../authorization/oidc/index.md).

### Properties {#properties_3}

{{% property name="token" typeJSON="{\"title\":\"OIDC Token\",\"ref\":\"oidc-token.md\"}" idPrefix="oidc-" heading="4" %}}

Holds the token information (like [access token](https://openid.net/specs/openid-connect-basic-1_0.html#rfc.section.1.2), expiry, ...) of the authorized user.

{{% property name="idToken" typeJSON="{\"title\":\"OIDC ID Token\",\"ref\":\"oidc-id-token.md\"}" idPrefix="oidc-" heading="4" optional=true %}}

**Can** hold the [ID Token](https://openid.net/specs/openid-connect-basic-1_0.html#IDToken) of the authorized user, if configured and available.

{{% property name="userInfo" typeJSON="{\"title\":\"OIDC UserInfo\",\"ref\":\"oidc-user-info.md\"}" idPrefix="oidc-" heading="4" optional=true %}}

**Can** hold the [UserInfo](https://openid.net/specs/openid-connect-basic-1_0.html#UserInfo) of the authorized user, if configured and available.

## SAML { #saml}

Verified fields from the signed assertion; raw XML and OAuth/OIDC tokens
are not exposed.

{{% property name="attributes" typeJSON="{\"title\":\"map of string lists\"}" idPrefix="saml-" heading="3" %}}
Exact attribute Names mapped to all their string values.
Use `index .authorization.attributes "urn:example:attribute"` for names that
are not template identifiers. Duplicate Names are rejected.

{{% property name="groups" typeJSON="{\"title\":\"list of strings\"}" idPrefix="saml-" heading="3" %}}
Values of the explicitly configured groups attribute; an empty list when
absent. For example, `{{ has "bifroest-ssh" .authorization.groups }}`.

{{% property name="nameId" typeJSON="{\"title\":\"string\"}" idPrefix="saml-" heading="3" %}}
Verified NameID value. It is not necessarily a permanent identifier.

{{% property name="nameIdFormat" typeJSON="{\"title\":\"string\"}" idPrefix="saml-" heading="3" %}}
NameID format supplied by the IdP.

{{% property name="authenticatedAt" typeJSON="{\"title\":\"time\"}" idPrefix="saml-" heading="3" %}}
Verified SAML AuthnInstant, not the time of the latest local activity.

{{% property name="expiresAt" typeJSON="{\"title\":\"time\"}" idPrefix="saml-" heading="3" %}}
Absolute local authentication bound, also limited by an IdP session deadline.

## Simple {#simple}

Is the result of a successful authorization via [Simple authorization](../authorization/simple.md).

### Properties {#properties_4}

{{% property name="entry" typeJSON="{\"title\":\"Simple Entry\",\"ref\":\"simple-entry.md\"}" idPrefix="simple-" heading="4" %}}

Holds a representation of the authorized record of [Simple authorization entries](../authorization/simple.md#property-entries).

## None {#none}

Is the result of a successful authorization via [None authorization](../authorization/none.md).

### Properties {#properties_5}

_None._
