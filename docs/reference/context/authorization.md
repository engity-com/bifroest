---
description: How to access context information about an authorized user with Bifröst.
---

# Context Authorization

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

## Bifröst {: #bifroest}

Is the result of a successful certificate-based delegation from another [Bifröst authorization](../authorization/bifroest.md). The common authorization `remote` remains the immediately connected SSH peer; use `origin` for the unchanged original identity.

### Properties

<<property("origin", "object", id_prefix="bifroest-", heading=4)>>
The original `user`, `host` and `authorizationKind` from the first Bifröst instance.

<<property("peer", "object", id_prefix="bifroest-", heading=4)>>
The final, immediately verified hop. It contains the CA and subject-key fingerprints, serial, key ID, upstream session ID and flow, authorization kind, audience, target user, validity boundaries, and effective capability booleans.

<<property("hops", "list of objects", id_prefix="bifroest-", heading=4)>>
The complete normalized delegation path. Each object has the same fields as `peer`. The list has at most eight entries.

<<property("policy", "object", id_prefix="bifroest-", heading=4)>>
The effective `ptyAllowed`, `portForwardingAllowed` and `agentForwardingAllowed` values after all hops.

Passwords, tokens, unrestricted identity-provider claims and arbitrary environment maps are never included in this context.

## Htpasswd

Is the result of a successful authorization via [Htpasswd authorization](../authorization/htpasswd.md).

### Properties

<<property("user", "string", id_prefix="htpasswd-", heading=4)>>

Holds the user(name) of the successfully authorized user.

## Local

Is the result of a successful authorization via [Local authorization](../authorization/local.md).

### Properties

<<property("user", "Local User", "local-user.md", id_prefix="local-", heading=4)>>

Holds the successfully authorized user.

## OpenID Connect (OIDC) {: #oidc}

Is the result of a successful authorization via [OpenID Connect (OIDC) authorization](../authorization/oidc/index.md).

### Properties

<<property("token", "OIDC Token", "oidc-token.md", id_prefix="oidc-", heading=4)>>

Holds the token information (like [access token](https://openid.net/specs/openid-connect-basic-1_0.html#rfc.section.1.2), expiry, ...) of the authorized user.

<<property("idToken", "OIDC ID Token", "oidc-id-token.md", id_prefix="oidc-", heading=4, optional=True)>>

**Can** hold the [ID Token](https://openid.net/specs/openid-connect-basic-1_0.html#IDToken) of the authorized user, if configured and available.

<<property("userInfo", "OIDC UserInfo", "oidc-user-info.md", id_prefix="oidc-", heading=4, optional=True)>>

**Can** hold the [UserInfo](https://openid.net/specs/openid-connect-basic-1_0.html#UserInfo) of the authorized user, if configured and available.

## SAML {: #saml}

Verified fields from the signed assertion; raw XML and OAuth/OIDC tokens
are not exposed.

<<property("attributes", "map of string lists", id_prefix="saml-", heading=3)>>
Exact attribute Names mapped to all their string values.
Use `index .authorization.attributes "urn:example:attribute"` for names that
are not template identifiers. Duplicate Names are rejected.

<<property("groups", "list of strings", id_prefix="saml-", heading=3)>>
Values of the explicitly configured groups attribute; an empty list when
absent. For example, `{{ has "bifroest-ssh" .authorization.groups }}`.

<<property("nameId", "string", id_prefix="saml-", heading=3)>>
Verified NameID value. It is not necessarily a permanent identifier.

<<property("nameIdFormat", "string", id_prefix="saml-", heading=3)>>
NameID format supplied by the IdP.

<<property("authenticatedAt", "time", id_prefix="saml-", heading=3)>>
Verified SAML AuthnInstant, not the time of the latest local activity.

<<property("expiresAt", "time", id_prefix="saml-", heading=3)>>
Absolute local authentication bound, also limited by an IdP session deadline.

## Simple

Is the result of a successful authorization via [Simple authorization](../authorization/simple.md).

### Properties

<<property("entry", "Simple Entry", "simple-entry.md", id_prefix="simple-", heading=4)>>

Holds a representation of the authorized record of [Simple authorization entries](../authorization/simple.md#property-entries).

## None

Is the result of a successful authorization via [None authorization](../authorization/none.md).

### Properties

_None._
