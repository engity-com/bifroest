---
description: Properties of an assumed OIDC identity, including OAuth token, ID token
  and UserInfo data.
title: OIDC data
heading_title: OIDC data
heading_id: oidc
linkTitle: OIDC data
---

An OIDC test supplies the identity and data that authentication should be
assumed to have returned. You can then test rules such as principal mapping
from `preferred_username`. You do not supply a signed token or contact an IdP.

Use this object as the `oidc` property of a successful
[authentication assumption](input.md#authentication), with
`mode = "verified-oidc"`. The name means **verification is assumed**, not
performed by the test runner. Token, ID token and UserInfo are independent:
no data is copied between them or inferred from the requesting name.

See [OIDC authorization](../authorization/oidc/index.md) for product configuration
and [request methods](requests.md#authentication-methods) for SSH/HTTP eligibility.

## Properties {#properties}

{{% property name="issuer" typeJSON="{\"title\":\"URL\",\"ref\":\"../data-type.md#url\"}" heading="3" required=true %}}
The HTTPS issuer. It must exactly match the configured flow's issuer after
supported template evaluation. An unrelated issuer is an error.

{{% property name="subject" typeJSON="{\"title\":\"string\"}" heading="3" required=true %}}
The assumed authenticated subject (`sub`). This starts as the identity's
principal; configured principal mapping can change the principal, not this subject.

{{% property name="token" typeJSON="{\"title\":\"OAuth token or null\",\"ref\":\"#token\"}" heading="3" optional=true %}}
The OAuth token data. Supply an object when the rule needs token fields, or
`null` for known absence. If omitted, token data is unknown and errors when read.

{{% property name="idToken" typeJSON="{\"title\":\"ID token or null\",\"ref\":\"#id-token\"}" heading="3" optional=true %}}
The verified ID-token data to assume. When `retrieveIdToken` is enabled, the
observation must be supplied even if principal mapping does not read it.
See [visibility and absence](#visibility) for when `null` is accepted.

{{% property name="userInfo" typeJSON="{\"title\":\"UserInfo or null\",\"ref\":\"#user-info\"}" heading="3" optional=true %}}
The UserInfo data to assume. Enabled `retrieveUserInfo` requires an object:
`null` is not a successful retrieval. With retrieval disabled, omission can
leave this data unknown.

## OAuth token { #token }
<span id="artifacts"></span>

If an object is supplied, all properties below are required, including empty
strings or an empty `extra` object where appropriate. This is a data record,
not an encoded token. For policy access, see [OIDC Token context](../context/oidc-token.md).

{{% property name="accessToken" typeJSON="{\"title\":\"string\"}" idPrefix="token-" heading="3" required=true %}}
Synthetic access-token value.

{{% property name="tokenType" typeJSON="{\"title\":\"string\"}" idPrefix="token-" heading="3" required=true %}}
Token type, for example `Bearer`.

{{% property name="refreshToken" typeJSON="{\"title\":\"string\"}" idPrefix="token-" heading="3" required=true %}}
Synthetic refresh-token value; use `""` when empty. No refresh is performed.

{{% property name="expiry" typeJSON="{\"title\":\"UTC timestamp\",\"ref\":\"data-types.md#utc-timestamp\"}" idPrefix="token-" heading="3" required=true %}}
Assumed expiry metadata. It is not checked as proof of token validity.

{{% property name="extra" typeJSON="{\"title\":\"Object\",\"ref\":\"lua.md#function-object\"}" idPrefix="token-" heading="3" required=true %}}
Complete OAuth extra fields. Missing keys have the product's absent-value
behavior rather than being invented. Use `object {}` for no extra fields.

## ID token { #id-token }

All properties below are required when an object is supplied. The data describes
an assumed verified token, not a JWT to verify. Policy access follows the
[OIDC ID Token context](../context/oidc-id-token.md).

{{% property name="issuer" typeJSON="{\"title\":\"URL\",\"ref\":\"../data-type.md#url\"}" idPrefix="id-token-" heading="3" required=true %}}
Must agree with the OIDC identity's `issuer`.

{{% property name="subject" typeJSON="{\"title\":\"string\"}" idPrefix="id-token-" heading="3" required=true %}}
Must agree with the OIDC identity's `subject`.

{{% property name="audience" typeJSON="{\"title\":\"Array\",\"args\":[{\"title\":\"string\"}]}" idPrefix="id-token-" heading="3" required=true %}}
The assumed audience list. Supplying it does not verify an actual token's audience.

{{% property name="expiry" typeJSON="{\"title\":\"UTC timestamp\",\"ref\":\"data-types.md#utc-timestamp\"}" idPrefix="id-token-" heading="3" required=true %}}
Assumed expiry time.

{{% property name="issuedAt" typeJSON="{\"title\":\"UTC timestamp\",\"ref\":\"data-types.md#utc-timestamp\"}" idPrefix="id-token-" heading="3" required=true %}}
Assumed issue time.

{{% property name="nonce" typeJSON="{\"title\":\"string\"}" idPrefix="id-token-" heading="3" required=true %}}
Nonce metadata; supply `""` explicitly when empty.

{{% property name="accessTokenHash" typeJSON="{\"title\":\"string\"}" idPrefix="id-token-" heading="3" required=true %}}
Access-token hash metadata; supply `""` explicitly when empty.

{{% property name="claims" typeJSON="{\"title\":\"Object\",\"ref\":\"lua.md#function-object\"}" idPrefix="id-token-" heading="3" required=true %}}
The complete claims map. For example, a `preferred_username` claim can be used
by the configured principal template. Use `object {}` when no raw claims are needed.

## UserInfo { #user-info }

All properties below are required when an object is supplied. See
[OIDC User Info context](../context/oidc-user-info.md) for policy access.

{{% property name="subject" typeJSON="{\"title\":\"string\"}" idPrefix="user-info-" heading="3" required=true %}}
Must agree with the OIDC identity's `subject`.

{{% property name="profile" typeJSON="{\"title\":\"string\"}" idPrefix="user-info-" heading="3" required=true %}}
Profile value; supply `""` explicitly when empty.

{{% property name="email" typeJSON="{\"title\":\"string\"}" idPrefix="user-info-" heading="3" required=true %}}
Email value; supply `""` explicitly when empty.

{{% property name="emailVerified" typeJSON="{\"title\":\"bool\"}" idPrefix="user-info-" heading="3" required=true %}}
Assumed email-verification state. `false` is a value, not an omitted observation.

{{% property name="claims" typeJSON="{\"title\":\"Object\",\"ref\":\"lua.md#function-object\"}" idPrefix="user-info-" heading="3" required=true %}}
The complete UserInfo claims map, separate from ID-token claims.

## Example {#example}

This is a **value for `input.authentication`**, not a complete suite. It assumes
the configured flow is named `primary`, uses the issuer below and enables
`retrieveIdToken` while disabling `retrieveUserInfo`:

```lua
local authentication = object {
  primary = object {
    outcome = "allow",
    mode = "verified-oidc",
    oidc = object {
      issuer = "https://issuer.example.org",
      subject = "id-123",
      token = null,
      idToken = object {
        issuer = "https://issuer.example.org",
        subject = "id-123",
        audience = list { "example-client" },
        expiry = "2030-01-01T00:00:00Z",
        issuedAt = "2020-01-01T00:00:00Z",
        nonce = "",
        accessTokenHash = "",
        claims = object { preferred_username = "alice" },
      },
    },
  },
}
```

For a complete runnable configuration and suite, see the
[OIDC examples]({{< repository-url file="pkg/test/examples/oidc/README.md" raw=false >}}).

## Visibility and absence { #visibility }

The product's `retrieveIdToken`/`retrieveUserInfo` settings determine which data
configuration templates can read. Supplying a hidden record does not make it
visible. Hiding a record does not change the authenticated issuer or subject.

`null` for an ID token is permitted with refresh enabled, but fails when
`retrieveIdToken` is true and both refresh and forced-disposal verification are
disabled. UserInfo retrieval always needs an object when enabled. An absent
OAuth token is known absent; its token fields have no value in policy templates.

The result exposes the [identity and authentication binding](result.md#authentication),
not token/claim dumps. Principal mapping changes only the principal.

## Consistent values and types {#consistent-values-and-types}

Metadata and any duplicate standard claims must agree. For example, a raw
`sub` claim cannot contradict `subject`, even when the record is hidden.
Do not duplicate standard claims unless your test needs them.

Claims and extra fields use the same JSON-derived types as production policy
templates. In particular, numeric claims are floating-point values: compare
them with `1.0`, not integer `1`, in a Go template. This does not change the
integer/float distinction in the original Lua input. Canonical metadata and
aliases such as `accessToken`/`access_token` follow the linked context references.

## Timestamps in templates { #timestamp }

Metadata times use the [UTC timestamp](data-types.md#utc-timestamp) type.
Configuration templates receive time values with the supplied UTC zone.
Host-local formatting is not reproduced. Time method chains such as
`.expiry.Local` or `.issuedAt.Location` are unsupported. Read specific data
fields, not entire token objects; see [template limits](isolation.md#templates).
