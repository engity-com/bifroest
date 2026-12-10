---
description: Properties of a calculated test result, including request, identity,
  authentication and target settings.
title: Results
heading_title: Results
heading_id: result
linkTitle: Results
---

`actual` is the result calculated for one test. It is not the input echoed back
and not a live session. Read it inside `verify` and compare fields with
[`t:IsEqual`](assertions.md). All fields are read-only; the decision controls
which other fields exist:

| Outcome | Available data |
| --- | --- |
| Flow/target selected | Common fields, flow, identity, authentication and target settings. |
| No flow accepted | Common fields only. |
| Local `loginAllowed` denied | Common fields, flow, identity and `stage = "local-login"`; no target or authentication result. |
| Evaluation error | A report error, not an invented Result passed to `verify`. |

Reading a field that is absent for this outcome is an error, not a `nil` return.
Choose assertions for the outcome being tested rather than probing success-only
properties after a denial.

## Properties {#properties}

{{% property name="decision" typeJSON="{\"title\":\"Decision\",\"ref\":\"data-types.md#decision\"}" heading="3" %}}
Whether the supported selection steps selected a target or denied the request.

{{% property name="scope" typeJSON="{\"title\":\"string\"}" heading="3" %}}
Always `post-authentication/session-target`.

{{% property name="authenticationAssumed" typeJSON="{\"title\":\"bool\"}" heading="3" %}}
Always `true`: authentication outcomes were supplied by the test.

{{% property name="request" typeJSON="{\"title\":\"Request result\",\"ref\":\"#request\"}" heading="3" %}}
The request values used for matching, after normalization.

{{% property name="flow" typeJSON="{\"title\":\"Flow Name\",\"ref\":\"../data-type.md#flow-name\"}" heading="3" optional=true %}}
The selected configured flow name. Also present for local-login denial; absent
when no flow accepted the request.

{{% property name="identity" typeJSON="{\"title\":\"Identity\",\"ref\":\"#identity\"}" heading="3" optional=true %}}
The identity after configured principal mapping, present on selection or
local-login denial.

{{% property name="authentication" typeJSON="{\"title\":\"Authentication result\",\"ref\":\"#authentication\"}" heading="3" optional=true %}}
The authentication identity used on selection, before principal mapping.
This is distinct from the target account and absent on denials.

{{% property name="environment" typeJSON="{\"title\":\"SSH target or Local target\",\"ref\":\"#targets\"}" heading="3" optional=true %}}
Calculated target settings on selection. Unlike `t.environment`, this is not
the list of supplied account facts.

{{% property name="stage" typeJSON="{\"title\":\"string\"}" heading="3" optional=true %}}
`local-login` when the local `loginAllowed` rule denied. Absent otherwise.

## Request result { #request }

The request values used for matching, after normalization. Compare this with
`t.input.request` when testing normalization. It is not a live
[Connection context](../context/connection.md). It has the following properties:

{{% property name="requestingName" typeJSON="{\"title\":\"Requesting name\",\"ref\":\"data-types.md#requesting-name\"}" idPrefix="request-" heading="3" %}}
The requesting name, unchanged; not an authenticated principal.

{{% property name="transport" typeJSON="{\"title\":\"Transport\",\"ref\":\"data-types.md#transport\"}" idPrefix="request-" heading="3" %}}
The effective request transport.

{{% property name="method" typeJSON="{\"title\":\"Authentication method\",\"ref\":\"data-types.md#authentication-method\"}" idPrefix="request-" heading="3" %}}
The effective method, including the `password` default when omitted in input.

{{% property name="host" typeJSON="{\"title\":\"Host\",\"ref\":\"../data-type.md#host\"}" idPrefix="request-" heading="3" optional=true %}}
HTTP only: canonical host **without port**.

{{% property name="origin" typeJSON="{\"title\":\"URL\",\"ref\":\"../data-type.md#url\"}" idPrefix="request-" heading="3" optional=true %}}
HTTP only: canonical HTTPS origin, including a nondefault port.

{{% property name="slug" typeJSON="{\"title\":\"Slug\",\"ref\":\"data-types.md#slug\"}" idPrefix="request-" heading="3" optional=true %}}
HTTP only: case-sensitive slug, including `""` for the root. See
[request normalization](requests.md#canonical-result).

## Identity { #identity }

The identity after configured principal mapping, present on selection or
local-login denial. These are the three returned data fields, not the entire
production Authentication context:

{{% property name="principal" typeJSON="{\"title\":\"string\"}" idPrefix="identity-" heading="3" %}}
The mapped principal. It is not automatically the target account.

{{% property name="issuer" typeJSON="{\"title\":\"string\"}" idPrefix="identity-" heading="3" %}}
The identity's authority: `local` for local accounts, or the OIDC issuer.

{{% property name="subject" typeJSON="{\"title\":\"string\"}" idPrefix="identity-" heading="3" %}}
UID/SID as a string for local accounts, or the assumed OIDC subject. Mapping
the principal does not change issuer or subject. See the product's
[identity explanation](../context/authentication.md#principal-mapping).

## Authentication result { #authentication }

The authentication identity used on selection, before principal mapping.
This is distinct from the target account and absent on denials. Unlike the
flow-keyed input assumptions, this object has the following properties:

{{% property name="mode" typeJSON="{\"title\":\"Authentication mode\",\"ref\":\"data-types.md#authentication-mode\"}" idPrefix="authentication-" heading="3" %}}
The effective mode that supplied the selected identity.

{{% property name="account" typeJSON="{\"title\":\"string\"}" idPrefix="authentication-" heading="3" optional=true %}}
Local modes only: the canonical bound account name, before principal mapping.

{{% property name="remoteName" typeJSON="{\"title\":\"string\"}" idPrefix="authentication-" heading="3" optional=true %}}
Mapped-local only: the name produced by the configured `remoteName` expression.

{{% property name="issuer" typeJSON="{\"title\":\"URL\",\"ref\":\"../data-type.md#url\"}" idPrefix="authentication-" heading="3" optional=true %}}
OIDC only: the assumed issuer.

{{% property name="subject" typeJSON="{\"title\":\"string\"}" idPrefix="authentication-" heading="3" optional=true %}}
OIDC only: the assumed subject. Neither tokens nor raw claims are returned here.

## Target types { #targets }

The selected configuration determines which shape below is returned. Values
are settings, not evidence that a target exists
or a connection/login succeeds. Forwarding settings are not a complete permission
evaluation.

### SSH target { #ssh-target }

See [SSH environment configuration](../environment/ssh.md) for the corresponding
product settings. This shape has these properties:

{{% property name="type" typeJSON="{\"title\":\"string\"}" idPrefix="ssh-" heading="4" %}}
Always `ssh`.

{{% property name="address" typeJSON="{\"title\":\"Net Address\",\"ref\":\"../data-type.md#net-address\"}" idPrefix="ssh-" heading="4" %}}
Rendered and normalized address, including port, e.g. `work.example.org:22`.

{{% property name="user" typeJSON="{\"title\":\"string\"}" idPrefix="ssh-" heading="4" %}}
Rendered target account name, e.g. `mapped-alice`.

{{% property name="portForwardingAllowed" typeJSON="{\"title\":\"bool\"}" idPrefix="ssh-" heading="4" %}}
Rendered forwarding setting.

{{% property name="reversePortForwardingAllowed" typeJSON="{\"title\":\"bool\"}" idPrefix="ssh-" heading="4" %}}
Rendered reverse-forwarding setting.

### Local target { #local-target }

The [local environment](../environment/local.md) returns common settings plus
platform-specific account/group selectors. A name-based selector does not
automatically acquire the supplied account's current UID/SID. Known absence can
still produce settings for deferred provisioning; the test never provisions.
The common properties are:

{{% property name="type" typeJSON="{\"title\":\"string\"}" idPrefix="local-" heading="4" %}}
Always `local`.

{{% property name="kind" typeJSON="{\"title\":\"string\"}" idPrefix="local-" heading="4" %}}
`local-unix` or `local-windows`.

{{% property name="shellCommand" typeJSON="{\"title\":\"Array\",\"args\":[{\"title\":\"string\"}]}" idPrefix="local-" heading="4" %}}
Rendered shell command arguments.

{{% property name="execCommandPrefix" typeJSON="{\"title\":\"Array\",\"args\":[{\"title\":\"string\"}]}" idPrefix="local-" heading="4" %}}
Rendered command prefix arguments.

{{% property name="directory" typeJSON="{\"title\":\"string\"}" idPrefix="local-" heading="4" %}}
Rendered working directory. The path is not opened or created by the test.

{{% property name="portForwardingAllowed" typeJSON="{\"title\":\"bool\"}" idPrefix="local-" heading="4" %}}
Rendered forwarding setting.

{{% property name="account" typeJSON="{\"title\":\"Unix account selector\",\"ref\":\"#unix-account\"}" idPrefix="local-unix-" heading="4" %}}
**Unix only.** Requested account settings, not a copy of Account facts. Integer
IDs are preserved. Its [properties](#unix-account) are listed with the selector
types below.

{{% property name="name" typeJSON="{\"title\":\"string\"}" idPrefix="local-windows-" heading="4" %}}
**Windows only.** Rendered/resolved target account name.

{{% property name="requestedSID" typeJSON="{\"title\":\"SID or empty string\",\"ref\":\"data-types.md#sid\"}" idPrefix="local-windows-" heading="4" %}}
**Windows only.** Requested SID selector. An empty string is not an assertion of
the current SID.

{{% property name="displayName" typeJSON="{\"title\":\"string\"}" idPrefix="local-windows-" heading="4" %}}
**Windows only.** Rendered display-name setting.

{{% property name="skel" typeJSON="{\"title\":\"string\"}" idPrefix="local-windows-" heading="4" %}}
**Windows only.** Rendered skeleton setting, not a directory copied by the test.

{{% property name="groups" typeJSON="{\"title\":\"Array\",\"args\":[{\"title\":\"Windows group selector\",\"ref\":\"#windows-group\"}]}" idPrefix="local-windows-" heading="4" %}}
**Windows only.** Rendered requested groups; not the current account membership list.

## Selector types {#selector-types}

### Unix account selector { #unix-account }

The local Unix target's `account` object has the following properties:

{{% property name="name" typeJSON="{\"title\":\"string\"}" idPrefix="unix-account-" heading="4" %}}
Requested/resolved account name. Name precedence and UID 0 follow the product resolver.

{{% property name="uid" typeJSON="{\"title\":\"Unix ID or null\",\"ref\":\"data-types.md#unix-id\"}" idPrefix="unix-account-" heading="4" %}}
Requested UID, or `null` when no UID was requested.

{{% property name="displayName" typeJSON="{\"title\":\"string\"}" idPrefix="unix-account-" heading="4" %}}
Rendered display-name setting.

{{% property name="group" typeJSON="{\"title\":\"Unix group selector\",\"ref\":\"#unix-group\"}" idPrefix="unix-account-" heading="4" %}}
Requested primary group.

{{% property name="groups" typeJSON="{\"title\":\"Array\",\"args\":[{\"title\":\"Unix group selector\",\"ref\":\"#unix-group\"}]}" idPrefix="unix-account-" heading="4" %}}
Requested supplementary groups.

{{% property name="shell" typeJSON="{\"title\":\"string\"}" idPrefix="unix-account-" heading="4" %}}
Rendered shell setting.

{{% property name="homeDir" typeJSON="{\"title\":\"string\"}" idPrefix="unix-account-" heading="4" %}}
Rendered home directory setting.

{{% property name="skel" typeJSON="{\"title\":\"string\"}" idPrefix="unix-account-" heading="4" %}}
Rendered skeleton setting. No account or filesystem changes are performed.

### Unix group selector { #unix-group }

Used by the local Unix account selector's `group` and `groups` properties.

{{% property name="name" typeJSON="{\"title\":\"string\"}" idPrefix="unix-group-" heading="4" %}}
Requested group name.

{{% property name="gid" typeJSON="{\"title\":\"Unix ID or null\",\"ref\":\"data-types.md#unix-id\"}" idPrefix="unix-group-" heading="4" %}}
Requested GID, or `null` if none was requested.

### Windows group selector { #windows-group }

Used by the local Windows target's `groups` property.

{{% property name="name" typeJSON="{\"title\":\"string\"}" idPrefix="windows-group-" heading="4" %}}
Requested group name.

{{% property name="gid" typeJSON="{\"title\":\"SID or empty string\",\"ref\":\"data-types.md#sid\"}" idPrefix="windows-group-" heading="4" %}}
Requested SID-valued group identifier. The name `gid` follows the product's
Windows selector vocabulary; it is not a numeric Unix GID.

## Denial example {#denial-example}

For an expected general denial, do not read success-only fields:

```lua
local function verify(t, actual)
  t:IsEqual("deny", actual.decision)
end
```
