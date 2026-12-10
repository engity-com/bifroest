---
description: Describe one test's request and the authentication results Bifröst should
  assume for configured flows.
title: Input
heading_title: Input
heading_id: input
linkTitle: Input
---

Input describes **the situation to test**, not what you expect to happen.
For example: someone requests `ops`, and authentication for flow `primary`
returns account `alice`. Expectations belong in [assertions](assertions.md).

Supply an `object` as the value of each [test's `input`](tests.md#property-input).
The runner does not obtain missing observations from the host or an IdP.

## Properties {#properties}

{{% property name="request" typeJSON="{\"title\":\"Request\",\"ref\":\"requests.md#request\"}" heading="3" required=true %}}
The logical SSH or HTTP request. At least `requestingName` must be explicit.

{{% property name="authentication" typeJSON="{\"title\":\"Object\",\"ref\":\"lua.md#function-object\",\"args\":[{\"title\":\"Flow Name\",\"ref\":\"../data-type.md#flow-name\"},{\"title\":\"Authentication assumption\",\"ref\":\"#authentication\"}]}" heading="3" optional=true %}}
An object keyed by **configured YAML flow name**, not username or test name.
Supply a result for every flow whose authentication the request needs to attempt.
Omitting a needed result is an error, not an assumed denial.

If no flow reaches authentication, no outcomes are needed; `object {}` makes
that explicit. Requirements may exclude a flow before its outcome is consulted.

## Authentication assumption { #authentication }

Each value in `input.authentication` describes one flow's authentication
assumption with the properties below. Bifröst does not check a password or run
an OIDC exchange to obtain it.

{{% property name="outcome" typeJSON="{\"title\":\"Authentication outcome\",\"ref\":\"data-types.md#authentication-outcome\"}" idPrefix="authentication-" heading="3" required=true %}}
The authentication result to assume for this flow, not the expected overall
test decision.

{{% property name="mode" typeJSON="{\"title\":\"Authentication mode\",\"ref\":\"data-types.md#authentication-mode\"}" idPrefix="authentication-" heading="3" optional=true %}}
How to interpret the assumption. Local authentication defaults to
`post-authentication`; OIDC success requires explicit `verified-oidc`.
See [local mapping](local.md#authentication) and [OIDC data](oidc.md#oidc).

{{% property name="account" typeJSON="{\"title\":\"string\"}" idPrefix="authentication-" heading="3" optional=true %}}
Required for local `allow` in post-authentication mode. It names an existing
supplied [Account](local.md#account), not an account to look up on the host.
Optional in mapped-local mode, but must agree with the resolved name when
supplied. Do not supply it for OIDC.

{{% property name="oidc" typeJSON="{\"title\":\"OIDC identity\",\"ref\":\"oidc.md#oidc\"}" idPrefix="authentication-" heading="3" optional=true %}}
Required for an OIDC `allow` with `mode = "verified-oidc"`. Not accepted for
local authentication or with an OIDC `deny`. The identity must match the
configured flow's issuer.

## Examples {#examples}

Use this object as a test's `input`:

```lua
local input = object {
  request = object { requestingName = "ops" },
  authentication = object {
    primary = object { outcome = "allow", account = "alice" },
  },
}
```

`primary` refers to `flows[].name: primary` in the YAML. `alice` is a supplied
account fact. Neither name is derived from the suite's name.

For an assumed authentication denial:

```lua
local outcomes = object {
  primary = object { outcome = "deny" },
}
```

Use `outcomes` as `input.authentication`. A denial can permit a later eligible
flow to be tried. An evaluation error stops that path instead. For published
HTTP assignments, see [flow matching](requests.md#matching-and-published-flows).
