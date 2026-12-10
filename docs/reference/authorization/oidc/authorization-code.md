---
toc_depth: 4
description: Configure OIDC Authorization Code with PKCE for SSH and browser access.
title: Authorization Code
heading_title: OIDC Authorization Code
heading_id: oidc-authorization-code
linkTitle: Authorization Code
---

Authenticates through an IdP browser redirect with PKCE S256. Compared with [Device Authorization](device-authorization.md), this often provides simpler SSO and broader IdP compatibility. PKCE and browser binding can offer security advantages, depending on the setup.

## Requirements {#requirements}

* Enable the [HTTP connection](../../connection/http/index.md), including for SSH logins.
* Register a confidential web client at the IdP with Authorization Code and PKCE S256 enabled.
* Register the exact public callback URL at the IdP; see [`domain`](#property-domain) and [`pathPrefix`](#property-pathPrefix).

> [!NOTE] Browser sign-in for SSH
> You can use the browser just to confirm an SSH login, without offering access through the WebUI. Users confirm their login in the browser, then return to their SSH client to work.
>

## Login {#login}

* **SSH:** Open your own login link; it redirects to the IdP automatically. After signing in, select your SSH client's two-character code from three choices, or decline. A wrong choice or decline aborts the login.
* **WebUI:** Choose **OIDC**. Login opens in a separate tab, without code selection; use the fallback link if popups are blocked. The tab closes automatically when possible, keeping the original application and its sessions intact.

The WebUI login tab or fallback link must stay in the initiating browser profile. A temporary `Secure`, `HttpOnly`, host-only cookie binds the original attempt before any IdP redirect; a forwarded link cannot authenticate a different browser's attempt. This cookie is required even without RememberMe and never grants workload access on its own. SSH may still use a browser on another device with its explicit code confirmation.

Never approve someone else's SSH login link. Pending browser logins are memory-only; a Bifröst restart or loss of the initiating WebUI tab requires a new login.

Browser success means the original login passed Bifröst's access, session and required audit checks, not just the IdP login. Code selection is an active confirmation, not MFA: guessing succeeds with probability 1/3 and it cannot prevent deliberate phishing. Configure MFA or passkeys at the IdP.

## Properties {#properties}

{{% property name="type" typeJSON="{\"title\":\"Authorization Type\"}" required=true defaultJSON="\"oidcAuthorizationCode\"" %}}
Set to `oidcAuthorizationCode`.

{{% property name="ssh" typeJSON="{\"title\":\"SSH\",\"ref\":\"#ssh\"}" %}}
Settings for [SSH clients](#ssh); ignored by the WebUI.

{{% property name="rememberMe" typeJSON="{\"title\":\"RememberMe\",\"ref\":\"../../data-type.md#rememberme\"}" defaultJSON="\"forbidden\"" %}}
Controls saved browser and SSH access. Current session and refresh checks still apply.

{{% property name="issuer" typeJSON="{\"title\":\"URL\",\"ref\":\"../../data-type.md#url\"}" required=true templateContext="../../context/core.md" templateTitle="Core" %}}
Issuer URL supplied by the IdP, for example `https://idp.example.org/realms/company`.

The issuer and discovered endpoints must use HTTPS unless the following local-development exception is enabled. For a private CA, configure `SSL_CERT_FILE` in the Bifröst service environment.

{{% property name="allowLoopbackHttp" typeJSON="{\"title\":\"bool\"}" defaultJSON="false" %}}
Allow HTTP only for IdP URLs using `localhost`, `127.0.0.1` or `[::1]`. Discovery, authorization, token, JWKS and UserInfo URLs and network requests are checked; HTTP redirects to other hosts are rejected. Local HTTP bypasses environment proxies, resolves `localhost` only to literal loopback addresses and checks the actual connection before sending HTTP data. HTTPS keeps normal certificate verification.

This authorizer setting does not enable HTTP on Bifröst itself. For a local HTTP callback/WebUI, also set [`http.allowLoopbackHttp`](../../connection/http/index.md#property-allowLoopbackHttp) and bind the listener to loopback. Use disposable test identities only; a container service name or private network is not loopback.

{{% property name="clientId" typeJSON="{\"title\":\"string\"}" required=true templateContext="../../context/core.md" templateTitle="Core" %}}
Client ID registered at the IdP.

{{% property name="clientSecret" typeJSON="{\"title\":\"string\"}" required=true templateContext="../../context/core.md" templateTitle="Core" %}}
Secret for that client. Keep it in protected configuration, not source control.

| Token-endpoint method | Selection |
| --- | --- |
| `client_secret_basic` | Preferred; also used when metadata omits authentication methods |
| `client_secret_post` | Used when explicitly advertised and Basic is unavailable |

Cross-origin redirects from the token endpoint are not followed.

{{% property name="scopes" typeJSON="{\"title\":\"Array\",\"args\":[{\"title\":\"string\"}]}" templateContext="../../context/core.md" templateTitle="Core" defaultJSON="[\"openid\",\"profile\",\"email\"]" %}}
Scopes requested from the IdP. Must include `openid`.

Default refresh checks require a refresh token. Add your provider's required scope and client settings, often `offline_access`; Bifröst does not add it automatically.

{{% property name="domain" typeJSON="{\"title\":\"Host\",\"ref\":\"../../data-type.md#host\"}" defaultJSON="\"<first http.domains entry>\"" %}}
Selects one of the configured [`http.domains`](../../connection/http/index.md#property-domains). Omit the scheme, port and path.

The callback is `https://<domain>[:port]<pathPrefix>/login/callback`. For SSH-initiated login, the public port comes from [`http.upstream.defaultPort`](../../connection/http/index.md#upstream-property-defaultPort): by default `443` in proxy mode, otherwise the first HTTP listener's port. Direct mode needs a fixed port unless an explicit public port is configured.

{{% property name="pathPrefix" typeJSON="{\"title\":\"string\"}" defaultJSON="\"<default>\"" %}}
Omission or the literal `"<default>"` inherits [`http.upstream.defaultPrefix`](../../connection/http/index.md#upstream-property-defaultPrefix) for SSH-generated links. An explicit `""` selects root; another value selects that public mount path. Non-empty prefixes require reverse-proxy mode and use its canonical path rules.

Browser-initiated attempts use the trusted request's mount path unless an explicit authorization prefix is configured, in which case it must match. In proxy mode, the public port comes from that request, not the SSH URL default. Register every intended callback URL at the IdP. A transaction's start, callback and status requests must stay on the same mount and instance.

{{% property name="loginTimeout" typeJSON="{\"title\":\"Duration\",\"ref\":\"../../data-type.md#duration\"}" defaultJSON="\"2m\"" %}}
Maximum time for the login, including browser approval. Must be greater than zero and at most `10m`. SSH also applies its remaining [`handshakeTimeout`](../../connection/ssh.md#property-handshakeTimeout).

The same deadline covers final target validation and required audit recording. A delayed WebUI claim or audit completion cannot grant access after expiration.

{{% property name="retrieveIdToken" typeJSON="{\"title\":\"bool\"}" defaultJSON="true" %}}
Exposes verified ID-token claims as [`.authorization.idToken`](../../context/authorization.md#oidc-property-idToken).

The ID token is always verified, even when this setting is `false`.

{{% property name="retrieveUserInfo" typeJSON="{\"title\":\"bool\"}" defaultJSON="false" %}}
Retrieves [`.authorization.userInfo`](../../context/authorization.md#oidc-property-userInfo). Its subject must match the authenticated identity.

{{% property name="forceDisposeSessionOn" typeJSON="{\"title\":\"string\"}" defaultJSON="\"lostAccess\"" %}}
Controls session disposal after OIDC access is lost.

| Value | Behavior |
| --- | --- |
| `lostAccess` | Requires a refresh token. Disposes the session when the grant is rejected or verification exceeds `maxUnverifiedFor`. |
| `never` | Does not dispose the session because of failed refresh checks. |

{{% property name="refreshToken" typeJSON="{\"title\":\"Refresh Token\",\"ref\":\"#refresh-token\"}" %}}
Settings for [refresh checks](#refresh-token). A refresh token is required when either proactive refresh or `lostAccess` is enabled.

## SSH {#ssh}

{{% property name="loginMessage" typeJSON="{\"title\":\"string\"}" idPrefix="ssh-" defaultJSON="\"\"" %}}
Optional template for the SSH login instruction; ignored by the WebUI. An empty value uses the standard one-sentence instruction. `.url` is the Bifröst login link, `.code` the two-character comparison code and `.codeRequired` is `true`.

```yaml {title="Example"}
ssh:
  loginMessage: 'Sign in with code "{{ .code }}": {{ .url }}'
```

## Refresh token {#refresh-token}

{{% property name="mode" typeJSON="{\"title\":\"string\"}" idPrefix="refresh-token-" defaultJSON="\"proactive\"" %}}

| Value | Behavior |
| --- | --- |
| `proactive` | Refreshes the session's grant before access-token expiry. |
| `never` | Disables proactive refresh; `lostAccess` checks remain active. |

To disable refresh checks entirely, set both `forceDisposeSessionOn` and `refreshToken.mode` to `never`.

{{% property name="atLifetimePercent" typeJSON="{\"title\":\"integer\"}" idPrefix="refresh-token-" defaultJSON="70" %}}
Percentage of access-token lifetime at which to refresh, from `1` through `99`.

{{% property name="fallbackEvery" typeJSON="{\"title\":\"Duration\",\"ref\":\"../../data-type.md#duration\"}" idPrefix="refresh-token-" defaultJSON="\"15m\"" %}}
Positive interval between refresh attempts when token lifetime is unavailable.

{{% property name="maxUnverifiedFor" typeJSON="{\"title\":\"Duration\",\"ref\":\"../../data-type.md#duration\"}" idPrefix="refresh-token-" defaultJSON="\"30m\"" %}}
Maximum time without successful verification during an IdP outage. Must be positive. With `lostAccess`, exceeding this deadline disposes the session.

### Access and logout {#access-and-logout}

* Refresh checks the grant, not necessarily current user/group claims or `loginAllowed`.
* Newly returned ID tokens must retain the session's issuer and subject. Unverifiable rotated credentials remain unusable until verified.
* Without a new ID token, existing claims are usable only until their token expires.
* Local session disposal does not revoke tokens at the IdP. User disablement is not guaranteed to invalidate existing refresh grants.

See [off-boarding deadlines](../../../usecases.md#offboard) for connection and session lifetime limits.

## Context {#context}

Provides an [Authorization OIDC](../../context/authorization.md#oidc) context.

## Examples {#examples}

Use the default refresh policy and select a configured HTTP domain:

```yaml
type: oidcAuthorizationCode
issuer: https://idp.example.org/realms/company
clientId: bifroest
clientSecret: YOUR_CLIENT_SECRET
scopes: [ openid, profile, offline_access ]
domain: gateway.example.org
loginTimeout: 2m
```

For a complete SSH and WebUI configuration, see the [OIDC login guide](../../../guides/oidc/index.md#configuration).

Changing an existing flow's grant requires a new login; it does not migrate saved access.

## Compatibility {#compatibility}

| {{% dist os="linux" %}} | {{% dist os="darwin" %}} | {{% dist os="windows" %}} |
| - | - | - |
| {{< compatibility-editions generic="true" extended="true" os="linux" >}} | {{< compatibility-editions generic="true" extended="none" os="darwin" >}} | {{< compatibility-editions generic="true" extended="none" os="windows" >}} |
