---
toc_depth: 4
title: SAML 2.0 authorization
description: Configure native SAML browser SSO for SSH and web access, with verified
  group attributes and finite authentication lifetimes.
heading_title: SAML 2.0 authorization
heading_id: saml-20-authorization
linkTitle: SAML
---

Authenticates users through an external identity provider (IdP) using SAML 2.0. Bifröst acts as the service provider (SP); its [environment](../environment/index.md) determines access and where the session runs.

## Requirements {#requirements}

* Enable the [HTTP connection](../connection/http/index.md) and its [login flow](../connection/http/index.md#login-flow), including for SSH logins.
* Configure the identity provider using [`idpFile`](#property-idpFile) or [`idp`](#property-idp).
* Register the exact SP [`entityId`](#property-entityId) and public ACS URL at the IdP; see [`domain`](#property-domain) and [`pathPrefix`](#property-pathPrefix).

> [!NOTE] Browser sign-in for SSH
> Set `http.webUi.enabled: false` to use the browser only for SSH confirmation. The HTTP connection and its login flow must remain enabled.
>

## Login {#login}

* **SSH:** Open your own login link, sign in at the IdP and select your SSH client's two-character code from three choices, or decline. A wrong choice or decline aborts the login.
* **WebUI:** Choose **SAML**. Login opens in a separate tab, without code selection; use the fallback link if popups are blocked. The tab closes automatically when possible.

The WebUI login tab or fallback link must stay in the initiating browser profile. Temporary host-only, HttpOnly, SameSite=Lax cookies bind the original login; a forwarded link cannot authenticate a different browser's attempt. SSH may use a browser on another device with explicit code confirmation.

Never approve someone else's SSH login link. Code selection is an active confirmation, not MFA; configure MFA or passkeys at the IdP.

Receiving a valid SAML response at the ACS does not grant access by itself. Browser success means the original login passed browser confirmation and Bifröst's access, session and required audit checks.

### Supported profile {#supported-profile}

* SP-initiated login with a Redirect AuthnRequest and POST Response.
* Exactly one signed, unencrypted assertion with bearer subject confirmation. An additional response signature is verified when present.
* RSA or ECDSA signatures with SHA-256, SHA-384 or SHA-512; no SHA-1 fallback.

Responses must match a pending Bifröst request through `InResponseTo`. Requests, responses and assertions cannot be reused; restarting Bifröst invalidates pending logins.

IdP-initiated login, artifact binding, assertion encryption and Single Logout are not supported.

## Properties {#properties}

{{% property name="type" typeJSON="{\"title\":\"Authorization Type\"}" required=true defaultJSON="\"saml\"" %}}
Set to `saml`.

{{% property name="entityId" typeJSON="{\"title\":\"string\"}" defaultJSON="\"<derived>\"" %}}
**Bifröst's identifier as the service provider (SP).** Normally, omit this setting. The default is:

```text
https://<domain>[:port]<pathPrefix>/saml/<authorizationName|flowName>
```

For a global `authorizations.<authorizationName>` definition, Bifröst uses that authorization name, including the implicit `default` definition. For an inline flow authorization, it uses the flow name. Names are URL-escaped. Domain, public port and prefix come from the validated configuration, never request headers.

Register the resulting value at the IdP. It is an identifier, **not an endpoint**: it does not have to be reachable. For example, flow `google` on `gateway.example.org:443` defaults to `https://gateway.example.org/saml/google`.

Use an explicit absolute identifier, such as `urn:example:bifroest:google`, to override the default or keep it stable across public address changes. Only flows using the same global authorization may share an SP entity ID. Their metadata lists all of that authorization's ACS URLs; each login remains bound to its own flow and ACS.

{{% property name="idp" typeJSON="{\"title\":\"IdP or XML\",\"ref\":\"#idp\"}" %}}
The **external identity provider**, as either inline XML metadata or a direct [IdP object](#idp). A string always means XML, never a path, URL or reference.

Configure exactly one of `idp` and [`idpFile`](#property-idpFile); configuring both is an error.

{{% property name="idpFile" typeJSON="{\"title\":\"File Path\",\"ref\":\"../data-type.md#file-path\"}" %}}
Local XML metadata file supplied by the IdP administrator. Relative paths resolve from the configuration file's directory. This setting accepts only a file path, not inline XML or a remote URL.

The IdP identifier, Redirect SSO endpoint and trusted signing certificates are read from the XML. No additional IdP `entityId` is needed. XML metadata must contain exactly one unambiguous IdP, even when wrapped in a metadata aggregate.

File, inline XML and direct object settings use the same trust and certificate checks. Metadata is bounded to 256 KiB and at most eight signing certificates, including at least one currently valid certificate. Expired metadata, weak or unusable signing keys and malformed certificates are rejected. Self-signed SAML certificates do not require public Web-PKI trust.

Every response is verified using only trusted certificates whose validity has started and has not ended at verification time. Expired or not-yet-valid certificates in a mixed rollover set cannot authenticate users; preloaded future certificates become eligible when their validity starts.

Trust is loaded as a runtime snapshot, not fetched on login. For certificate rotation, configure overlapping trusted certificates and reload. For files, use a new versioned filename: replacing the contents of an unchanged filename does not itself activate a reload.

{{% property name="subject" typeJSON="{\"title\":\"Subject\",\"ref\":\"#subject\"}" %}}
Selects the verified [subject](#subject). Defaults to the assertion's NameID.

{{% property name="attributes" typeJSON="{\"title\":\"Attributes\",\"ref\":\"#attributes\"}" %}}
Maps verified [attributes](#attributes) to the groups used by access policies.

{{% property name="domain" typeJSON="{\"title\":\"Host\",\"ref\":\"../data-type.md#host\"}" defaultJSON="\"<first http.domains entry>\"" %}}
Selects one of the configured [`http.domains`](../connection/http/index.md#property-domains). Omit the scheme, port and path.

For flow `google`, the public endpoints are:

| Endpoint | URL |
| --- | --- |
| ACS | `https://<domain>[:port]<pathPrefix>/login/saml/google/acs` |
| SP metadata | `https://<domain>[:port]<pathPrefix>/login/saml/google/metadata` |

The public port comes from [`http.upstream.defaultPort`](../connection/http/index.md#upstream-property-defaultPort): by default `443` in proxy mode, otherwise the first HTTP listener's fixed port.

Explicit loopback HTTP development mode uses `http` instead of `https` for public URLs and the derived entity ID.

{{% property name="pathPrefix" typeJSON="{\"title\":\"string\"}" defaultJSON="\"<default>\"" %}}
Omission or the literal `"<default>"` inherits [`http.upstream.defaultPrefix`](../connection/http/index.md#upstream-property-defaultPrefix). An explicit `""` selects root; another value selects that public mount path. Non-empty prefixes require reverse-proxy mode.

The public origin and prefix are fixed by configuration for both SSH and WebUI logins. Incoming requests must match them; discovery slugs do not select an ACS.

{{% property name="loginTimeout" typeJSON="{\"title\":\"Duration\",\"ref\":\"../data-type.md#duration\"}" defaultJSON="\"2m\"" %}}
Maximum time for the login, including verification, browser approval and final access and required audit checks. Must be greater than zero and at most `10m`. SSH also applies its remaining [`handshakeTimeout`](../connection/ssh.md#property-handshakeTimeout).

{{% property name="maxAuthenticationAge" typeJSON="{\"title\":\"Duration\",\"ref\":\"../data-type.md#duration\"}" required=true %}}
Maximum authentication age measured from the verified `AuthnInstant`, not from the latest local activity. Required, with no default; must be greater than zero and at most `720h`.

An IdP `SessionNotOnOrAfter` and Bifröst's other connection and session limits may expire access sooner. See [Access and logout](#access-and-logout).

{{% property name="signingCertificateFile" typeJSON="{\"title\":\"File Path\",\"ref\":\"../data-type.md#file-path\"}" %}}
PEM certificate for signing SP authentication requests. Requires [`signingKeyFile`](#property-signingKeyFile). Relative paths resolve from the configuration file's directory.

The public certificate is included in SP metadata; no encryption capability is advertised.

{{% property name="signingKeyFile" typeJSON="{\"title\":\"File Path\",\"ref\":\"../data-type.md#file-path\"}" %}}
Private key matching [`signingCertificateFile`](#property-signingCertificateFile). Configure both files or neither. Use a protected, dedicated RSA or ECDSA key, separate from SSH, TLS and audit keys. Relative paths resolve from the configuration file's directory.

Requests are signed with SHA-256 when the pair is provided. An IdP requiring signed requests fails startup without it. The private key is never included in SP metadata.

## IdP {#idp}

The object form of [`idp`](#property-idp) configures the external identity provider **without XML**. The properties below apply only to that object; when using XML, they are read from the metadata instead.

### Properties { #idp-properties}

{{% property name="entityId" typeJSON="{\"title\":\"string\"}" idPrefix="idp-" heading="4" required=true %}}
**The identity provider's identifier**, supplied by its administrator. It must match the verified assertion's issuer. This is not Bifröst's SP identifier.

{{% property name="ssoUrl" typeJSON="{\"title\":\"string\"}" idPrefix="idp-" heading="4" required=true %}}
The IdP's HTTPS Redirect SSO endpoint. Plain HTTP is allowed only for loopback endpoints in explicit loopback development mode.

{{% property name="signingCertificates" typeJSON="{\"title\":\"Array\",\"args\":[{\"title\":\"string\"}]}" idPrefix="idp-" heading="4" required=true %}}
Trusted IdP signing certificates: a list of one to eight PEM certificate strings, with exactly one certificate per item. These are certificate contents, not filenames, URLs or private keys. Include overlapping certificates for rotation.

{{% property name="wantAuthnRequestsSigned" typeJSON="{\"title\":\"bool\"}" idPrefix="idp-" heading="4" defaultJSON="false" %}}
Whether this IdP requires signed authentication requests. If `true`, configure Bifröst's [`signingCertificateFile`](#property-signingCertificateFile) and [`signingKeyFile`](#property-signingKeyFile); otherwise startup fails.

## Subject {#subject}

By default, the NameID value supplies the principal. Its format and qualifiers participate in the SAML subject identity. An email NameID can be renamed or reassigned; do not treat it as an immutable user identifier.

### Properties { #subject-properties}

{{% property name="attribute" typeJSON="{\"title\":\"string\"}" idPrefix="subject-" heading="4" defaultJSON="\"\"" %}}
Exact Name of an alternative subject attribute. An empty value selects NameID. When configured, the attribute must contain exactly one non-empty value.

`FriendlyName` is not an attribute identifier.

{{% property name="nameFormat" typeJSON="{\"title\":\"string\"}" idPrefix="subject-" heading="4" defaultJSON="\"\"" %}}
Required NameFormat of the selected subject attribute. An empty value accepts any format. Requires a non-empty [`attribute`](#subject-property-attribute).

## Attributes {#attributes}

Attribute Names are exact identifiers, not `FriendlyName` labels. Values remain separate strings; duplicate attribute Names and structured or null values are rejected.

### Properties { #attributes-properties}

{{% property name="groups" typeJSON="{\"title\":\"string\"}" idPrefix="attributes-" heading="4" defaultJSON="\"\"" %}}
Name of the multivalued attribute exposed as [`.authorization.groups`](../context/authorization.md#saml-property-groups). If unset, the list is empty. A missing attribute also produces an empty list unless a [`groupsNameFormat`](#attributes-property-groupsNameFormat) is required.

{{% property name="groupsNameFormat" typeJSON="{\"title\":\"string\"}" idPrefix="attributes-" heading="4" defaultJSON="\"\"" %}}
Required NameFormat of the groups attribute. An empty value accepts any format. Requires a non-empty [`groups`](#attributes-property-groups); a missing attribute or mismatched format rejects login.

## Access and logout {#access-and-logout}

* Every fresh SAML login creates a new local session; it does not take over an older session with the same principal or subject.
* Activity never extends [`maxAuthenticationAge`](#property-maxAuthenticationAge). At expiry, open SSH and browser connections belonging to that authentication are terminated. A new browser login is required; the IdP may reuse its own SSO session.
* Groups are a snapshot of the last verified login. SAML provides no browserless refresh or automatic detection of later IdP account suspension, app-access removal or group changes.
* Local logout and revocation still work, but do not log the user out of the IdP. RememberMe and session restoration after a Bifröst restart are not supported.

If ongoing IdP verification is required, consider [OIDC](oidc/index.md) with a provider and refresh policy tested for the required [off-boarding deadlines](../../usecases.md#offboard).

## Context {#context}

Provides an [Authorization SAML](../context/authorization.md#saml) context, including verified attributes, groups, NameID and authentication times. Raw XML and OAuth/OIDC tokens are not exposed.

## Examples {#examples}

### Browser SSO {#browser-sso}

The usual file-based setup needs only three settings:

```yaml
type: saml
idpFile: ./idp-metadata.xml
maxAuthenticationAge: 8h
```

The example selects an eight-hour maximum authentication age explicitly; this is not a default.

### Inline IdP metadata {#inline-idp-metadata}

Paste the metadata XML from your IdP instead of using a file. This illustrative XML needs your actual IdP values and complete base64-encoded DER signing certificate:

```yaml
type: saml
idp: |
  <EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata"
                    entityID="https://idp.example.org/saml">
    <IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
      <KeyDescriptor use="signing">
        <KeyInfo xmlns="http://www.w3.org/2000/09/xmldsig#">
          <X509Data><X509Certificate>REPLACE_WITH_BASE64_DER_CERTIFICATE</X509Certificate></X509Data>
        </KeyInfo>
      </KeyDescriptor>
      <SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect"
                           Location="https://idp.example.org/sso"/>
    </IDPSSODescriptor>
  </EntityDescriptor>
maxAuthenticationAge: 8h
```

### Direct IdP settings {#direct-idp-settings}

Use this form if you do not have XML metadata. Replace the illustrative certificate with the complete PEM certificate supplied by your IdP:

```yaml
type: saml
idp:
  entityId: https://idp.example.org/saml
  ssoUrl: https://idp.example.org/sso
  signingCertificates:
    - |
      -----BEGIN CERTIFICATE-----
      REPLACE_WITH_BASE64_DER_CERTIFICATE
      -----END CERTIFICATE-----
maxAuthenticationAge: 8h
```

### Group-based access {#group-based-access}

With HTTP and its login flow already enabled, allow only users whose verified `Groups` attribute contains the exact value `bifroest-ssh`:

```yaml
flows:
  - name: google
    authorization:
      type: saml
      idpFile: ./idp-metadata.xml
      attributes:
        groups: Groups
      maxAuthenticationAge: 8h
    environment:
      type: dummy
      loginAllowed: '{{ has "bifroest-ssh" .authorization.groups }}'
```

This compares complete group values, not substrings. An IdP login alone does not bypass the environment policy.

For a complete SSH and WebUI setup with a specific IdP, see the [Google Workspace guide](../../guides/saml/google-saml-ssh.md).

## Compatibility {#compatibility}

| {{% dist os="linux" %}} | {{% dist os="darwin" %}} | {{% dist os="windows" %}} |
| - | - | - |
| {{< compatibility-editions generic="true" extended="true" os="linux" >}} | {{< compatibility-editions generic="true" extended="none" os="darwin" >}} | {{< compatibility-editions generic="true" extended="none" os="windows" >}} |
