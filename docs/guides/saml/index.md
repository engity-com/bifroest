---
title: SAML login
description: Set up SAML login for SSH and the WebUI with signed assertions and group-based
  access.
heading_title: SAML login
heading_id: saml-login
linkTitle: SAML login
---

Sign in through your identity provider, then open a session with a normal SSH client or the WebUI. This example uses SAML 2.0 and runs the session in Docker.

Using Google Workspace? Follow [SSH SSO with Google Workspace and SAML](google-saml-ssh.md) for a local HTTPS example with group-based access.

Using Microsoft Entra ID? Follow [SSH SSO with Microsoft Entra ID and SAML](entra-id-saml-ssh.md) for a local HTTPS example with app-role-based access.

## Prerequisites {#prerequisites}

* A Linux [Bifröst host service](../../setup/linux.md#installation) with access to Docker.
* A domain pointing to Bifröst, with TCP port 443 reachable for ACME.
* A SAML 2.0 provider with a group you want to allow.

## 1. Register the IdP application { #idp-application }

Use these settings, substituting your own domain:

| Setting | Value |
| --- | --- |
| Login | SP-initiated; Redirect request and POST response |
| ACS URL | `https://gateway.example.org/login/saml/saml-shell/acs` |
| SP Entity ID | `https://gateway.example.org/saml/saml-shell` |
| Subject | Non-empty NameID |
| Assertions | Signed and unencrypted |
| Groups attribute | `Groups`, containing the exact allowed value `bifroest-ssh` |

Enable the app for the intended accounts. Export the IdP's XML metadata, including its signing certificates, to `/etc/engity/bifroest/idp-metadata.xml`.

## 2. Configure Bifröst { #configuration }

Merge this into your host configuration. Replace the domain, ACME contact, metadata file and allowed group.

```yaml {title="/etc/engity/bifroest/configuration.yaml"}
tls:
  default:
    acme:
      # Accept the certificate authority's terms of service.
      acceptTerms: true
      email: operator@example.org
http:
  enabled: true
  domains: [gateway.example.org]
  # The "default" TLS definition is selected automatically.

flows:
  - name: saml-shell
    discoverAsSlug: Shell
    http:
      requestUser: false
    requirement:
      http:
        includedSlug: '^Shell$'
    authorization:
      type: saml
      idpFile: ./idp-metadata.xml
      attributes:
        groups: Groups
      maxAuthenticationAge: 8h
    environment:
      type: docker
      image: alpine
      user: "1000:1000"
      loginAllowed: '{{ has "bifroest-ssh" .authorization.groups }}'
```

(Re)start Bifröst to apply the configuration. Choose `maxAuthenticationAge` for your deployment; `8h` is an explicit example, not a default. SAML provides no browserless refresh or automatic detection of later IdP account/group changes.

## 3. Sign in { #sign-in }

### Via SSH { #sign-in-via-ssh }

```sh
ssh gateway.example.org 'id -u'
```

1. Open the login link shown by your SSH client.
2. Sign in at your IdP.
3. Select your SSH client's two-character code from the browser's three choices to approve **your own** connection. A wrong choice or decline aborts the login.

The command should print `1000`. Never approve a login link sent by someone else.

### Via WebUI { #sign-in-via-webui }

1. Open `https://gateway.example.org/#Shell` and choose **SAML**.
2. Sign in at your IdP in the automatically opened tab. If popups are blocked, use the displayed login link.
3. The login tab closes automatically when possible. Return to the original tab to use the terminal; WebUI login has no SSH code selection.

Keep the login in the original browser profile and keep the original tab open; reloading it loses the pending login.

## Alternatives {#alternatives}

| Need | Change |
| --- | --- |
| SSH only, with browser approval | Set `http.webUi.enabled: false`; keep HTTP and its login flow enabled. |
| No separate metadata file | Use inline XML or direct IdP settings with [`idp`](../../reference/authorization/saml.md#property-idp) instead of `idpFile`. |
| IdP requires signed requests | Configure a dedicated [SP signing certificate and key](../../reference/authorization/saml.md#property-signingCertificateFile). |

## Troubleshooting {#troubleshooting}

| Problem | Check |
| --- | --- |
| IdP metadata cannot be loaded | File path, exactly one IdP and currently valid signing certificates |
| SAML response is rejected | Registered ACS URL and SP Entity ID, signed assertion, public port/prefix, TLS and system clock |
| IdP login succeeds, access denied | The `Groups` mapping, exact group value and environment's `loginAllowed` rule |

## Next steps {#next-steps}

* [SAML reference](../../reference/authorization/saml.md#access-and-logout) covers authentication lifetimes and logout.
* [Docker reference](../../reference/environment/docker.md) explains workload privileges and isolation.
* [OIDC login](../oidc/index.md) describes the alternative with provider refresh checks.
