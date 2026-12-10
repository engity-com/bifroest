---
title: SSH SSO with Microsoft Entra ID and OIDC
description: Set up SSH single sign-on with Microsoft Entra ID and Bifröst using OpenID
  Connect (OIDC). Local HTTPS example with app-role-based access control.
heading_title: SSH SSO with Microsoft Entra ID and OIDC
heading_id: ssh-sso-with-microsoft-entra-id-and-oidc
linkTitle: Microsoft Entra ID
---

This **local example** allows accounts with the `Bifroest.Login` app role and
denies accounts without it. A dummy environment prints a success message and
exits. For the other protocol, see [Entra ID with SAML](../saml/entra-id-saml-ssh.md).

## What you need {#what-you-need}

* A [Bifröst executable](../../setup/index.md#downloads).
* A Microsoft Entra workforce tenant, with
  [Cloud Application Administrator](https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/permissions-reference#cloud-application-administrator)
  access and two test accounts.
* Free ports `8443` and `2222`. Run only one Entra example at a time.

## 1. Prepare the example { #example-files }

Run one of these blocks in your first terminal.

### Bash {#bash}

```bash
mkdir bifroest-entra-oidc
cd bifroest-entra-oidc

curl -fsSL -o configuration.yaml "{{< repository-url file="" raw=true >}}contrib/examples/entra-id-oidc/configuration.yaml"
```

### PowerShell {#powershell}

```powershell
mkdir bifroest-entra-oidc
cd bifroest-entra-oidc

Invoke-WebRequest -OutFile configuration.yaml "{{< repository-url file="" raw=true >}}contrib/examples/entra-id-oidc/configuration.yaml"
```

## 2. Configure Microsoft Entra ID { #configure-entra }

In the [Microsoft Entra admin center](https://entra.microsoft.com), use
**Entra ID → App registrations → New registration**:

1. Name the app `Bifröst OIDC demo` and select **Accounts in this organizational
   directory only (Single tenant)**.
2. Register a **Web** redirect URI of
   `https://127.0.0.1:8443/login/callback`. Do not select SPA or a public client.
   Leave implicit/hybrid grants disabled; Bifröst uses
   [Authorization Code with PKCE S256](https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-auth-code-flow).
3. Copy **Directory (tenant) ID** and **Application (client) ID** from
   **Overview**.
4. Under **Certificates & secrets → Client secrets**, create a secret and copy
   its **Value**, not its Secret ID.
5. Under **API permissions**, configure only the Microsoft Graph **delegated**
   OpenID permissions `openid`, `profile` and `offline_access`; remove the
   default `User.Read` permission if present. Grant admin consent for these
   permissions. No directory-read or group-read permissions are needed.
6. Under **App roles → Create app role**, create these two
   [app roles](https://learn.microsoft.com/en-us/entra/identity-platform/howto-add-app-roles-in-apps).
   Set **Allowed member types** to **Users/Groups**, enable both roles and use
   the descriptions below:

    | Display name | Value | Description |
    | --- | --- | --- |
    | Bifröst login | `Bifroest.Login` | Allows Bifröst login. |
    | Bifröst test only | `Bifroest.TestOnly` | Test assignment without Bifröst access. |

7. Open the corresponding app under **Enterprise applications**. Under
   **Properties**, enable user sign-in and set **Assignment required?** to
   **Yes**.
8. Under **Users and groups → Add user/group**, assign the first test account
   directly to **Bifröst login**, and the second only to **Bifröst test only**.
   Both can authenticate at Entra; only the first receives `Bifroest.Login`
   in the ID token's `roles` claim.

    > [!INFO]
    >
    > Direct user assignments need no premium group-assignment feature. You can later [assign groups instead](https://learn.microsoft.com/en-us/entra/identity/enterprise-apps/assign-user-or-group-access-portal) with Entra ID P1 or P2; nested groups are not supported. App roles avoid [group-claim overage](https://learn.microsoft.com/en-us/entra/identity/hybrid/connect/how-to-connect-fed-group-claims) without directory lookups.
    >

## 3. Start Bifröst { #configuration }

In `configuration.yaml`, replace

1. `YOUR_TENANT_ID` with the Directory (tenant) ID **GUID**,
2. `YOUR_CLIENT_ID` with the Application (client) ID,
3. `YOUR_CLIENT_SECRET` with the secret Value, quoted as a YAML string.<br>
    Keep this file private and out of source control. The issuer must remain `https://login.microsoftonline.com/YOUR_TENANT_ID/v2.0`, not `common` or `organizations`.

Continue in your first terminal:

```shell
bifroest serve --configuration configuration.yaml
```

> [!WARNING] Local testing only
> The example uses `http.tls.dummy: true`. Never use dummy TLS in production; use [trusted TLS or ACME](../../reference/transports/tls/index.md) instead.
>

## 4. Log in with { #login }

### SSH { #ssh-login }

Open a second terminal:

```shell
ssh -p 2222 127.0.0.1
```

1. Accept SSH's host-key prompt with `yes`.
2. Open the login URL printed by SSH. If your browser shows a certificate warning, accept it only for this local test.
3. Sign in with the account assigned to **Bifröst login**.
4. Select the two-character code shown in your SSH terminal.

SSH prints **`OIDC login successful.`** and disconnects.

Repeat with the **Bifröst test only** account in a private browser window;
accept the local certificate warning there too. Entra accepts the login, but
Bifröst denies access because the account lacks `Bifroest.Login`.

### Browser { #browser-login }

1. Open [127.0.0.1:8443/#Entra](https://127.0.0.1:8443/#Entra). If your browser shows a certificate warning, accept it only for this local test.
2. Choose **OIDC**.
3. Sign in with the **Bifröst login** account in the same browser profile.

Repeat with the **Bifröst test only** account in a private browser window to
test denied access.

## 5. Stop {#5-stop}

Press **Ctrl+C** in the Bifröst terminal.
The downloaded configuration, SSH host key and local session state remain.
If you are finished testing, remove the demo app registration and its
enterprise application from Entra.

## Troubleshooting {#troubleshooting}

| Problem | Check |
| --- | --- |
| Entra rejects the callback (`AADSTS50011`) | Register `https://127.0.0.1:8443/login/callback` as a **Web** redirect URI, including the port and path. |
| Client or issuer is rejected | Use the tenant GUID with `/v2.0`, the matching client ID and a non-expired secret **Value**, not the Secret ID. |
| Entra rejects assignment or consent | Assign both test accounts to their respective roles and grant admin consent for the delegated OpenID permissions. |
| Entra login succeeds, access denied | Check the ID token's `roles` claim for the exact value `Bifroest.Login`. Denial is expected for the test-only account. |
| No refresh token | Keep `offline_access` in `scopes`; use a confidential **Web** registration and allow consent. |
| Login times out or does not finish | Start a new login. If popups are blocked, use the displayed login link; keep WebUI login in the original browser profile. |

## Next steps {#next-steps}

* Replace `dummy` with a [workload environment](../../reference/environment/index.md), keeping the app-role access rule.
* Use [trusted TLS or ACME](../../reference/transports/tls/index.md) and a separate production app registration with its matching callback.
* Review [OIDC refresh checks and access-loss behavior](../../reference/authorization/oidc/authorization-code.md#refresh-token): refresh does not guarantee current roles or immediate disconnection after role removal. Remove role **assignments** to withdraw access; disabling the role definition alone does not remove existing assignments.
