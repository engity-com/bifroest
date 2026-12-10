---
title: SSH SSO with Microsoft Entra ID and SAML
description: Set up SSH single sign-on with Microsoft Entra ID and Bifröst using SAML.
  Local HTTPS example with app-role-based access control.
heading_title: SSH SSO with Microsoft Entra ID and SAML
heading_id: ssh-sso-with-microsoft-entra-id-and-saml
linkTitle: Microsoft Entra ID
---

This **local example** allows accounts with the `Bifroest.Login` app role and
denies accounts without it. A dummy environment prints a success message and
exits. For the other protocol, see [Entra ID with OIDC](../oidc/entra-id-oidc-ssh.md).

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
mkdir bifroest-entra-saml
cd bifroest-entra-saml

curl -fsSL -o configuration.yaml "{{< repository-url file="" raw=true >}}contrib/examples/entra-id-saml/configuration.yaml"
```

### PowerShell {#powershell}

```powershell
mkdir bifroest-entra-saml
cd bifroest-entra-saml

Invoke-WebRequest -OutFile configuration.yaml "{{< repository-url file="" raw=true >}}contrib/examples/entra-id-saml/configuration.yaml"
```

## 2. Configure Microsoft Entra ID { #configure-entra }

1. In the [Microsoft Entra admin center](https://entra.microsoft.com), select **Enterprise apps** from the main menu, then **New application → Create your own application**.

2. Name the app `Bifröst SAML demo` and select **Integrate any other application
   you don't find in the gallery (Non-gallery)**.

3. Open **Properties** and set both **Enabled for users to sign-in?** and **Assignment required?** to **Yes**. Save the changes on this page.

4. Open **Single sign-on → SAML** and edit **Basic SAML Configuration**:

    | Setting | Value |
    | --- | --- |
    | Identifier (Entity ID) | `https://127.0.0.1:8443/saml/entra` |
    | Reply URL (ACS) | `https://127.0.0.1:8443/login/saml/entra/acs` |
    | Sign on URL | Leave empty |
    | Relay State | Leave empty |
    | Logout URL | Leave empty |

    Save and (if asked) skip the login test for now.

5. On the same page, in block **(3) SAML Certificates**, select **Edit** and check **Signing Option: Sign SAML assertion** and **Signing Algorithm: SHA-256**. Signing the response alone is not sufficient. Save any changes.

    Select **Download** next to **Federation Metadata XML** and store the file in `bifroest-entra-saml` as `Bifröst SAML demo.xml`, matching `idpFile` in `configuration.yaml`.

6. On the same page, in block **(2) Attributes & Claims**, select **Edit**. Use **Add new claim** for each mapping below, selecting **Attribute** as the source and leaving **Namespace** empty:

    | Name | Source attribute | Meaning |
    | --- | --- | --- |
    | `SubjectId` | `user.objectid` | Supplies the stable user object ID rather than an email or transient NameID. |
    | `Roles` | `user.assignedroles` | Carries the assigned app-role **values**, not display names or directory groups. See Microsoft's [role-claim setup](https://learn.microsoft.com/en-us/entra/identity-platform/enterprise-app-role-management#edit-attributes). |

7. From the main menu, open **App registrations**, select **All applications** and select `Bifröst SAML demo`.

8. Under **App roles → Create app role**, create these two [app roles](https://learn.microsoft.com/en-us/entra/identity-platform/howto-add-app-roles-in-apps). Set **Allowed member types** to **Users/Groups**, enable both roles and use the descriptions below:

    | Display name | Value | Description |
    | --- | --- | --- |
    | Bifröst login | `Bifroest.Login` | Allows Bifröst login. |
    | Bifröst test only | `Bifroest.TestOnly` | Test assignment without Bifröst access. |

9. From the main menu, return to **Enterprise apps**, select **All applications** and select `Bifröst SAML demo`.

10. Under **Users and groups → Add user/group**, assign the first
    test account directly to **Bifröst login**, and the second only to
    **Bifröst test only**.

    > [!INFO]
    >
    > Direct user assignments need no premium group-assignment feature. You can later [assign groups instead](https://learn.microsoft.com/en-us/entra/identity/enterprise-apps/assign-user-or-group-access-portal) with Entra ID P1 or P2; nested groups are not supported. App roles avoid [group-claim overage](https://learn.microsoft.com/en-us/entra/identity/hybrid/connect/how-to-connect-fed-group-claims) without directory lookups.
    >

## 3. Start Bifröst { #configuration }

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

SSH prints **`SAML login successful.`** and disconnects.

Repeat with the **Bifröst test only** account in a private browser window; accept the local certificate warning there too. Entra accepts the login, but Bifröst denies access because the account lacks `Bifroest.Login`.

### Browser { #browser-login }

1. Open [127.0.0.1:8443/#Entra](https://127.0.0.1:8443/#Entra). If your browser shows a certificate warning, accept it only for this local test.
2. Choose **SAML**.
3. Sign in with the **Bifröst login** account in the same browser profile.

Repeat with the **Bifröst test only** account in a private browser window to test denied access.

## 5. Stop {#5-stop}

Press **Ctrl+C** in the Bifröst terminal. The downloaded files, SSH host key and local session state remain. If you are finished testing, remove the demo enterprise application and its app registration from Entra.

## Troubleshooting {#troubleshooting}

| Problem | Check |
| --- | --- |
| Bifröst cannot load the IdP metadata | Save the app's **Federation Metadata XML** as `Bifröst SAML demo.xml` next to `configuration.yaml`, matching `idpFile`. Refresh expired signing certificates. |
| Entra rejects the app or reply URL | Copy Identifier and Reply URL exactly from [step 2](#configure-entra), including `127.0.0.1:8443`. Assign both test accounts to their respective roles. |
| SAML response is rejected | Start login at Bifröst. Require a signed, unencrypted assertion using SHA-256; check the system clock and the `SubjectId` mapping to `user.objectid`. |
| Entra login succeeds, access denied | Check the exact `Roles` attribute with an empty namespace and source `user.assignedroles`. It must contain `Bifroest.Login`; denial is expected for the test-only account. |
| Login times out or does not finish | Start a new login. If popups are blocked, use the displayed login link; keep WebUI login in the original browser profile. |

## Next steps {#next-steps}

* Replace `dummy` with a [workload environment](../../reference/environment/index.md), keeping the app-role access rule.
* Use [trusted TLS or ACME](../../reference/transports/tls/index.md) and update the app's Identifier and Reply URL to match the production address.
* Review [SAML authentication lifetimes and logout](../../reference/authorization/saml.md#access-and-logout): roles are a login snapshot, with no browserless refresh or automatic detection of later role removal. Remove role **assignments** to withdraw access; disabling the role definition alone does not remove existing assignments.
