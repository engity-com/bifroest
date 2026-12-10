---
title: SSH SSO with Google Workspace and SAML
description: Set up SSH single sign-on with Google Workspace and Bifröst using SAML.
  Local HTTPS example with group-based access control.
heading_title: SSH SSO with Google Workspace and SAML
heading_id: ssh-sso-with-google-workspace-and-saml
linkTitle: Google Workspace
---

This **local example** shows how Google Workspace and Bifröst work together for SSH login. Members of `bifroest-ssh` are allowed; non-members are denied. A dummy environment prints a success message and exits.

## What you need {#what-you-need}

* A [Bifröst executable](../../setup/index.md#downloads).
* Google Workspace super-administrator access.
* A group named `bifroest-ssh`, with one member and one non-member test account.
* Free ports `8443` and `2222`.

## 1. Prepare the example { #example-files }

Run one of these blocks in your first terminal.

### Bash {#bash}

```bash
mkdir bifroest-google-saml
cd bifroest-google-saml

curl -fsSL -o configuration.yaml "{{< repository-url file="" raw=true >}}contrib/examples/google-workspace-saml/configuration.yaml"
```

### PowerShell {#powershell}

```powershell
mkdir bifroest-google-saml
cd bifroest-google-saml

Invoke-WebRequest -OutFile configuration.yaml "{{< repository-url file="" raw=true >}}contrib/examples/google-workspace-saml/configuration.yaml"
```

## 2. Configure Google Workspace { #configure-google }

Follow Google's [custom SAML app setup](https://knowledge.workspace.google.com/admin/apps/set-up-your-own-custom-saml-app):

1. In **Apps → Web and mobile apps**, add a **custom SAML app**.
2. Download the IdP metadata into this directory as
   `GoogleIDPMetadata.xml`.
3. Enter these service-provider values:

    | Setting | Value |
    | --- | --- |
    | ACS URL | `https://127.0.0.1:8443/login/saml/google/acs` |
    | Entity ID | `https://127.0.0.1:8443/saml/google` |
    | Name ID | Primary email |
    | Name ID format | EMAIL |

4. Leave Google's default assertion signing enabled.
5. Under **Group membership**, select `bifroest-ssh` and set **App attribute**
   to `Groups`. The group value must match `bifroest-ssh` in the example's access rule.
6. Turn the app on for **both** test accounts, including the non-member.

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
3. Sign in with the group member's Google account.
4. Select the two-character code shown in your SSH terminal.

SSH prints **`SAML login successful.`** and disconnects.

Repeat with the non-member in a private browser window; accept the local
certificate warning there too. Google accepts the login, but Bifröst denies
access because the account is not in `bifroest-ssh`.

### Browser { #browser-login }

1. Open [127.0.0.1:8443/#Google](https://127.0.0.1:8443/#Google). If your browser shows a certificate warning, accept it only for this local test.
2. Choose **SAML**.
3. Sign in with the group member's Google account in the same browser profile.

Repeat with the non-member in a private browser window to test denied access.

## 5. Stop {#5-stop}

Press **Ctrl+C** in the Bifröst terminal.
The downloaded files, SSH host key and local session state remain.

## Troubleshooting {#troubleshooting}

| Problem | Check |
| --- | --- |
| Bifröst cannot load the IdP metadata | Save `GoogleIDPMetadata.xml` next to `configuration.yaml`. If its signing certificate has expired, download fresh metadata. |
| Google rejects the app or ACS URL | Enable the app for the test account and copy the HTTPS ACS URL and Entity ID exactly from [step 2](#configure-google), including `127.0.0.1:8443`. |
| Google login succeeds, access denied | Check the `Groups` mapping and exact `bifroest-ssh` membership. Denial is expected for the non-member. |
| Login times out or does not finish | Start a new login. If popups are blocked, use the displayed login link; keep WebUI login in the original browser profile. |

## Next steps {#next-steps}

* Replace `dummy` with a [workload environment](../../reference/environment/index.md), keeping the group access rule.
* Use [trusted TLS or ACME](../../reference/transports/tls/index.md) instead of dummy TLS for deployment.
* Review [SAML authentication lifetimes and logout](../../reference/authorization/saml.md#access-and-logout) before choosing production limits.
