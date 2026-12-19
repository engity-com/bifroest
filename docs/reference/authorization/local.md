---
toc_depth: 4
description: How to authorize an user request via the local user database of the host
  on which Bifröst is running on.
title: Local
heading_title: Local authorization
heading_id: local-authorization
linkTitle: Local
---

Authorizes a user request via the local user database of the host on which Bifröst is running.

> [!NOTE]
>  On Linux, this authorization requires Bifröst to run with root permissions.<br>
>  On Windows, the default [`authorizedKeys`](#property-authorizedKeys) path uses `.user.homeDir`, which requires LocalSystem to resolve the user's profile via S4U. For a custom path without `.user.homeDir`, Bifröst only needs permission to read the file. The Windows local environment also requires LocalSystem to start processes as the local account.
>

## Properties {#properties}

{{% property name="type" typeJSON="{\"title\":\"Authorization Type\"}" required=true defaultJSON="\"local\"" %}}
Has to be set to `local` to enable the local authorization.

{{% property name="rememberMe" typeJSON="{\"title\":\"RememberMe\",\"ref\":\"../data-type.md#rememberme\"}" defaultJSON="\"forbidden\"" %}}
Controls saved browser and SSH access. Resumption requires key-possession proof, the same account name and UID/SID, and current account and access checks. Missing required checks deny resumption; no password is saved or replayed. Registered SSH keys need not appear in `authorized_keys`. Windows requires LocalSystem and local SAM accounts; see [Compatibility](#compatibility).

> [!WARNING]
> Saved access skips repeated password/MFA authentication. With PAM, the `account` stack must enforce the required restrictions; `auth` is not repeated.
>

{{% property name="remoteName" typeJSON="{\"title\":\"string\"}" templateContext="../context/authorization-request.md" templateTitle="Authorization Request" defaultJSON="\"{{.remote.user}}\"" %}}
Account name used for native lookup and credential checks. The original requesting name remains unchanged in flow requirements and audit records. Mapping creates no account and grants no OS rights; see the [example](#login-name-with-an-ssh-suffix).

{{% property name="trustedUserCAs" typeJSON="{\"title\":\"Public Keys\",\"ref\":\"../data-type.md#public-keys\"}" %}}
OpenSSH public keys of certificate authorities that may sign user certificates for existing local users. The resolved `remoteName` must be included in the certificate's principals; by default this is the requesting name.

{{% property name="trustedUserCAsFile" typeJSON="{\"title\":\"File Path\",\"ref\":\"../data-type.md#file-path\",\"args\":[{\"title\":\"Public Keys\",\"ref\":\"../data-type.md#public-keys\"}]}" %}}
Same as [`trustedUserCAs`](#property-trustedUserCAs), but loaded from one file when the authorization is initialized. Both properties can be used together. A configured file must exist, contain at least one valid public key, and be no larger than 4 MiB.

{{% property name="authorizedKeys" typeJSON="{\"title\":\"Array\",\"args\":[{\"title\":\"File Path\",\"ref\":\"../data-type.md#file-path\",\"args\":[{\"title\":\"Authorized Keys\",\"ref\":\"../data-type.md#authorized-keys\"}]}]}" templateContext="../context/authorization-request.md" templateTitle="Authorization Request" defaultJSON="[\"{{.user.homeDir}}/.ssh/authorized_keys\"]" %}}
Contains files with the format of classic [authorized keys](../data-type.md#authorized-keys), in which Bifröst will look for [SSH Public Keys](../data-type.md#ssh-public-key).

Each file must be a regular file no larger than 4 MiB. On Unix, the file and its directories must be owned by root, the Bifröst service account, or the selected user, and must not be writable by other users (root-owned sticky directories are allowed). Symbolic links in the path are rejected.

The request's `.connection` and the selected native [`.user`](../context/local-user.md) are available; `.remote.user` remains the original requesting name.

An entry with the `cert-authority` option treats its key as a user certificate authority for that local user. The optional `principals="..."` option restricts it further. An empty `authorizedKeys` list does not disable certificate authentication through `trustedUserCAs` or `trustedUserCAsFile`.

User certificates must be current, signed by the selected CA, have the resolved `remoteName` as a principal, and contain no critical options. Missing `permit-pty`, `permit-port-forwarding`, or `permit-agent-forwarding` certificate extensions disable the corresponding capability. Authorized-key options can only restrict these capabilities further.

{{% property name="forcedCommandClientVariableAllowed" typeJSON="{\"title\":\"bool\"}" templateContext="../context/client-environment-variable.md" templateTitle="Client Environment Variable" defaultJSON="\"{{ eq .name `TERM` `COLORTERM` `NO_COLOR` `LANG` }}\"" %}}
Evaluated for each client variable when the authenticated public key is restricted by an [`authorized_keys` `command=` option](../data-type.md#authorized-keys-forced-command-client-environment).

{{% property name="password" typeJSON="{\"title\":\"Password\",\"ref\":\"#password\"}" %}}
See [below](#password).

{{% property name="pamService" typeJSON="{\"title\":\"string\"}" defaultJSON="\"<os and edition specific>\"" %}}
If set to a non-empty value, this [PAM](https://wiki.archlinux.org/title/PAM) service will be directly used during the authorization process instead of `/etc/passwd` and `/etc/shadow`.

Login must pass PAM authentication and account checks. Bifröst does not change passwords or open PAM sessions.

#### Default settings {#default-settings}

##### Linux Extended {#property-pamService-linux-extended}

On [Linux Extended](../../setup/linux.md#extended), the default is `bifroest`.

Native Extended packages (DEB, COPR RPM, GitHub release RPM and Arch) install a basic profile at `/etc/pam.d/bifroest`.

For TGZ/manual installations, install the matching profile from [`contrib/packages/linux`](https://github.com/engity-com/bifroest/tree/main/contrib/packages/linux) with root ownership and mode `0644`, or select an existing service such as `pamService: sshd`.

##### macOS {#property-pamService-macos}

On [macOS Generic](../../setup/macos.md#generic), the default is `sshd`.

##### Everything else {#property-pamService-else}

Defaults to `""`. Non-empty values cause an error.

## Password {#password}

* On Linux, passwords are validated via `/etc/passwd` and `/etc/shadow` when [`pamService`](#property-pamService) is empty, or via PAM when it is set.
  Without PAM, an expired password or one requiring a change cannot be used to log in; Bifröst does not change passwords.
* On macOS, a non-empty PAM service is required; there is no local password-repository fallback.
* On Windows, password and keyboard-interactive authentication validate the password of an existing **local SAM account**. Windows account restrictions (such as disabled accounts or denied network logon) still apply. Domain and Microsoft Entra accounts are not supported by `local` authorization.

### Properties { #password-properties}

{{% property name="allowed" typeJSON="{\"title\":\"bool\"}" idPrefix="password-" heading="4" templateContext="../context/authorization-request.md#password" templateTitle="Context Password Authorization Request" defaultJSON="true" %}}
If `true`, the user is allowed to use passwords via classic password authentication.

{{% property name="interactiveAllowed" typeJSON="{\"title\":\"bool\"}" idPrefix="password-" heading="4" templateContext="../context/authorization-request.md#interactive" templateTitle="Context Interactive Authorization Request" defaultJSON="true" %}}
If `true`, the user is allowed to use passwords via interactive authentication.

{{% property name="emptyAllowed" typeJSON="{\"title\":\"bool\"}" idPrefix="password-" heading="4" templateContext="../context/authorization-request.md" templateTitle="Context * Authorization Request" defaultJSON="false" %}}
If `true`, the user is allowed to use empty passwords.

> [!DANGER]
>  Allowing empty passwords is not recommended.
>

## Context {#context}

This authorization will produce a context of type [Authorization Local](../context/authorization.md#local).

## Examples {#examples}

### Using OpenSSH Certificates {#using-openssh-certificates}

```yaml
type: local
rememberMe: allowedAndEnabledByDefault
trustedUserCAsFile: /etc/engity/bifroest/trusted-user-cas
authorizedKeys:
  - "{{.user.homeDir}}/.ssh/authorized_keys"
```

### Using Local accounts {#using-local-accounts}

```yaml
flows:
  - name: local
    authorization:
      type: local
      rememberMe: allowedAndEnabledByDefault
    environment:
      type: local
      name: '{{ .authorization.user.name }}'
      uid: '{{ .authorization.user.uid }}'
```

### RememberMe with PAM {#rememberme-with-pam}

Use an existing PAM service whose account stack enforces the required access restrictions:

```yaml
type: local
rememberMe: allowedAndEnabledByDefault
pamService: bifroest
```

### Login name with an SSH suffix {#login-name-with-an-ssh-suffix}

Authenticate SSH login `foo@bar` as the existing account `foo`, while keeping HTTP login names unchanged:

```yaml
type: local
rememberMe: allowedAndEnabledByDefault
remoteName: >
  {{- if eq .connection.transport "ssh" -}}
    {{- regexReplaceAll "@[^@]+$" .remote.user "" -}}
  {{- else -}}
    {{- .remote.user -}}
  {{- end -}}
```

[Flow requirements](../flow.md#requirement) still match the original name: use `requirement.ssh.includedRequestingName: '@bar$'` for this suffix and, for example, `requirement.http.includedSlug: '^docker$'` for the browser link. Connect with `ssh -l 'foo@bar' bifroest.example.org`, or open `/#docker` and enter `foo`.

## Compatibility {#compatibility}

| Feature | {{% dist os="linux" %}} | {{% dist os="darwin" %}} | {{% dist os="windows" %}} |
| - | - | - | - |
| [PAM](#property-pamService) | {{< compatibility-editions generic="false" extended="true" os="linux" >}} | {{< compatibility-editions generic="true" extended="none" os="darwin" >}} | {{< compatibility-editions generic="false" extended="none" os="windows" >}} |
| [Password/interactive RememberMe without PAM](#property-rememberMe) | {{< compatibility-editions generic="true" extended="true" os="linux" >}} | {{< compatibility-editions generic="false" extended="none" os="darwin" >}} | {{< compatibility-editions generic="true" extended="none" os="windows" >}} |
| [RememberMe with PAM](#property-rememberMe) | {{< compatibility-editions generic="false" extended="true" os="linux" >}} | {{< compatibility-editions generic="false" extended="none" os="darwin" >}} | {{< compatibility-editions generic="false" extended="none" os="windows" >}} |
| <span class="else-ref">anything else</span> | {{< compatibility-editions generic="true" extended="true" os="linux" >}} | {{< compatibility-editions generic="true" extended="none" os="darwin" >}} | {{< compatibility-editions generic="true" extended="none" os="windows" >}} |
