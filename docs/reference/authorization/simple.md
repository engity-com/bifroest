---
toc_depth: 4
description: How to simply authorize a requesting user with Bifröst.
title: Simple
heading_title: Simple authorization
heading_id: simple-authorization
linkTitle: Simple
---

Authorizes a user request via stored credentials.

## Properties {#properties}

{{% property name="type" typeJSON="{\"title\":\"Authorization Type\"}" required=true defaultJSON="\"simple\"" %}}
Has to be set to `simple` to enable simple authorization.

{{% property name="rememberMe" typeJSON="{\"title\":\"RememberMe\",\"ref\":\"../data-type.md#rememberme\"}" defaultJSON="\"forbidden\"" %}}
Controls saved browser and SSH access. Current entry and key restrictions still apply.

{{% property name="remoteName" typeJSON="{\"title\":\"string\"}" templateContext="../context/authorization-request.md" templateTitle="Authorization Request" defaultJSON="\"{{.remote.user}}\"" %}}
Name used to select an entry before checking credentials. The original requesting name remains unchanged in flow requirements and audit records; see the [example](#login-name-with-an-ssh-suffix).

{{% property name="trustedUserCAs" typeJSON="{\"title\":\"Public Keys\",\"ref\":\"../data-type.md#public-keys\"}" %}}
OpenSSH public keys of certificate authorities that may sign user certificates for every entry in this authorization. The resolved `remoteName` must be included in the certificate's principals; without a custom mapping this is the requested SSH username.

{{% property name="trustedUserCAsFile" typeJSON="{\"title\":\"File Path\",\"ref\":\"../data-type.md#file-path\",\"args\":[{\"title\":\"Public Keys\",\"ref\":\"../data-type.md#public-keys\"}]}" %}}
Same as [`trustedUserCAs`](#property-trustedUserCAs), but loaded from one file when the authorization is initialized. Both properties can be used together. A configured file must exist, contain at least one valid public key, and be no larger than 4 MiB.

{{% property name="entries" typeJSON="{\"title\":\"Array\",\"args\":[{\"title\":\"Entry\",\"ref\":\"#entry\"}]}" %}}
Each entry will be inspected to check if a remote user should be authorized.

{{% property name="forcedCommandClientVariableAllowed" typeJSON="{\"title\":\"bool\"}" templateContext="../context/client-environment-variable.md" templateTitle="Client Environment Variable" defaultJSON="\"{{ eq .name `TERM` `COLORTERM` `NO_COLOR` `LANG` }}\"" %}}
Evaluated for each client variable when the authenticated public key is restricted by an [`authorized_keys` `command=` option](../data-type.md#authorized-keys-forced-command-client-environment).

## Entry {#entry}

One of the following properties normally has to match in combination with [`name`](#entry-property-name):

* [`authorizedKeys`](#entry-property-authorizedKeys)
* [`authorizedKeysFile`](#entry-property-authorizedKeysFile)
* [`password`](#entry-property-password)
* [`passwordFile`](#entry-property-passwordFile)

An entry containing only `name` can additionally be authenticated by a user certificate signed by [`trustedUserCAs`](#property-trustedUserCAs) or [`trustedUserCAsFile`](#property-trustedUserCAsFile).

### Properties { #entry-properties }

{{% property name="name" typeJSON="{\"title\":\"string\"}" idPrefix="entry-" heading="4" required=true %}}
Account name matched against the resolved [`remoteName`](#property-remoteName),
using the existing case-insensitive simple-entry lookup.

Like: `ssh <name>@my-great-domain.tld` to match this entry.

{{% property name="authorizedKeys" typeJSON="{\"title\":\"Authorized Keys\",\"ref\":\"../data-type.md#authorized-keys\"}" idPrefix="entry-" heading="4" %}}
Contains [SSH Public Keys](../data-type.md#ssh-public-key) in the format of classic [authorized keys](../data-type.md#authorized-keys).

An entry with the `cert-authority` option treats its key as a user certificate authority for this simple entry. The optional `principals="..."` option restricts it further.

{{% property name="authorizedKeysFile" typeJSON="{\"title\":\"File Path\",\"ref\":\"../data-type.md#file-path\",\"args\":[{\"title\":\"Authorized Keys\",\"ref\":\"../data-type.md#authorized-keys\"}]}" idPrefix="entry-" heading="4" %}}
Similar to [`authorizedKeys`](#entry-property-authorizedKeys), but in a dedicated file.

{{% property name="password" typeJSON="{\"title\":\"Password\",\"ref\":\"../data-type.md#password\"}" idPrefix="entry-" heading="4" %}}
Password (if user uses interactive or password authentication method) to be evaluated against.

{{% property name="passwordFile" typeJSON="{\"title\":\"File Path\",\"ref\":\"../data-type.md#file-path\",\"args\":[{\"title\":\"Password\",\"ref\":\"../data-type.md#password\"}]}" idPrefix="entry-" heading="4" %}}
Same as [`password`](#entry-property-password), but is receiving the value from this file.

If both properties are defined and have values, [`password`](#entry-property-password) will be used.

{{% property name="createPasswordFileIfAbsentOfType" typeJSON="{\"title\":\"Password Type\",\"ref\":\"../data-type.md#password-type\"}" idPrefix="entry-" heading="4" %}}
If this property is provided and [`passwordFile`](#entry-property-passwordFile) is defined, but does not exist, a random password of this type is generated when the authorization is initialized during normal process startup. Merely loading or validating the configuration does not create the file. Live-reload candidate preparation also refuses credential creation: provision the file beforehand or restart. Rejected candidates never replace an empty password file or delete a provisioned credential.

The result will be printed into the startup logs of Bifröst.

This feature usually only makes sense for cases where you want to create dummy configurations of Bifröst to demonstrate some functionality, like we're utilizing it in our demonstration configurations: [contrib/configurations/simple-inside-docker.yaml]({{< repository-url file="contrib/configurations/simple-inside-docker.yaml" raw=false >}}).

## Context {#context}

This authorization will produce a context of type [Authorization Simple](../context/authorization.md#simple).

## Examples {#examples}

1. Using [plain password](#entry-property-password):
   ```yaml
   type: simple
   rememberMe: allowedAndEnabledByDefault
   entries:
     - name: foo
       password: plain:bar
   ```
2. Using [authorized keys](#entry-property-authorizedKeys):
   ```yaml
   type: simple
   rememberMe: allowedAndEnabledByDefault
   entries:
     - name: foo
       authorizedKeys: |
          ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIC80lm5FQbbyRUut6RwZJRbxTLO3W4f08ITDi9fA3+jx foo@foo.tld
    ```
3. Using an OpenSSH user certificate authority:
   ```yaml
   type: simple
   rememberMe: allowedAndEnabledByDefault
   trustedUserCAs: |
     ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleOrganizationCA
   entries:
     - name: foo
   ```

User certificates must be current, signed by the selected CA, have the resolved `remoteName` as a principal, and contain no critical options. Missing `permit-pty`, `permit-port-forwarding`, or `permit-agent-forwarding` certificate extensions disable the corresponding capability. Authorized-key options can only restrict these capabilities further.

### Login name with an SSH suffix {#login-name-with-an-ssh-suffix}

Authenticate SSH login `foo@bar` against entry `foo`, while keeping HTTP login names unchanged:

```yaml
type: simple
rememberMe: allowedAndEnabledByDefault
remoteName: >
  {{- if eq .connection.transport "ssh" -}}
    {{- regexReplaceAll "@[^@]+$" .remote.user "" -}}
  {{- else -}}
    {{- .remote.user -}}
  {{- end -}}
entries:
  - name: foo
    passwordFile: /etc/engity/bifroest/passwords/foo
```

[Flow requirements](../flow.md#requirement) still match the original name: use `requirement.ssh.includedRequestingName: '@bar$'` for this suffix and, for example, `requirement.http.includedSlug: '^docker$'` for the browser link. Connect with `ssh -l 'foo@bar' bifroest.example.org`, or open `/#docker` and enter `foo`. Sharing credentials across flows does not merge their sessions.

## Compatibility {#compatibility}

| {{% dist os="linux" %}} | {{% dist os="darwin" %}} | {{% dist os="windows" %}} |
| - | - | - |
| {{< compatibility-editions generic="true" extended="true" os="linux" >}} | {{< compatibility-editions generic="true" extended="none" os="darwin" >}} | {{< compatibility-editions generic="true" extended="none" os="windows" >}} |
