---
description: Run sessions as local users on the Bifröst host.
toc_depth: 4
title: Local
heading_title: Local environment
heading_id: local-environment
linkTitle: Local
---

Run SSH or browser sessions as local users on the Bifröst host. Use existing accounts or optionally create, update and remove them.

## Configuration {#configuration}

{{% property name="type" typeJSON="{\"title\":\"Environment Type\"}" heading="3" required=true defaultJSON="\"local\"" %}}
Must be `local`.

### Account { #account}

{{% property name="name" typeJSON="{\"title\":\"string\"}" heading="4" requirement="account" templateContext="../context/authorization-request.md" templateTitle="Authorization Request" %}}
Local account name. `name` or `uid` is required. On Windows, use a bare local SAM name, not a domain-qualified name or an email address. On Unix, an empty name means no name requirement if `uid` is provided.

{{% property name="uid" typeJSON="{\"title\":\"UID\",\"ref\":\"../data-type.md#uid\"}" heading="4" requirement="account" templateContext="../context/authorization-request.md" templateTitle="Authorization Request" %}}
Desired [user identifier](../data-type.md#uid). On Unix this is the numeric UID. On Windows, it selects an existing local account or checks that `name` resolves to the expected SID. Windows assigns SIDs itself: a missing account cannot be created with an explicitly specified `uid`.

{{% property name="displayName" typeJSON="{\"title\":\"string\"}" heading="4" requirement="account" templateContext="../context/authorization-request.md" templateTitle="Authorization Request" %}}
Desired display name: Linux GECOS, macOS Directory Services real name, or Windows SAM full name. On Windows, an omitted value leaves an existing name unchanged.

{{% property name="group" typeJSON="{\"title\":\"Group\",\"ref\":\"#group\"}" heading="4" requirement="account" %}}
**Unix only.** Desired primary group. Windows has no primary `group` property.

{{% property name="groups" typeJSON="{\"title\":\"Array\",\"args\":[{\"title\":\"Group\",\"ref\":\"#group\"}]}" heading="4" requirement="account" %}}
Supplementary group requirements, each with a `name` and/or [`gid`](../data-type.md#gid). Linux and macOS ensure the configured group set. Windows adds direct memberships in local aliases without removing other memberships. Windows accepts local groups by name or SID, but not domain groups or protected BUILTIN aliases.

{{% property name="shell" typeJSON="{\"title\":\"File Path\",\"ref\":\"../data-type.md#file-path\"}" heading="4" requirement="account" templateContext="../context/authorization-request.md" templateTitle="Authorization Request" defaultJSON="\"/bin/sh\"" %}}
**Unix only.** Shell stored on the account. Session-only overrides are available through `shellCommand` and `execCommandPrefix` below.

{{% property name="homeDir" typeJSON="{\"title\":\"File Path\",\"ref\":\"../data-type.md#file-path\"}" heading="4" requirement="account" templateContext="../context/authorization-request.md" templateTitle="Authorization Request" defaultJSON="\"<os specific>\"" %}}
**Unix only.** Account home directory. The default is `/home/<user.name>` on Linux and `/Users/<user.name>` on macOS. `directory` below changes only the session's working directory.

On macOS, a managed home must be below a top-level directory, for example `/Users/alice`; a top-level path such as `/Users` is rejected. Bifröst also rejects homes that overlap another local account's home through nesting, case aliases or symlinked parents. Taking over or changing ownership of an existing home fails if its tree contains symlinks, multiply linked files or special files.

{{% property name="skel" typeJSON="{\"title\":\"File Path\",\"ref\":\"../data-type.md#file-path\"}" heading="4" requirement="account" templateContext="../context/authorization-request.md" templateTitle="Authorization Request" defaultJSON="\"<os specific>\"" %}}
Source for initial files, used only when Bifröst creates an account. Linux and macOS copy it into the new home directory. Windows copies its contents into the newly created Windows profile as that user, inheriting profile permissions; existing files are never replaced. Use an administrator-controlled source without symlinks, junctions or other reparse points. A failed Windows copy can leave partial content; Bifröst attempts to disable the incomplete account for operator repair.

The default depends on the platform:

* Linux: `/etc/skel`.
* macOS: None.
* Windows: None.

### Account Management {#account-management}

{{% property name="createIfAbsent" typeJSON="{\"title\":\"bool\"}" heading="4" templateContext="../context/authorization-request.md" templateTitle="Authorization Request" defaultJSON="false" %}}
Create a missing account and enroll it in `managedGroup`. Its template has no `.user`. Without it, a missing account is rejected.

{{% property name="updateIfDifferent" typeJSON="{\"title\":\"bool\"}" heading="4" templateContext="../context/local-environment.md" templateTitle="Local Environment" defaultJSON="false" %}}
Update or adopt an existing account and enroll it in `managedGroup`. The template sees the account **before** any changes.

* Linux and macOS: ensure the configured account and group requirements. Updating an existing account by `uid` alone is rejected; set `name` explicitly when using `updateIfDifferent`. UID-only lookups without updates remain supported.
* Windows: update `displayName` and add configured group memberships.
* Both management options `false`: use existing accounts without checking other requirements. On Unix, `createIfAbsent: true` still checks existing accounts without modifying them.

On macOS, Bifröst mutates only records in the local `/Local/Default` Directory Services node. Network and domain identities can be resolved for use but are never modified or deleted. Newly created accounts receive no local password from Bifröst; PAM continues to validate credentials that were provisioned externally.

##### Examples {#examples}

```yaml
## Update only accounts that already belong to the management group.
updateIfDifferent: "{{ .user.managed }}"
```

Set `updateIfDifferent: true` to permit adopting an existing, unmarked account.

{{% property name="managedGroup" typeJSON="{\"title\":\"string\"}" heading="4" defaultJSON="\"bifroest-managed\"" %}}
Static local group that sets [`.user.managed`](../context/local-user.md#property-managed). Membership remains visible if the session repository is lost. It does not restrict an explicitly enabled `deleteOnDispose` or `killProcessesOnDispose`.

{{% property name="manageSystemUsers" typeJSON="{\"title\":\"bool\"}" heading="4" templateContext="../context/authorization-request.md" templateTitle="Authorization Request" defaultJSON="false" %}}
Explicitly permit management and cleanup of Unix UID 0 or protected Windows accounts such as the built-in Administrator. Unix does **not** automatically classify other service UIDs as system users; use the [Local Environment context](../context/local-environment.md) in the cleanup templates to restrict them. `manageSystemUsers` itself has no `.user` and should be enabled only deliberately.

The cleanup switches under [Dispose](#dispose) are top-level properties of `local`, not a nested `dispose` object.

### Session {#session}

For both Unix PTYs and Windows ConPTY, closing SSH standard input alone does not generate a terminal EOF. An interactive program may continue waiting for input; use a non-PTY session for commands that need pipe EOF, or close the session explicitly.

For non-PTY commands and SFTP, after the process exits Bifröst waits up to two seconds for outstanding stdout and stderr forwarding. A write blocked beyond that limit yields a task error and failure audit instead of the process's exit code, even if the SSH client later resumes reading. Remaining output can be lost. This bounded drain prevents a permanently stalled client from holding the session open indefinitely; closing or canceling the session remains independent of that client's write.

{{% property name="loginAllowed" typeJSON="{\"title\":\"bool\"}" heading="4" templateContext="../context/authorization-request.md" templateTitle="Authorization Request" defaultJSON="true" %}}
Whether this authorization may use the environment.

{{% property name="privilegeLevel" typeJSON="{\"title\":\"standard | full\"}" heading="4" templateContext="../context/environment.md" templateTitle="Environment" defaultJSON="\"standard\"" %}}
**Windows only.** Select the privileges of session processes, including shells, commands, ConPTY relays and SFTP:

* `standard`: create a restricted user token. Privileged local groups (including Administrators and Power Users) become deny-only; privileges other than `SeChangeNotifyPrivilege` are removed. Integrity is capped at Medium, never raised. A failed restriction or verification rejects the process start; Bifröst never falls back to full rights.
* `full`: use the account's full S4U token. Administrators start with administrative rights without an additional UAC prompt; standard accounts do not gain administrator rights.

The account SID, profile and actual group memberships remain unchanged. This setting does not affect service privileges or account/profile management, and is not a sandbox against permissions granted directly to the user or through other groups.

Templates are evaluated for each authorized execution before logon, using the current environment context (including `.authorization` and `.connection`). The rendered value, ignoring surrounding whitespace, must be exactly `standard` or `full`. Missing fields, evaluation errors, empty results and unknown values reject the process start; no result is cached across connections or tasks.

```yaml
privilegeLevel: '{{ if eq .authorization.user.name "maintenance" }}full{{ else }}standard{{ end }}'
```

A restricted S4U token is not a normal UAC split token; Windows may still report its elevation metadata as elevated despite the removed administrative permissions. Windows `sudo` and PowerShell `-Verb RunAs` are not supported elevation paths from this headless session. Deliberate administration needs a separately authorized path, such as a new connection through a flow with `privilegeLevel: full`. System-wide UAC settings are not changed.

{{% property name="variables" typeJSON="{\"title\":\"Environment Variables\",\"ref\":\"../data-type.md#environment-variables\"}" heading="4" templateContext="../context/authorization-request.md" templateTitle="Authorization Request" %}}
Variables for commands and shells. Bifröst-generated identity variables take precedence; names are case-insensitive on Windows.

{{% property name="clientVariableAllowed" typeJSON="{\"title\":\"bool\"}" heading="4" templateContext="../context/client-environment-variable.md" templateTitle="Client Environment Variable" defaultJSON="true" %}}
Limits client-supplied variables for shell, command, and subsystem sessions (including SFTP).

<h5 id="property-clientVariableAllowed-examples">Example</h5>

Accept only terminal and locale preferences:

```yaml
clientVariableAllowed: "{{ eq .name `TERM` `COLORTERM` `NO_COLOR` `LANG` }}"
```

{{% property name="banner" typeJSON="{\"title\":\"string\"}" heading="4" templateContext="../context/authorization-request.md" templateTitle="Authorization Request" defaultJSON="\"\"" %}}
Text displayed on connection.

{{% property name="shellCommand" typeJSON="{\"title\":\"Array\",\"args\":[{\"title\":\"string\"}]}" heading="4" templateContext="../context/authorization-request.md" templateTitle="Authorization Request" defaultJSON="\"<os specific>\"" %}}
Command and arguments for an interactive shell. An explicit command does not change the stored account shell.

The default depends on the platform:

* Linux and macOS: `[<user's shell>]`
* Windows: `[%COMSPEC%]` (in most cases: `COMSPEC=cmd.exe`)

{{% property name="execCommandPrefix" typeJSON="{\"title\":\"Array\",\"args\":[{\"title\":\"string\"}]}" heading="4" templateContext="../context/authorization-request.md" templateTitle="Authorization Request" defaultJSON="\"<os specific>\"" %}}
Command and arguments prepended to a non-interactive command. The requested command is appended as one argument when a prefix is configured.

The default depends on the platform:

* Linux and macOS: `[<user's shell>, -c]`
* Windows: `[%COMSPEC%, /C]` (in most cases: `COMSPEC=cmd.exe`)

{{% property name="directory" typeJSON="{\"title\":\"File Path\",\"ref\":\"../data-type.md#file-path\"}" heading="4" templateContext="../context/authorization-request.md" templateTitle="Authorization Request" defaultJSON="\"<user's home>\"" %}}
Working directory for sessions. Defaults to the account home on Unix or profile directory on Windows. If configured, it must exist and be a directory; it does not change the account home or the destination of `skel`.

{{% property name="portForwardingAllowed" typeJSON="{\"title\":\"bool\"}" heading="4" templateContext="../context/authorization-request.md" templateTitle="Authorization Request" defaultJSON="true" %}}
Allow SSH port forwarding, subject to authorized-key policy. Reverse listeners bind on the Bifröst host; an explicit `*` can expose the listener beyond loopback. On Linux, unprivileged users cannot request reverse listeners on ports `1` through `1023`. Windows outbound forwarding uses the Bifröst process identity.

### Dispose { #dispose}

{{% property name="deleteOnDispose" typeJSON="{\"title\":\"bool\"}" heading="4" templateContext="../context/local-environment.md" templateTitle="Local Environment" defaultJSON="false" %}}
If this evaluates to `true`, the account is deleted when its environment is disposed.

* Protected accounts require [`manageSystemUsers: true`](#property-manageSystemUsers).
* Deletion waits until no other active session in the same repository uses the account.
* Pending deletion survives restarts in the session token. Unreadable sessions or a changed [UID](../data-type.md#uid) block deletion.
* Independent instances with separate repositories cannot see each other's sessions. Losing the repository also loses automatic cleanup.

##### Examples {#examples_1}

```yaml
## Automatically deleted by Bifröst managed user/accounts,
## but no other user/account.
deleteOnDispose: "{{ .user.managed }}"
```

{{% property name="deleteHomeTogetherWithUser" typeJSON="{\"title\":\"bool\"}" heading="4" templateContext="../context/local-environment.md" templateTitle="Local Environment" defaultJSON="true" %}}

If this property is `true` and [`deleteOnDispose`](#property-deleteOnDispose) actually deletes the account, remove its home/profile too.

* Linux and macOS: the stored path must match, must not be the filesystem root or a shared home, and must be owned by the account. macOS also rejects top-level homes and canonical or nested overlap with another local account's home.
* Windows: profile cleanup follows account deletion; a failed cleanup remains pending for retry.

{{% property name="killProcessesOnDispose" typeJSON="{\"title\":\"bool\"}" heading="4" templateContext="../context/local-environment.md" templateTitle="Local Environment" defaultJSON="\"{{ .user.managed }}\"" %}}

If `true`, terminate the account's processes after the last active Bifröst session for that account has been disposed and its connections have ended, independently of account deletion. A pending kill survives in the session token. The kill is account-wide and can still affect processes started outside Bifröst under the same identity.

* On Unix, if process cleanup is pending and the account disappears or changes identity, processes are not killed using its old [UID](../data-type.md#uid). Bifröst logs a warning and releases the pending session token once no active session remains; operators must inspect any leftover processes and files manually.
* On Windows, an unidentifiable process blocks cleanup.
* Unreadable sessions or a missing session coordinator block a pending kill instead of assuming no other session is active.
* Completed process cleanup is recorded in the session token and is not repeated while deletion is pending.

##### Examples {#examples_2}

###### Automatically kill all Biföst manged account's processes {#automatically-kill-all-bifost-manged-accounts-processes}
```yaml
killProcessesOnDispose: "{{ .user.managed }}"
```

###### Automatically kill account's processes {#automatically-kill-accounts-processes}
```yaml
killProcessesOnDispose: true
```

## Group { #group}

{{% property name="name" typeJSON="{\"title\":\"string\"}" idPrefix="group-" heading="3" templateContext="../context/authorization-request.md" templateTitle="Authorization Request" %}}
Name of a Unix group or local Windows alias.

{{% property name="gid" typeJSON="{\"title\":\"GID\",\"ref\":\"../data-type.md#gid\"}" idPrefix="group-" heading="3" templateContext="../context/authorization-request.md" templateTitle="Authorization Request" %}}
[Group identifier](../data-type.md#gid). On Windows, a specified name and GID must resolve to the same local group; Windows cannot assign an arbitrary SID to a newly created group.


## Requirements {#requirements}

- On Linux and macOS, changing local accounts or impersonating a different user requires appropriate privileges, usually root. macOS account mutation is limited to the local `/Local/Default` Directory Services node.
- On Windows, session processes require LocalSystem and an existing or explicitly managed local SAM account. S4U does not provide credentials for remote shares or EFS. See [Windows service installation](../cli/service/install.md).
- Windows interactive PTYs require Windows 10 1809 or Windows Server 2019 or later. Older versions support non-PTY commands and SFTP. The session account needs a writable `%TEMP%`; application-control policies must permit Bifröst's bundled ConPTY library there.
- In Windows containers, accounts and required native APIs must be available inside the container. The default Nano Server entrypoint is not a LocalSystem service; local process startup requires a service-based configuration.

## Examples {#examples_3}

### Existing local account {#existing-local-account}

```yaml
type: local
name: "{{.authorization.user.name}}" # Linux local authorization
```

### OIDC with managed Unix users {#oidc-with-managed-unix-users}

The following OIDC examples require an administrator-assigned `local_user` claim
from a trusted issuer, restricted to accounts this flow may manage. A subject or
email address is not automatically a suitable local account name. Existing
unmarked accounts are not adopted by these examples.

```yaml
type: local
name: "{{.authorization.idToken.local_user}}"
displayName: "{{.authorization.idToken.name}}"
groups:
  - name: oidc
createIfAbsent: true
updateIfDifferent: "{{.user.managed}}"
deleteOnDispose: "{{.user.managed}}"
```

### OIDC with managed Windows users {#oidc-with-managed-windows-users}

```yaml
type: local
name: "{{.authorization.idToken.local_user}}"
groups:
  - name: oidc
skel: 'C:\bootstrap-profile'
createIfAbsent: true
updateIfDifferent: "{{.user.managed}}" # Do not adopt an unmarked account.
deleteOnDispose: "{{.user.managed}}"
```

## Compatibility {#compatibility}

| {{% dist os="linux" %}} | {{% dist os="darwin" %}} | {{% dist os="windows" %}} |
| - | - | - |
| {{< compatibility-editions generic="true" extended="true" os="linux" >}} | {{< compatibility-editions generic="true" extended="none" os="darwin" >}} | {{< compatibility-editions generic="true" extended="none" os="windows" >}} |
