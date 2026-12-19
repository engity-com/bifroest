---
description: A collection of simple data-types used within Bifröst.
toc_depth: 2
title: Data type
heading_title: Data types
heading_id: data-types
---

## Arch (Architecture) { #arch }
Represents an architecture. Here are all values supported where also a distribution of Bifröst is available for. See [distributions](../setup/index.md#downloads) for available values.


A collection of simple data-types used within Bifröst. More complex ones are defined on their dedicated pages.

## Authorized Keys {#authorized-keys}

These are usually files in the home directory of each user, located at `~/.ssh/authorized_keys`. These files are in the format:
```text
[<options> ]<key-type> <encoded-public-key>[ <comment>]
...
```

They contain [SSH Public Keys](#ssh-public-key).

Bifröst supports the following OpenSSH `authorized_keys` options:

| Option | Effect |
| - | - |
| `command="..."` | Replaces shell, command, and subsystem requests with the configured command. The original command is available as `SSH_ORIGINAL_COMMAND`. |
| `environment="NAME=value"` | Adds or replaces an environment variable for the session. May be specified more than once for different names. |
| `expiry-time="..."` | Rejects the key after the configured OpenSSH-compatible timestamp. |
| `from="..."` | Restricts the key to numeric IP addresses, CIDR networks, numeric wildcards, and negated numeric patterns. Hostname patterns are not supported. |
| `restrict` | Disables PTY, port forwarding, and agent forwarding unless individually enabled again. |
| `pty`, `no-pty` | Enables or disables PTY allocation. |
| `port-forwarding`, `no-port-forwarding` | Enables or disables local, dynamic, and reverse port forwarding. |
| `permitopen="host:port"` | Restricts local and dynamic port-forwarding destinations. May be specified more than once. |
| `permitlisten="[host:]port"` | Restricts reverse port-forwarding listeners. May be specified more than once. |
| `agent-forwarding`, `no-agent-forwarding` | Enables or disables access to a forwarded SSH agent. |
| `cert-authority` | Treats the entry as a user certificate authority instead of a directly authorized key. Supported by the `simple` and `local` authorizations. |
| `principals="name,..."` | Further restricts a `cert-authority` entry to certificates containing at least one listed principal. The resolved authorization `remoteName` (by default the requested SSH username) must still be a certificate principal. |

Options not listed above are not supported. A key entry using an unsupported option, such as `tunnel`, `user-rc`, `x11-forwarding`, `no-touch-required`, or `verify-required`, is rejected instead of being treated as unrestricted. `principals` without `cert-authority` is also rejected.

> [!WARNING]
>  Environment variables can change how commands and shells behave. Only configure `environment=` values that you trust, especially variables such as `PATH`, shell startup variables, or dynamic-loader settings.
>

### Client environment for `command=` {#authorized-keys-forced-command-client-environment}

By default, forced commands accept only `TERM`, `COLORTERM`, `NO_COLOR`, and `LANG` from the client environment (SSH or WebSocket). To change this, set `forcedCommandClientVariableAllowed` in the [`local`](authorization/local.md#property-forcedCommandClientVariableAllowed) or [`simple`](authorization/simple.md#property-forcedCommandClientVariableAllowed) authorization. Use `false` to accept none.

The environment's `clientVariableAllowed` can further restrict which client variables are accepted. Server-set variables and `TERM` from PTY requests are unaffected.

### Examples {#examples}
```text
ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIC80lm5FQbbyRUut6RwZJRbxTLO3W4f08ITDi9fA3+jx me@foo.tld
ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAACAQDIGYzqJpPf3shQVGo98xMdl5S4LJmWme3i+sPcYseRrKziAWWGc8xzLUGnRwVe5X5v7J+IaHZ0dpnelylbnDwEvQTX+8gZybcL8RpS6u5dKqmKTv12SqcucpGStQ3O0Ec3MnRKEeMoJXIdqIVxuXxC8863H42KzkBvDjZn4qasF8IOVpGSC4+i93bNKScN6epQYzKcPCmZSSAnZJPgih0y1Z6+yNOJd+6PAFXmhBOh7yU0Ypne9szj/6o3YrPuNUj762CZyjg7ivQI/DvxwnUA2X8dnb2pyD4CGrr6YduWMl2xqUEDerNVaPc+I63QR8gIUYYmAs5uQwrDI4U0aWpC7erLMsNRa8C+YUdX+rV2+lJWSH8/k2NGrT1FoG5PWHmZTIe4juKIlAArzDAE6shauM3j4b4YLhly6mySXxT9m+EPtcrZjdEg76/0FylFUH70dx0Wf7lt50cLQIoXCJVovp/w95J6FVMYACl1y/sbDzmirg2PQkqkrr3MZnNY88jI/OuyZYAHNIjMkbriaFIkFBK4epGhsIIpsArPS8ZGZTQNBrrYWF+pf8JvJ1NaoLP+JKUP/A7l1KsqCKK3sWIRY7u8n8McK0VQMig4duHHtZ+aUGhZd/+m19UG1gg7QPUffZQM0RIPWWcsklrmlvzBqVcxgHXkZOoFqzc9WyewWQ== me-legacy@foo.tld
```

## Docker Pull Credentials {#docker-pull-credentials}
To pull from an OCI/Docker image registry there can be credentials required. In these cases usually they have to be provided in this format.

Bifröst accept them in the following formats:

1. Base64 URL encoded JSON of format `{"username":"<username>","password":"<password>"}` or `{"auth":"<base64 encoded auth token>"}`
2. JSON of format `{"username":"<username>","password":"<password>"}` or `{"auth":"<base64 encoded auth token>"}` ... which will be:
    1. base64 URL encoded by Bifröst. -> result will be as 1.
3. A bare auth token ... which will be:
    1. base64 URL encoded,
    2. put into `{"auth":"<encoded bare auth token>"}` JSON and
    3. finally base64 URL encoded by Bifröst. -> result will be as 1.

## DSA Restriction {#dsa-restriction}
Can be one of:

* `none`
* `all`
* `at-least-1024-bits`
* `at-least-2048-bits`
* `at-least-3072-bits`

## Duration {#duration}
A duration of time of [Go flavor](https://pkg.go.dev/time#ParseDuration). Examples: `300ms`, `6s`, `5m`, `12h` or combined `12h5m6s300ms`.

## ED25519 Restriction {#ed25519-restriction}
Can be one of:

* `none`
* `all`
* `at-least-256-bits`

## ECDSA Restriction {#ecdsa-restriction}
Can be one of:

* `none`
* `all`
* `at-least-256-bits`
* `at-least-384-bits`
* `at-least-521-bits`

## Enforceable { #enforceable }

`Enforceable<T>` adds an optional server-enforced value to type `T`. Without a
prefix, the user may change the value. Prefix it with `!` to prevent changes.
For example, an `Enforceable<Duration>` accepts `10s` or `"!10s"`.
Only properties declared with this wrapper support enforcement.

The marker is read after template evaluation, so templates can decide whether
to enforce the value. The remaining value follows the inner type's rules.
Quote YAML values starting with `!` so they are not interpreted as tags.

## Environment Variable Name { #environment-variable-name }
The name of an environment variable. It has to fulfill the portable ASCII pattern `[A-Za-z_][A-Za-z0-9_]*`.

## Environment Variables { #environment-variables }
A map from [Environment Variable Name](#environment-variable-name) keys to string values. Values can use the template context documented by the property accepting this data type and cannot contain NUL characters.

## Flow Name {#flow-name}
Identifies flows. It has to fulfill the regular expression `[a-z][a-z0-9]+`.

## File Mode {#file-mode}
The permissions to access a file in octal notation. See [Oracles documentation](https://docs.oracle.com/cd/E19504-01/802-5750/6i9g464pv/index.html) for more details.

## File Path {#file-path}
A location of a file on the local file system. Like `/foo/bar`

## GID { #gid }
The identifier of a local group: a `uint32` on Linux, or a textual local SAM group [SID](https://en.wikipedia.org/wiki/Security_Identifier) on Windows (not an Active Directory object GUID).

## Host {#host}
Represents a host(-name), which can be either an [IPv4](https://en.wikipedia.org/wiki/IPv4), [IPv6](https://en.wikipedia.org/wiki/IPv6) or [DNS name](https://en.wikipedia.org/wiki/Domain_Name_System).

## IP Address or Network { #ip-address-or-network }

A numeric IPv4 or IPv6 address, or a network in [CIDR notation](https://en.wikipedia.org/wiki/Classless_Inter-Domain_Routing). DNS names, ports, wildcards and IPv6 zone identifiers are not supported.

Examples: `127.0.0.1`, `::1`, `192.0.2.0/24`, `2001:db8::/32`. IPv6 addresses are written without brackets.

## Kubeconfig {#kubeconfig}
Configuration file in YAML format that defines how to access a Kubernetes cluster. See [official Kubernetes documentation](https://kubernetes.io/docs/concepts/configuration/organize-cluster-access-kubeconfig/) for more details.

## Log Color Mode {#log-color-mode}
Can be one of:

* `auto`
* `always`
* `never`

## Log Format {#log-format}
Can be one of:

* `text`
* `json`

## Log Level {#log-level}
Can be one of:

* `TRACE`
* `DEBUG`
* `INFO`
* `WARN`
* `ERROR`
* `FATAL`

## Net Address {#net-address}
Socket address in format <code>\[&lt;[Host](#host)&gt;]:&lt;port&gt;</code>.

## Os (Operating System) { #os }
Represents an operating system. Here are all values supported where also a distribution of Bifröst is available for. See [distributions](../setup/index.md#downloads) for available values.

## Password {#password}
Represents an encoded or plain password that can be evaluated if it does match a requested one.

## Password Type {#password-type}
Can be one of:

* `plain`
* `bcrypt`

## Public Keys {#public-keys}

A string containing one or more OpenSSH public-key lines. Empty lines and lines beginning with `#` are ignored. Unlike [Authorized Keys](#authorized-keys), these lines cannot contain options. Certificate-authority configuration also rejects certificate lines because each trust anchor must be a plain public key.

```text
ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI... organization-user-ca
ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAACAQ... legacy-user-ca
```

## Pull Policy {#pull-policy}
Can be one of:

* `ifAbsend`: The resource (e.g. an image) is pulled only if it is not already present locally.
* `always`: Everytime a context is crated (for example a new environment) the latest version of the resource will be pulled from the remote registry (for example an image). It does not matter if the resource does already exist or not. No matter if the resource (like images) is based on digest or of the digest is the same, the digest is the same, the corresponding sub-resources will not be pulled.
* `never`: The resource (like an image) has to be present. Otherwise, the process will fail.

## Regex {#regex}
Regular expression of [Go flavor](https://pkg.go.dev/regexp). You can play around with it at [regex.com](https://regex101.com/r/fRdVOl/1).

## RememberMe { #rememberme }

Controls whether a client may be remembered for future logins without repeating password/MFA authentication.

| Value | User choice |
| - | - |
| `forbidden` | Unavailable, including previously saved access. |
| `allowed` | Off by default; users opt in. |
| `allowedAndEnabledByDefault` | On by default; users may opt out. |
| `enforced` | On without opt-out, when technically supported. |

Aliases: `false`, `off`, `no`, `0`, and empty mean `forbidden`; `true`, `on`, `yes`, and `1` mean `allowed`.

In the browser, use **Remember this browser**. For SSH, send `REMEMBER_ME=true` or `REMEMBER_ME=false`, for example `ssh -o SetEnv=REMEMBER_ME=true user@host`. This controls future access, not the current authentication. `enforced` ignores opt-out. Logout, revocation, session expiry and current access restrictions still apply.

## RSA Restriction {#rsa-restriction}
Can be one of:

* `none`
* `all`
* `at-least-1024-bits`
* `at-least-2048-bits`
* `at-least-3072-bits`
* `at-least-4096-bits`

## ML-DSA-44/Ed25519 Restriction {#mldsa44-ed25519-restriction}

* `all`: Allow `ssh-mldsa44-ed25519` when supported by the build.
* `none`: Disallow this key type.

## SSH Ciphers {#ssh-ciphers}
Can be one of:

* `aes128-cbc`
* `3des-cbc`
* `arcfour`
* `arcfour128`
* `arcfour256`
* `chacha20-poly1305@openssh.com`
* `aes128-ctr`
* `aes192-ctr`
* `aes256-ctr`
* `aes128-gcm@openssh.com`
* `aes256-gcm@openssh.com`

## SSH Key Exchange {#ssh-key-exchange}
Can be one of:

* `diffie-hellman-group1-sha1`
* `diffie-hellman-group14-sha1`
* `diffie-hellman-group14-sha256`
* `diffie-hellman-group16-sha512`
* `ecdh-sha2-nistp256`
* `ecdh-sha2-nistp384`
* `ecdh-sha2-nistp521`
* `curve25519-sha256@libssh.org`
* `curve25519-sha256`
* `diffie-hellman-group-exchange-sha1`
* `diffie-hellman-group-exchange-sha256`
* `mlkem768x25519-sha256`

## SSH Message Authentication {#ssh-message-authentication}
Can be one of:

* `hmac-sha1`
* `hmac-sha1-96`
* `hmac-sha2-256`
* `hmac-sha2-512`
* `hmac-sha2-256-etm@openssh.com`
* `hmac-sha2-512-etm@openssh.com`

## SSH Public Key {#ssh-public-key}
The public variant of an [SSH keypair](https://wiki.archlinux.org/title/SSH_keys) of a user.

Please refer to the [good documentation at GitHub how to create SSH (public) keys](https://docs.github.com/de/authentication/connecting-to-github-with-ssh/generating-a-new-ssh-key-and-adding-it-to-the-ssh-agent).

## UID { #uid }
The identifier of a local user: a `uint32` on Linux, or a textual local SAM user [SID](https://en.wikipedia.org/wiki/Security_Identifier on Windows (not an Active Directory object GUID).

## URL {#url}
Represents a classical [URL](https://en.wikipedia.org/wiki/URL) to reference resources (for example) in the internet, like [https://bifroest.engity.org](https://bifroest.engity.org).
