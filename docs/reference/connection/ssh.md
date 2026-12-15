---
description: Defines the behavior of the SSH protocol for a user who is connecting
  to Bifröst.
title: SSH
heading_title: SSH connection
heading_id: ssh-connection
linkTitle: SSH
---

Defines the behavior of the SSH protocol for a user who is connecting to Bifröst.

## Configuration {#configuration}

{{% property name="enabled" typeJSON="{\"title\":\"bool\"}" defaultJSON="true" %}}
Enable direct TCP listeners. Set to `false` to use only [SSH over HTTPS/WSS](http/index.md#ssh-tunnel). SSH authentication and session settings below still apply to tunnels.

{{% property name="addresses" typeJSON="{\"title\":\"Array\",\"args\":[{\"title\":\"Net Address\",\"ref\":\"../data-type.md#net-address\"}]}" defaultJSON="[\":22\"]" %}}
To which address the service will bind and listen to.

{{% property name="keys" typeJSON="{\"title\":\"Keys\",\"ref\":\"#keys\"}" %}}
See [below](#keys).

{{% property name="messages" typeJSON="{\"title\":\"Messages\",\"ref\":\"#messages\"}" %}}
See [below](#messages).

{{% property name="idleTimeout" typeJSON="{\"title\":\"Duration\",\"ref\":\"../data-type.md#duration\"}" defaultJSON="\"10m\"" %}}
For how long a connection can be idle before it will forcibly be closed. The client can send keep-alive packets to extend the idle time. `0` disables this timeout.

{{% property name="maxTimeout" typeJSON="{\"title\":\"Duration\",\"ref\":\"../data-type.md#duration\"}" defaultJSON="0" %}}
The maximum duration a connection can be open before it will forcibly be closed, regardless of whether it is active. `0` disables this timeout.

{{% property name="gracefulShutdownTimeout" typeJSON="{\"title\":\"Duration\",\"ref\":\"../data-type.md#duration\"}" defaultJSON="\"30s\"" %}}
How long Bifröst waits for active SSH connections and their handlers to finish after shutdown starts and the listeners have been closed. Remaining connections are forcibly closed when this single time budget expires. Shared resources remain open until their handlers have finished cleanup. `0` disables waiting and closes connections immediately.

{{% property name="handshakeTimeout" typeJSON="{\"title\":\"Duration\",\"ref\":\"../data-type.md#duration\"}" defaultJSON="\"2m\"" %}}
The maximum duration from accepting a connection until successful SSH authentication. `0` disables this timeout.

{{% property name="sessionRequestTimeout" typeJSON="{\"title\":\"Duration\",\"ref\":\"../data-type.md#duration\"}" defaultJSON="\"30s\"" %}}
How long an accepted session channel may wait for its initial shell, exec, or subsystem request. When the timeout expires, only the idle session channel is closed; the SSH connection and active sibling channels remain available. `0` disables this timeout.

{{% property name="maxAuthTries" typeJSON="{\"title\":\"uint8\"}" defaultJSON="6" %}}
How many authentication attempts a client can make before the connection is rejected. `0` disables this limit.

{{% property name="maxConnections" typeJSON="{\"title\":\"uint32\"}" defaultJSON="255" %}}
The maximum number of parallel connections on this service. Every additional connection is rejected.

{{% property name="maxStartupsStart" typeJSON="{\"title\":\"uint16\"}" defaultJSON="10" %}}
The number of concurrent unauthenticated connections accepted before random early dropping starts. `0` starts the early-drop calculation with the first unauthenticated connection. This setting has no effect when `maxStartupsFull` is `0`.

{{% property name="maxStartupsRate" typeJSON="{\"title\":\"uint8\"}" defaultJSON="30" %}}
The initial probability, in percent, of dropping a new unauthenticated connection after `maxStartupsStart` is reached. It must be between `0` and `100`; the probability increases toward `100` as `maxStartupsFull` is approached.

{{% property name="maxStartupsFull" typeJSON="{\"title\":\"uint16\"}" defaultJSON="100" %}}
The hard limit for concurrent unauthenticated connections per SSH listener. When greater than `0`, it must be greater than or equal to `maxStartupsStart`. `0` disables the complete pre-authentication connection limit.

{{% property name="maxSessionsPerConnection" typeJSON="{\"title\":\"uint16\"}" defaultJSON="10" %}}
The maximum number of active SSH session channels per connection. `0` disables this limit.

{{% property name="maxChannelsPerConnection" typeJSON="{\"title\":\"uint16\"}" defaultJSON="64" %}}
The maximum number of active SSH channels of all supported types per connection. `0` disables this limit.

{{% property name="maxReverseForwardsPerConnection" typeJSON="{\"title\":\"uint16\"}" defaultJSON="16" %}}
The maximum number of active reverse-forward listeners per connection. `0` disables this limit.

{{% property name="maxChannels" typeJSON="{\"title\":\"uint16\"}" defaultJSON="64" %}}
The maximum number of active SSH channels across all connections handled by one SSH listener. `0` disables this limit.

{{% property name="maxReverseForwards" typeJSON="{\"title\":\"uint16\"}" defaultJSON="256" %}}
The maximum number of active reverse-forward listeners across all connections handled by one SSH listener. `0` disables this limit.

{{% property name="unauthenticatedAudit" typeJSON="{\"title\":\"Unauthenticated audit\",\"ref\":\"#unauthenticated-audit\"}" %}}
Controls how detailed audit records produced before a client has proven authentication are rate-limited. See [below](#unauthenticated-audit).

Listener-scoped limits are tracked independently for every entry in [`addresses`](#property-addresses). All HTTPS/WSS tunnels share one additional limit scope. For example, two configured listen addresses can each serve up to `maxChannels` active channels and `maxReverseForwards` reverse-forward listeners. `maxConnections` is different: Bifröst enforces it across the complete service, including tunnels.

With `ssh -R [bind_address:]port:destination_host:destination_port`, the reverse listener binds in the selected environment: on the Bifröst host for [Local](../environment/local.md), in the container network namespace for [Docker](../environment/docker.md), in the Pod network namespace for [Kubernetes](../environment/kubernetes.md), or on the target `sshd` for the [SSH environment](../environment/ssh.md). The forwarded destination is reached from the SSH client, not from the listener environment. Omitting the destination (`ssh -R [bind_address:]port`) lets a supporting SSH client serve SOCKS5 on that reverse listener. For Local, Docker and Kubernetes, an empty bind host uses loopback in that environment; an explicit `*` requests a wildcard bind, whose network reachability depends on the authorized-key and environment policies and the network configuration. For the SSH environment, the target server's `GatewayPorts` setting governs the actual bind address. A permitted request does not guarantee a successful bind or network access to the listener.

> [!NOTE]
>  A client must acknowledge a new `forwarded-tcpip` channel within one second. Otherwise only the affected forwarded connection fails; the SSH connection and unrelated active channels remain available.
>

{{% property name="proxyProtocol" typeJSON="{\"title\":\"bool\"}" defaultJSON="false" %}}
If enabled, Bifröst supports incoming connections using [PROXY protocol versions 1 and 2](https://www.haproxy.com/blog/use-the-proxy-protocol-to-preserve-a-clients-ip-address).
Only enable this when the SSH listener is exclusively reachable through trusted proxies. The current boolean configuration trusts the source addresses supplied by every peer that can reach the listener.

This setting does not apply to HTTPS/WSS tunnels; their peer address is the direct HTTPS connection's address.

OpenSSH Unix-socket forwarding (`direct-streamlocal@openssh.com` and `streamlocal-forward@openssh.com`) is not enabled. Bifröst currently has no cross-environment policy for socket paths, ownership, permissions, and cleanup.

{{% property name="banner" typeJSON="{\"title\":\"string\"}" templateContext="../context/connection.md" templateTitle="Connection" defaultJSON=`"{{ \u0060/etc/ssh/sshd-banner\u0060 | file \u0060optional\u0060 | default \u0060Transcend with Engity's Bifröst\n\n\u0060 }}"` %}}
Banner which will be shown when the client connects to the server even before the first validation of authorizations or similar happens.

{{% property name="preparationMessages" typeJSON="{\"title\":\"Preparation Messages\",\"ref\":\"#preparationMessages\"}" %}}
See [below](#preparationMessages).

## Examples {#examples}

```yaml
addresses: [ ":22" ]
keys:
  hostKeys: [ /etc/engity/bifroest/key ]
  # ...
messages:
  # ...
idleTimeout: 10m
maxTimeout: 0
gracefulShutdownTimeout: 30s
handshakeTimeout: 2m
sessionRequestTimeout: 30s
maxAuthTries: 6
maxConnections: 255
maxStartupsStart: 10
maxStartupsRate: 30
maxStartupsFull: 100
maxSessionsPerConnection: 10
maxChannelsPerConnection: 64
maxReverseForwardsPerConnection: 16
maxChannels: 64
maxReverseForwards: 256
unauthenticatedAudit:
  interval: 1m
  perSourceLimit: 6
  globalLimit: 24
proxyProtocol: false
banner: "Yeah!"
```

## Unauthenticated audit { #unauthenticated-audit }

Unauthenticated flow evaluations can be triggered repeatedly by remote clients. Bifröst therefore limits only their detailed audit records; exhaustion of either bucket never rejects authentication. Accepted password and keyboard-interactive results and verified public-key results bypass these limits. A public-key `candidate` has not yet proved possession of the private key and remains limited even if a flow accepts it.

### Configuration { #unauthenticatedAudit-configuration }

Suppressed details are represented by signed `authentication.flow.evaluations-suppressed` aggregate events. Aggregates contain counts but no source address. See [audit events](../auditlog/events.md#authenticationflowevaluations-suppressed) for their exact semantics.

{{% property name="interval" typeJSON="{\"title\":\"Duration\",\"ref\":\"../data-type.md#duration\"}" idPrefix="unauthenticatedAudit-" heading="4" defaultJSON="\"1m\"" %}}
The token refill and aggregate reporting interval. It must be greater than zero.

{{% property name="perSourceLimit" typeJSON="{\"title\":\"uint16\"}" idPrefix="unauthenticatedAudit-" heading="4" defaultJSON="6" %}}
Both the per-source token bucket capacity and the number of tokens refilled over one `interval`. It must be greater than zero. IPv4-mapped IPv6 addresses share their IPv4 bucket; IPv6 sources are grouped by `/64`.

{{% property name="globalLimit" typeJSON="{\"title\":\"uint16\"}" idPrefix="unauthenticatedAudit-" heading="4" defaultJSON="24" %}}
Both the service-wide token bucket capacity and the number of tokens refilled over one `interval`. It must be greater than or equal to `perSourceLimit`. This is the authoritative bound against distributed source addresses; the per-source bucket only preserves fairness.

The effective remote address from the SSH context is used. With `proxyProtocol: true`, this is the source supplied by the trusted proxy. The source cache is bounded; rotating IPv6 prefixes or sending many PROXY source addresses cannot bypass the global bucket or grow memory without bound.

## Keys {#keys}

Key-type restrictions also apply to [browser SSH-key login](http/index.md), including saved public-key access and both the subject and CA keys of user certificates.

### Configuration { #keys-configuration }

{{% property name="hostKeys" typeJSON="{\"title\":\"Array\",\"args\":[{\"title\":\"File Path\",\"ref\":\"../data-type.md#file-path\"}]}" idPrefix="keys-" heading="4" defaultJSON="[\"<defaultLocation>\"]" %}}
Paths to SSH host private keys. Missing files are created as Ed25519 keys. The first key is also used for internal TLS, so it must be TLS-compatible (for example, Ed25519).

On a build that supports `ssh-mldsa44-ed25519`, add an existing unencrypted key of that type as a later entry. Create it with OpenSSH 10.6 or newer using `ssh-keygen -t mldsa44-ed25519 -f <path>`, leaving the passphrase empty. Distribute its verified public key to clients that should use it (for example via `bifroest key export host`).

Default Locations:

* Linux: `/etc/engity/bifroest/key`
* Darwin: `/Library/Application Support/Engity/Bifroest/key`
* Windows: `C:\ProgramData\Engity\Bifroest\key`

{{% property name="exchanges" typeJSON="{\"title\":\"Exchanges\",\"ref\":\"../data-type.md#ssh-key-exchange\"}" idPrefix="keys-" heading="4" defaultJSON="[\"curve25519-sha256@libssh.org\",\"curve25519-sha256\",\"diffie-hellman-group16-sha512\",\"mlkem768x25519-sha256\"]" %}}
Restrict which key exchanges are allowed to be used.

{{% property name="rsaRestriction" typeJSON="{\"title\":\"RSA Restriction\",\"ref\":\"../data-type.md#rsa-restriction\"}" idPrefix="keys-" heading="4" defaultJSON="\"at-least-4096-bits\"" %}}
Restrict which RSA keys are allowed to be used.

{{% property name="dsaRestriction" typeJSON="{\"title\":\"DSA Restriction\",\"ref\":\"../data-type.md#dsa-restriction\"}" idPrefix="keys-" heading="4" defaultJSON="\"none\"" %}}
Restrict which DSA keys are allowed to be used.

{{% property name="ecdsaRestriction" typeJSON="{\"title\":\"ECDSA Restriction\",\"ref\":\"../data-type.md#ecdsa-restriction\"}" idPrefix="keys-" heading="4" defaultJSON="\"at-least-384-bits\"" %}}
Restrict which ECDSA keys are allowed to be used.

{{% property name="ed25519Restriction" typeJSON="{\"title\":\"ED25519 Restriction\",\"ref\":\"../data-type.md#ed25519-restriction\"}" idPrefix="keys-" heading="4" defaultJSON="\"all\"" %}}
Restrict which ED25519 keys are allowed to be used.

{{% property name="mldsa44Ed25519Restriction" typeJSON="{\"title\":\"ML-DSA-44/Ed25519 Restriction\",\"ref\":\"../data-type.md#mldsa44-ed25519-restriction\"}" idPrefix="keys-" heading="4" defaultJSON="\"all\"" %}}
Restrict `ssh-mldsa44-ed25519` keys, including SSH host keys and the subject and CA keys of SSH user certificates. By default, builds with ML-DSA-44/Ed25519 support (Go 1.27 or newer with hybrid signatures available) accept the key type. The usual authorization and certificate trust checks still apply. Browser SSH-key login does not currently support this key type.

The key restriction does not change the SSH key exchange: `mlkem768x25519-sha256` is offered by default regardless of this setting.

{{% property name="rememberMeNotification" typeJSON="{\"title\":\"string\"}" idPrefix="keys-" heading="4" templateContext="../context/authorization.md" templateTitle="Authorization" defaultJSON=`"If you return until {{.session.validUntil | format \u0060dateTimeT\u0060}} with the same public key ({{.key | fingerprint}}), you can seamlessly log in again.\n\n"` %}}

Shown when the authorization's [RememberMe](../data-type.md#rememberme) setting permits registration and a client key was remembered after successful login. Returning with that key can skip repeated password/MFA authentication while the session remains valid. Current access checks, including configured OIDC refresh checks, still apply.

### Examples { #keys-examples }

```yaml
hostKeys: [ /etc/engity/bifroest/key ]
exchanges:
  - curve25519-sha256@libssh.org
  - curve25519-sha256
  - diffie-hellman-group16-sha512
  - mlkem768x25519-sha256
rsaRestriction: at-least-4096-bits
dsaRestriction: none
ecdsaRestriction: at-least-384-bits
ed25519Restriction: all
mldsa44Ed25519Restriction: all
rememberMeNotification: "If you return until {{.session.validUntil | format `dateTimeT`}} with the same public key {{.key | fingerprint}}), you can seamlessly login again.\n\n"
```

## Messages {#messages}

### Configuration { #messages-configuration }

{{% property name="authentications" typeJSON="{\"title\":\"Authentications\",\"ref\":\"../data-type.md#ssh-message-authentication\"}" idPrefix="messages-" heading="4" defaultJSON="[\"hmac-sha2-512-etm@openssh.com\",\"hmac-sha2-256-etm@openssh.com\"]" %}}
Restrict which message authentications are allowed to be used.

{{% property name="ciphers" typeJSON="{\"title\":\"Ciphers\",\"ref\":\"../data-type.md#ssh-ciphers\"}" idPrefix="messages-" heading="4" defaultJSON="[\"aes256-gcm@openssh.com\",\"aes256-ctr\",\"aes192-ctr\"]" %}}
Restrict which ciphers are allowed to be used.

### Examples { #messages-examples }

```yaml
authentications:
  - hmac-sha2-512-etm@openssh.com
  - hmac-sha2-256-etm@openssh.com
ciphers:
  - aes256-gcm@openssh.com
  - aes256-ctr
  - aes192-ctr
```

## Preparation Messages { #preparationMessages }

In some cases the connection will not be available instantly. For example if the [docker environment](../environment/docker.md) is used and an image needs to be downloaded first, this could take some seconds. In these cases different parts of Bifröst might trigger these messages being displayed. By default, all of them are displayed as described [below](#preparationMessages-configuration).

As this is an array of preparation messages, the first which matches, wins.

### Configuration { #preparationMessages-configuration }

{{% property name="id" typeJSON="{\"title\":\"Regex\",\"ref\":\"../data-type.md#regex\"}" idPrefix="preparationMessages-" heading="4" defaultJSON="\".*\"" %}}
Each preparation proces has a unique ID (like [`pull-image`](../environment/docker.md#preparationProcess-pull-image) of the [docker environment](../environment/docker.md)).

This property defines a [regular expression](../data-type.md#regex) this ID has to match together with [`flow`](#preparationMessages-property-flow).

{{% property name="flow" typeJSON="{\"title\":\"Regex\",\"ref\":\"../data-type.md#regex\"}" idPrefix="preparationMessages-" heading="4" defaultJSON="\".*\"" %}}
Each preparation process will be produces by a [flow](../flow.md).

This property defines a [regular expression](../data-type.md#regex) the [name of this flow](../flow.md#property-name) has to match together with [`id`](#preparationMessages-property-id).

{{% property name="start" typeJSON="{\"title\":\"string\"}" idPrefix="preparationMessages-" heading="4" templateContext="../context/preparation-process.md" templateTitle="Preparation Process" defaultJSON="\"{{.title}}...\"" %}}
This message is shown when a preparation process starts.

{{% property name="update" typeJSON="{\"title\":\"string\"}" idPrefix="preparationMessages-" heading="4" templateContext="../context/preparation-process.md" templateTitle="Preparation Process" defaultJSON=`"\r{{.title}}... {{.percentage | printf \u0060%.0f%%\u0060}}"` %}}
This message is shown on each status change of a preparation process.

{{% property name="end" typeJSON="{\"title\":\"string\"}" idPrefix="preparationMessages-" heading="4" templateContext="../context/preparation-process.md" templateTitle="Preparation Process" defaultJSON=`"\r{{.title}}... DONE!\n"` %}}
This message is shown if the preparation process finishes successful.

{{% property name="error" typeJSON="{\"title\":\"string\"}" idPrefix="preparationMessages-" heading="4" templateContext="../context/preparation-process.md" templateTitle="Preparation Process" defaultJSON=`"\r{{.title}}... FAILED! Contact server operator for more information. Disconnecting now...\n"` %}}
This message is shown if the preparation process finishes with an error. The direct consequence will be that the connection will be closed by Bifröst immediately.

### Examples { #preparationMessages-examples }

```yaml {title="Show special message for pull-image process (all flows), but default for the rest"}
preparationMessages:
  - id: ^pull-image$
    # {{.image}} is NOT part of the common set of properties of
    # a Preparation Message it is specific to this message.
    # Please visit the details of each Preparation Message type
    # for details.
    start: "Going to download image {{.image}}..."
    update: "\rGoing to download image {{.image}}... {{.percentage | printf `%.0f%%`}}"
    end: "\rImage {{.image}} downloaded.\n"
    error: "\rFailed to download image {{.image}}.\n"
  - {} # Entry with all default values as mentioned above
```

```yaml {title="Disable messages completely, for all preparation processes"}
preparationMessages:
  - start: ""
    update: ""
    end: ""
    error: ""
```

## Compatibility {#compatibility}

| {{% dist os="linux" %}} | {{% dist os="darwin" %}} | {{% dist os="windows" %}} |
| - | - | - |
| {{< compatibility-editions generic="true" extended="true" os="linux" >}} | {{< compatibility-editions generic="true" extended="none" os="darwin" >}} | {{< compatibility-editions generic="true" extended="none" os="windows" >}} |
