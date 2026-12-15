---
description: Configure HTTPS access to browser terminals, management and SSH tunnels.
toc_depth: 5
title: HTTP
heading_title: HTTP connection
heading_id: http-connection
linkTitle: HTTP
---

Provides browser terminals, management and SSH tunnels over HTTP/TLS, plus a login page for [OIDC Authorization Code](../../authorization/oidc/authorization-code.md).

This connection type is optional and disabled by default; see [Browser access](../../../guides/browser-access.md) for a setup example.

Workload links use browser fragments, such as `/#Shell` or `/#alice@Shell`; see [access links and hidden Slugs](../../../guides/browser-access.md#access-links-and-hidden-slugs). Paths such as `/Shell` are not access links.

## Configuration {#configuration}

These properties belong to the root `http` block. `domains` is required unless `enabled` is `false`.

{{% property name="enabled" typeJSON="{\"title\":\"bool or string\"}" defaultJSON="false" %}}
Selects what the listener serves:

| Value | Behavior |
| - | - |
| `false` | No HTTP listener |
| `true` | HTTP application endpoints, with TLS or trusted [reverse-proxy mode](#upstream) |
| `acmeTlsAlpnOnly` | Only [ACME TLS-ALPN-01 validation](../../transports/tls/index.md#acme); no WebUI, API, SSH tunnel or OIDC endpoints |

`acmeTlsAlpnOnly` requires [`tls`](#property-tls) with enabled ACME and uses `addresses` and `domains`. It cannot use reverse-proxy mode.

{{% property name="allowLoopbackHttp" typeJSON="{\"title\":\"bool\"}" defaultJSON="false" %}}
Development-only opt-in for direct HTTP without TLS. Set `tls: null`, bind **every** listener to `127.0.0.1` or `[::1]`, and use only `localhost`, `127.0.0.1` or `[::1]` in `domains`. Wildcard/private-network listeners and reverse-proxy or ACME-only mode are rejected.

The server also checks the actual local and peer socket addresses, Host and exact browser Origin, including its port. Forwarded headers cannot enable the exception. Configuring TLS still uses HTTPS with normal verification; this option never disables certificate checks. Changing the mode requires a restart.

Use only disposable test identities. HTTP development cookies cannot use the production `Secure`/`__Host-` protection; they use a separate origin-specific name, remain host-only and `HttpOnly`/`SameSite=Lax`, and retain transaction/browser binding. Loopback does not isolate different local users or processes. See the [local Keycloak guide](../../../guides/oidc/keycloak-oidc-ssh.md).

{{% property name="webUi" typeJSON="{\"title\":\"WebUI\",\"ref\":\"#webui\"}" %}}
Controls the browser workspace and its API independently of SSH tunnels and the login page.

{{% property name="sshTunnel" typeJSON="{\"title\":\"SSH tunnel\",\"ref\":\"#ssh-tunnel\"}" %}}
Controls SSH over HTTPS and WSS, without requiring a WebUI login or a direct SSH listener.

{{% property name="loginFlow" typeJSON="{\"title\":\"Login flow\",\"ref\":\"#login-flow\"}" %}}
Controls the OIDC login page and its required endpoints independently of the workspace.

{{% property name="addresses" typeJSON="{\"title\":\"Array\",\"args\":[{\"title\":\"Net Address\",\"ref\":\"../../data-type.md#net-address\"}]}" defaultJSON="[\":443\"]" %}}
Addresses to listen on; at least one is required when enabled.

{{% property name="domains" typeJSON="{\"title\":\"Array\",\"args\":[{\"title\":\"Host\",\"ref\":\"../../data-type.md#host\"}]}" required=true %}}
Accepted public host names or IP addresses, without schemes, ports, paths or wildcards. With backend TLS enabled, each needs a matching certificate. [Flow requirements](../../flow.md#http-requirements) can restrict this list further.

{{% property name="tls" typeJSON="{\"title\":\"TLS or name\",\"ref\":\"../../transports/tls/index.md\"}" %}}
An inline [TLS definition](../../transports/tls/index.md) or the name of an entry in the root `tls` map. Omitted or `""` selects `tls.default` if defined; otherwise no TLS is configured. Set `tls: null` to disable TLS explicitly, including when a default exists. An unencrypted backend requires trusted [reverse-proxy mode](#upstream) or the explicit [HTTP loopback development opt-in](#property-allowLoopbackHttp). `tls: {}` selects inline TLS with the default certificate files, not `tls.default`.

{{% property name="upstream" typeJSON="{\"title\":\"Upstream\",\"ref\":\"#upstream\"}" %}}
Direct HTTPS or an explicitly trusted reverse proxy, including public path and port defaults.

{{% property name="proxyProtocol" typeJSON="{\"title\":\"PROXY protocol\",\"ref\":\"#proxy-protocol\"}" %}}
Receive the client address from a trusted TCP load balancer before Bifröst terminates TLS. Disabled by default and independent of `ssh.proxyProtocol`.

{{% property name="startupTimeout" typeJSON="{\"title\":\"Duration\",\"ref\":\"../../data-type.md#duration\"}" defaultJSON="\"2m\"" %}}
Maximum startup time, including certificate acquisition. Must be greater than zero.

{{% property name="readHeaderTimeout" typeJSON="{\"title\":\"Duration\",\"ref\":\"../../data-type.md#duration\"}" defaultJSON="\"10s\"" %}}
Timeout for reading request headers and initial request bodies. Must be greater than zero.

{{% property name="idleTimeout" typeJSON="{\"title\":\"Duration\",\"ref\":\"../../data-type.md#duration\"}" defaultJSON="\"1m\"" %}}
Idle HTTP keep-alive timeout, not the session lifetime or terminal [keepalive interval](../../flow.md#http-property-keepAlive). Must be greater than zero.

{{% property name="gracefulShutdownTimeout" typeJSON="{\"title\":\"Duration\",\"ref\":\"../../data-type.md#duration\"}" defaultJSON="\"30s\"" %}}
How long to wait for HTTP requests during shutdown. `0s` closes them immediately. SSH tunnels use the [SSH shutdown grace](../ssh.md#property-gracefulShutdownTimeout).

{{% property name="maxHeaderBytes" typeJSON="{\"title\":\"uint32\"}" defaultJSON="1048576" %}}
Maximum request-header size in bytes, from `1` to `16777216` (16 MiB).

{{% property name="rememberMe" typeJSON="{\"title\":\"RememberMe\",\"ref\":\"#rememberme\"}" %}}
Controls how long an explicitly remembered browser can remain unused.

{{% property name="assetsDirectory" typeJSON="{\"title\":\"File Path\",\"ref\":\"../../data-type.md#file-path\"}" defaultJSON="\"\"" %}}
Override bundled browser files with local files. Missing files use the bundled version. Keep this directory separate from private service storage; changes to its root require a restart.

{{% property name="customCss" typeJSON="{\"title\":\"Array\",\"args\":[{\"title\":\"File Path\",\"ref\":\"../../data-type.md#file-path\"}]}" %}}
CSS files loaded after the built-in styles, in the listed order.

```yaml {title="Example"}
customCss: [custom/brand.css]
```

{{% property name="customJs" typeJSON="{\"title\":\"Array\",\"args\":[{\"title\":\"File Path\",\"ref\":\"../../data-type.md#file-path\"}]}" %}}
JavaScript files loaded after the built-in scripts, in the listed order. Only load trusted code: it has the same access as the application.

For example, set the workspace title before the application mounts:

```javascript {title="custom/brand.js"}
addEventListener('bifroest:configure', ({ detail }) => {
  detail.title = 'Operations';
});
```

{{% property name="customHtmlHead" typeJSON="{\"title\":\"string\"}" defaultJSON="\"\"" %}}
Trusted HTML appended to the document head, not a file path.

```yaml {title="Example"}
customHtmlHead: '<meta name="application-name" content="Operations">'
```

{{% property name="customHtmlBody" typeJSON="{\"title\":\"string\"}" defaultJSON="\"\"" %}}
Trusted HTML appended to the document body, not a file path.

## WebUI {#webui}

These properties belong to `http.webUi`.

{{% property name="enabled" typeJSON="{\"title\":\"bool\"}" idPrefix="webui-" heading="3" defaultJSON="true" %}}
Enable the browser workspace and its API. Disabling it does not disable SSH tunnels or the OIDC login page.

## SSH tunnel {#ssh-tunnel}

See [SSH over HTTPS with OpenSSH and curl](../../../guides/ssh-over-https.md) for client setup and connection examples.

These properties belong to `http.sshTunnel`.

{{% property name="enabled" typeJSON="{\"title\":\"bool\"}" idPrefix="ssh-tunnel-" heading="3" defaultJSON="true" %}}
Enable the SSH tunnel for native clients. Existing SSH authentication, host-key verification, [SSH flow requirements](../../flow.md), limits, auditing, SFTP and forwarding policies apply. Browser-only flows do not grant SSH access.

Transport admission additionally allows at most 1024 simultaneous tunnels, with at most 64 per effective client IP. Lower SSH limits still apply. In direct mode this is the socket peer; reverse-proxy mode uses the [validated client chain](#upstream-forwarded-headers).

## Login flow {#login-flow}

These properties belong to `http.loginFlow`.

{{% property name="enabled" typeJSON="{\"title\":\"bool\"}" idPrefix="login-flow-" heading="3" defaultJSON="true" %}}
Enable the login page, its resources and required OIDC endpoints, including when `http.webUi.enabled` is `false`. [OIDC Authorization Code](../../authorization/oidc/authorization-code.md) requires this component; configurations that disable it are rejected.

## PROXY protocol {#proxy-protocol}

These properties belong to `http.proxyProtocol`. Available since Bifröst v1.2.0 for direct HTTPS and `acmeTlsAlpnOnly`; it cannot be combined with `upstream.mode: reverseProxy` or loopback HTTP. Changing these settings requires a restart.

{{% property name="enabled" typeJSON="{\"title\":\"bool\"}" idPrefix="proxy-protocol-" heading="3" defaultJSON="false" %}}
When enabled, every connection to the HTTP TLS listener must start with a PROXY v1 or v2 header carrying a TCP client address, before the TLS handshake. Missing or invalid headers are rejected; the timeout for reading the PROXY header is `http.readHeaderTimeout`. This also applies to ACME TLS-ALPN-01. The reported source is used for browser access and SSH over HTTPS/WSS, including peer-based limits and auditing. The SSH tunnel itself does not read a second PROXY header. Monitoring listeners are unaffected.

{{% property name="trustedPeers" typeJSON="{\"title\":\"Array\",\"args\":[{\"title\":\"IP Address or Network\",\"ref\":\"../../data-type.md#ip-address-or-network\"}]}" idPrefix="proxy-protocol-" heading="3" %}}
Required when enabled. List explicit backend-facing proxy IP addresses or CIDRs; the `private` shortcut is not supported. Bifröst checks the actual TCP peer before reading the header. Use the load balancer's source addresses as seen by Bifröst, not its public VIP or the original client's address. Allow only the load balancer to reach these backend ports.

## Upstream {#upstream}

These properties belong to `http.upstream`.

{{% property name="mode" typeJSON="{\"title\":\"string\"}" idPrefix="upstream-" heading="3" defaultJSON="\"direct\"" %}}
`direct` uses Bifröst's TLS connection, SNI and Host; forwarded headers are ignored. `reverseProxy` requires a trusted socket peer and validated public HTTPS metadata on every request, including when backend TLS is enabled.

{{% property name="trustedPeers" typeJSON="{\"title\":\"Array\",\"args\":[{\"title\":\"IP Address or Network\",\"ref\":\"../../data-type.md#ip-address-or-network\"}]}" idPrefix="upstream-" heading="3" %}}
Required in proxy mode, with no default. List explicit proxy IPs or CIDRs. The optional value `private` includes RFC1918 IPv4 ranges and IPv6 ULA (`fc00::/7`), not loopback, link-local or CGNAT. It trusts all such private networks, not just your cluster; use narrow ranges and restrict backend access to your ingress.

{{% property name="defaultPrefix" typeJSON="{\"title\":\"string\"}" idPrefix="upstream-" heading="3" defaultJSON="\"\"" %}}
Public mount path for URLs generated without an HTTP request, notably SSH-initiated OIDC. Empty means root. Otherwise use an absolute path such as `/team/bifroest`, without a trailing slash. Segments may contain ASCII letters, digits and `-._~`, but not `.` or `..` alone. Encoded paths, empty segments, queries and fragments are rejected. Requires proxy mode when non-empty.

{{% property name="defaultPort" typeJSON="{\"title\":\"uint16\"}" idPrefix="upstream-" heading="3" defaultJSON="0" %}}
Public HTTPS port for URLs generated without an HTTP request. `0` selects the mode-specific default:

| Direct | Reverse proxy |
| - | - |
| First listener's port | `443` |

### Forwarded headers { #upstream-forwarded-headers }

The ingress must remove client-supplied metadata and set the authoritative values below. RFC 7239 `Forwarded` is not used. Except for the comma-separated IP chain, duplicate headers and value lists are rejected.

| Header | Contract |
| - | - |
| `X-Forwarded-Proto` | Required, exactly `https`. Public HTTP is rejected. |
| `X-Forwarded-Host` | Optional single public authority, restricted by `http.domains`; otherwise the HTTP Host is used. Include a non-standard public port. |
| `X-Forwarded-Port` | Optional numeric port from `1` to `65535`; must agree with a port already present in the authority. |
| `X-Forwarded-For` | Required single IP chain. Evaluation starts at the socket peer and proceeds right to left while hops are trusted, stopping at the first untrusted address. The resulting IP is used for access rules, audit and client limits. |
| `X-Forwarded-Prefix` | Optional canonical mount path using the rules for `defaultPrefix`. Missing or empty means root, never the configured default. |

For subpaths, strip the public prefix and set `X-Forwarded-Prefix`; preserve Origin and browser fetch metadata. Restrict backend access to the ingress; internal HTTP is unencrypted. Subpaths do not isolate untrusted applications.

### Load balancers and instance routing {#load-balancers-and-instance-routing}

Keep browser access, pending logins and management confirmations on the instance that created them. For [SSH Authorization Code logins](../../authorization/oidc/authorization-code.md#login), SSH and HTTPS must reach the same instance; browser-cookie affinity alone is insufficient. After backend failure, users sign in again on a healthy instance. Sessions are not shared; see [HA deployment and recovery](../../../setup/operations.md#high-availability-current-limits).

## RememberMe {#rememberme}

The authorization's [RememberMe](../../data-type.md#rememberme) setting controls saved access. One non-exportable signing key is shared within this browser profile, origin and mount path; permissions remain separate. Resumption requires current authorization and a valid session. Use **Log out** to revoke saved access.

### Configuration { #rememberme-configuration }

{{% property name="idleTimeout" typeJSON="{\"title\":\"Duration\",\"ref\":\"../../data-type.md#duration\"}" idPrefix="rememberme-" heading="4" defaultJSON="\"6h\"" %}}
Maximum inactivity of saved browser access; a successful resume resets it. Must be greater than zero. Shorter session limits still apply.

## Examples {#examples}

Add one of these configurations to your existing flows.

### HTTPS with ACME {#https-with-acme}

Serve browser access, SSH tunnels and OIDC login endpoints over HTTPS:

```yaml
http:
  enabled: true
  domains: [bifroest.example.org]
  tls:
    acme:
      acceptTerms: true
      email: operator@example.org
```

### SSH tunnels only {#ssh-tunnels-only}

Keep SSH over HTTPS/WSS, without a direct SSH listener, WebUI or OIDC login page:

```yaml
ssh:
  enabled: false
http:
  enabled: true
  domains: [bifroest.example.org]
  tls:
    acme:
      acceptTerms: true
      email: operator@example.org
  webUi:
    enabled: false
  loginFlow:
    enabled: false
```

Connect using [OpenSSH and curl](../../../guides/ssh-over-https.md).

### Octavia TCP load balancer for SSH and HTTPS {#octavia-proxy-protocol}

On one Octavia load balancer, expose TCP `22` and `443`. Forward each listener to the corresponding Bifröst backend port using PROXY v2. Pass TLS through unchanged on port `443`; Bifröst serves HTTPS and obtains its own certificate using TLS-ALPN-01.

```yaml
ssh:
  addresses: [":22"]
  proxyProtocol: true
http:
  enabled: true
  addresses: [":443"]
  domains: [bifroest.example.org]
  proxyProtocol:
    enabled: true
    trustedPeers: [192.0.2.10/32, 192.0.2.11/32]
  tls:
    acme:
      acceptTerms: true
      email: operator@example.org
```

Replace the example CIDRs with Octavia's actual backend source addresses and restrict backend TCP `22` and `443` to those sources with security groups or a firewall. The HTTP allowlist does not protect the separate SSH listener.

The public hostname must resolve to the load balancer, and the ACME CA must be able to reach public TCP `443` **during initial certificate acquisition**, before Bifröst reports readiness. Do not gate Octavia forwarding on a successful HTTPS application health check or on an already-issued certificate: the CA's TLS-ALPN-01 connection must reach the backend through Octavia even at startup.

### Behind a reverse proxy {#behind-a-reverse-proxy}

For a TLS-terminating ingress at `https://gateway.example.org/bifroest/`, forwarding from `10.20.0.0/24` to backend port `8080`:

```yaml
http:
  enabled: true
  addresses: [":8080"]
  domains: [gateway.example.org]
  tls: null
  upstream:
    mode: reverseProxy
    trustedPeers: [10.20.0.0/24]
    defaultPrefix: /bifroest
```

The backend connection is unencrypted. Restrict that port to the ingress and apply the [header and rewrite contract](#upstream-forwarded-headers). Set `defaultPort` as well if the public HTTPS port is not `443`.

For Kubernetes, see [HTTP ingress with Helm](../../../setup/kubernetes.md#http-ingress).

## Compatibility {#compatibility}

| {{% dist os="linux" %}} | {{% dist os="darwin" %}} | {{% dist os="windows" %}} |
| - | - | - |
| {{< compatibility-editions generic="true" extended="true" os="linux" >}} | {{< compatibility-editions generic="true" extended="none" os="darwin" >}} | {{< compatibility-editions generic="true" extended="none" os="windows" >}} |

Browser access requires JavaScript, WebAssembly and WebCrypto; saved access also requires IndexedDB. Private-key import supports PEM/OpenSSH keys up to 64 KiB, not PPK, encrypted PKCS#8 or hardware keys. Native SSH tunnels do not require a browser.

SSH-key browser login also enforces the configured [SSH key restrictions](../ssh.md#keys), including the subject and CA keys of user certificates.

Browser artifact downloads are limited to 64 MiB per artifact; use the [CLI](../../cli/verification.md) for larger files. Browser terminals provide shells; use SSH for SFTP and port forwarding.

### curl transport capabilities {#curl-transport-capabilities}

Use a current, security-maintained curl build with HTTPS support; WebSocket streaming also requires WSS support. Hover over or activate each asterisk for the expected version's test coverage.

| Transport | Minimum version |
| - | - |
| HTTPS streaming (HTTP/1.1) | {{< minimum-version version="8.15.0" tested="curl 8.18.0 on Linux (OpenSSL) and curl 8.22.0 on Windows (Schannel, via WSL interop). macOS has not been tested natively." id="minimum-version-note-1" >}} |
| WebSocket streaming (WSS) | {{< minimum-version version="8.16.0" tested="curl 8.18.0 on Linux (OpenSSL), including real SSH and simultaneous binary transfers. curl 8.22.0 on Windows (Schannel) failed concurrent duplex and is unsuitable for SSH over WSS. macOS has not been tested natively." id="minimum-version-note-2" >}} |
