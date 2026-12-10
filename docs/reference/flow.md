---
toc_depth: 6
description: Define how users authenticate and which environment their session uses.
title: Flows
heading_title: Flows
heading_id: flows
---

A flow combines an [authorization](authorization/index.md) with an
[environment](environment/index.md). Different flows can serve different users,
hosts or browser access links.

Flows are tried in configuration order:

1. Is the incoming transport enabled for this flow?
2. Does the request meet its [requirements](#requirement)?
3. Does authorization succeed?
4. Can the request use the configured environment and a compatible session?

A denied authorization can try the next flow; an authorization error stops the
attempt. A published HTTP link selects exactly one flow and never falls through
to another flow if access is denied.

## Configuration {#configuration}

{{% property name="name" typeJSON="{\"title\":\"Flow Name\",\"ref\":\"data-type.md#flow-name\"}" required=true %}}
Unique flow name, used in logs and stored [sessions](session/index.md).

> [!WARNING]
> Changing a flow's name breaks its existing sessions.
>

{{% property name="title" typeJSON="{\"title\":\"Plain text\"}" defaultJSON="\"\"" %}}
Optional display title, defaulting to `name`. At most 255 UTF-8 bytes without control or formatting characters. A shell's terminal title can override it in that shell's tab.

{{% property name="auditlog" typeJSON="{\"title\":\"Audit log Name\",\"ref\":\"auditlog/index.md\"}" %}}
Name of an entry in the root `auditlogs` map. Omitted or `""` selects `auditlogs.default` if defined; otherwise this flow has no audit logging or recording. Set `null` to disable audit logging and recording for this flow even when a default exists. An explicit unknown name is a configuration error. Selecting a defined logger activates it; no `enabled` flag is needed.

{{% property name="ssh" typeJSON="{\"title\":\"SSH transport\",\"ref\":\"#ssh-transport\"}" %}}
Controls incoming SSH access, independently of HTTP.

{{% property name="http" typeJSON="{\"title\":\"HTTP transport\",\"ref\":\"#http-transport\"}" %}}
Controls browser access, the requesting-name prompt and terminal keepalive.

> [!NOTE]
> Enabling the [root HTTP endpoint](connection/http/index.md) makes every flow
> HTTP-eligible by default. Set `http.enabled: false` on flows that should
> remain SSH-only.
>

{{% property name="discoverAsSlug" typeJSON="{\"title\":\"string\"}" defaultJSON="\"\"" %}}
Publishes an HTTP access link for this flow on its allowed hosts. An empty value
publishes nothing. Only HTTP-enabled flows publish links.

A slug has one or two case-sensitive segments of ASCII letters, digits or hyphens, each 1–64 bytes long; examples are `servers/Example` and `bla-bla`. Leading or trailing slashes, empty segments and URL-encoded values are not allowed.

The link still requires authorization and all configured requirements. Two flows
cannot publish the same slug on the same configured domain. Disjoint domains
may use the same slug.

The published slug must match this flow's `requirement.http.includedSlug` and
must not match `excludedSlug`. A contradiction is a configuration error at
startup; publishing a link does not widen the allowed slug scope.

{{% property name="requirement" typeJSON="{\"title\":\"Requirement\",\"ref\":\"#requirement\"}" %}}
Rules a request must satisfy before authorization.

{{% property name="authorization" typeJSON="{\"title\":\"Authorization or name\",\"ref\":\"authorization/index.md\"}" %}}
An inline authorization or the name of an entry in the root `authorizations` map. If omitted or `""`, `authorizations.default` must be defined.

**Inline authorization and environment:**

```yaml
flows:
  - name: local
    authorization:
      type: local
    environment:
      type: local
      name: "{{.authorization.user.name}}"
```

**Referenced authorization and environment:**

```yaml
authorizations:
  local-users:
    type: local
environments:
  host:
    type: local
    name: "{{.authorization.user.name}}"
flows:
  - name: local
    authorization: local-users
    environment: host
```

{{% property name="environment" typeJSON="{\"title\":\"Environment or name\",\"ref\":\"environment/index.md\"}" %}}
An inline environment or the name of an entry in the root `environments` map, as shown above. If omitted or `""`, `environments.default` must be defined.

### SSH transport {#ssh-transport}

{{% property name="enabled" typeJSON="{\"title\":\"bool\"}" idPrefix="ssh-" heading="4" defaultJSON="true" %}}
Accepts incoming SSH authentication for this flow. `false` does not disable HTTP
or SSH used to connect to a downstream target.

### HTTP transport {#http-transport}

{{% property name="enabled" typeJSON="{\"title\":\"bool\"}" idPrefix="http-" heading="4" defaultJSON="true" %}}
Allows HTTP authentication and discovery for this flow. The root HTTP endpoint
must also be enabled. `false` leaves SSH unchanged.

{{% property name="requestUser" typeJSON="{\"title\":\"bool\"}" idPrefix="http-" heading="4" defaultJSON="true" %}}
With `true`, the browser and API require a nonblank requesting name. With `false`,
the browser sends an empty name. This is useful for OIDC flows that identify users
through the IdP. Named and nameless flows remain separate; methods needing a name
cannot guess one instead.

Name requirements still apply: `^sso$` does not match an empty name; `^$` does.
The requesting name is not the verified
[principal](context/authentication.md#property-principal) or the target account.

{{% property name="keepAlive" typeJSON="{\"title\":\"Enforceable\",\"ref\":\"data-type.md#enforceable\",\"args\":[{\"title\":\"Duration\",\"ref\":\"data-type.md#duration\"}]}" idPrefix="http-" heading="4" templateContext="context/authorization.md" templateTitle="Authorization" defaultJSON="\"15s\"" %}}
Browser terminal and management-channel keepalive interval, from `1s` to `5m`. Users can change it in
**Connection settings**, unless the value is enforced.

The template is evaluated after authentication using the current session context.
An enforced value overrides saved browser preferences. Keepalive preserves only
the network connection; it does not extend session or RememberMe timeouts.

```yaml {title="Editable interval"}
http:
  keepAlive: 10s
```

```yaml {title="Enforced interval based on the authenticated user"}
http:
  keepAlive: '{{ if eq .authentication.principal "alice" }}10s{{ else }}!20s{{ end }}'
```

## Requirement {#requirement}

Requirements are checked before authorization. General name rules apply to SSH
and HTTP. Transport-specific rules apply **in addition**: all applicable rules
must match.

### Configuration { #requirement-configuration }

{{% property name="includedRequestingName" typeJSON="{\"title\":\"Regex\",\"ref\":\"data-type.md#regex\"}" idPrefix="requirement-" heading="4" defaultJSON="\"\"" %}}
Include rule for the requesting name, such as `alice` in `ssh alice@host`.
Empty means unrestricted.

{{% property name="excludedRequestingName" typeJSON="{\"title\":\"Regex\",\"ref\":\"data-type.md#regex\"}" idPrefix="requirement-" heading="4" defaultJSON="\"\"" %}}
Exclude rule for the requesting name. Empty excludes nothing.

{{% property name="ssh" typeJSON="{\"title\":\"SSH requirements\",\"ref\":\"#ssh-requirements\"}" idPrefix="requirement-" heading="4" %}}
Additional rules for incoming SSH connections.

{{% property name="http" typeJSON="{\"title\":\"HTTP requirements\",\"ref\":\"#http-requirements\"}" idPrefix="requirement-" heading="4" %}}
Additional rules for browser access.

> [!NOTE]
> Regular expressions match substrings unless anchored. Use `^alice$` to
> match the complete name, rather than also matching `alice-admin`.
>

### SSH requirements {#ssh-requirements}

These properties belong to `requirement.ssh`.

{{% property name="includedRequestingName" typeJSON="{\"title\":\"Regex\",\"ref\":\"data-type.md#regex\"}" idPrefix="requirement-ssh-" heading="4" defaultJSON="\"\"" %}}
Additional include rule for the SSH requesting name. Empty means unrestricted.

{{% property name="excludedRequestingName" typeJSON="{\"title\":\"Regex\",\"ref\":\"data-type.md#regex\"}" idPrefix="requirement-ssh-" heading="4" defaultJSON="\"\"" %}}
Additional exclude rule for the SSH requesting name. Empty excludes nothing.

### HTTP requirements {#http-requirements}

These properties belong to `requirement.http`.

{{% property name="includedRequestingName" typeJSON="{\"title\":\"Regex\",\"ref\":\"data-type.md#regex\"}" idPrefix="requirement-http-" heading="4" defaultJSON="\"\"" %}}
Additional include rule for the HTTP requesting name, which may be empty.

{{% property name="excludedRequestingName" typeJSON="{\"title\":\"Regex\",\"ref\":\"data-type.md#regex\"}" idPrefix="requirement-http-" heading="4" defaultJSON="\"\"" %}}
Additional exclude rule for the HTTP requesting name.

{{% property name="includedHost" typeJSON="{\"title\":\"Regex\",\"ref\":\"data-type.md#regex\"}" idPrefix="requirement-http-" heading="4" defaultJSON="\"\"" %}}
Include rule for the canonical host: lowercase, without port or trailing DNS
dot. For example, `APP.EXAMPLE.:443` becomes `app.example`. IPv6 literals keep
their brackets.

{{% property name="excludedHost" typeJSON="{\"title\":\"Regex\",\"ref\":\"data-type.md#regex\"}" idPrefix="requirement-http-" heading="4" defaultJSON="\"\"" %}}
Exclude rule for the canonical host.

{{% property name="includedSlug" typeJSON="{\"title\":\"Regex\",\"ref\":\"data-type.md#regex\"}" idPrefix="requirement-http-" heading="4" defaultJSON="\"\"" %}}
Include rule for the slug without a leading slash. The root `/` has slug `""`.

{{% property name="excludedSlug" typeJSON="{\"title\":\"Regex\",\"ref\":\"data-type.md#regex\"}" idPrefix="requirement-http-" heading="4" defaultJSON="\"\"" %}}
Exclude rule for the slug.

When **both** slug rules are empty or omitted, only the root `/` matches.
Otherwise normal regex rules apply: an empty include with a nonempty exclude
allows every slug except those excluded. Use `^docker$` to allow only `/docker`.

For name and host rules, empty includes do not restrict access and empty excludes
exclude nothing.
Host rules only narrow the endpoint's [domain list](connection/http/index.md#property-domains).
Discovery links do not bypass these requirements. Host and user checks remain
authoritative during authentication; anonymous discovery does not inspect user
accounts, keys or sessions, or contact an identity provider.

## Examples {#examples}

### Different SSH login names {#different-ssh-login-names}

```yaml
flows:
  - name: sso
    requirement:
      includedRequestingName: ^sso$
    authorization:
      type: oidcDeviceAuth
      # ...
    environment:
      type: local
      # ...

  - name: local
    authorization:
      type: local
      # ...
    environment:
      type: local
      # ...
```

### A browser-only OIDC link {#a-browser-only-oidc-link}

This flow publishes `https://app.example.org/servers/Example` without asking for
a login name. Configure the [HTTPS endpoint](connection/http/index.md) separately.
The IdP must support device authorization and, by default, refresh tokens.
Its verified principal must map to an allowed local account; configure the
[principal mapping](context/authentication.md#principal-mapping) accordingly.

```yaml
flows:
  - name: browser
    ssh:
      enabled: false
    http:
      requestUser: false
    discoverAsSlug: servers/Example
    requirement:
      includedRequestingName: '^$'
      http:
        includedHost: '^app\.example\.org$'
        includedSlug: '^servers/Example$'
    authorization:
      type: oidcDeviceAuth
      rememberMe: allowedAndEnabledByDefault
      issuer: https://identity.example.org
      clientId: bifroest
      clientSecret: example-only
    environment:
      type: local
      name: '{{ .authentication.principal }}'
```

## Next topics {#next-topics}

* [Configuration](configuration.md)
* [Environments](environment/index.md)
* [Authorizations](authorization/index.md)
