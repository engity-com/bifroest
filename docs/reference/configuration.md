---
description: Documentation how Bifröst can be configured will all its possible properties.
title: Configuration
heading_title: Configuration
heading_id: configuration
---

Bifröst will be configured in the [YAML language](https://en.wikipedia.org/wiki/YAML).

By default, the configuration is taken from the following location:

* Linux: `/etc/engity/bifroest/configuration.yaml`
* macOS: `/Library/Application Support/Engity/Bifroest/configuration.yaml`
* Windows: `C:\ProgramData\Engity\Bifroest\configuration.yaml`

This location can be changed by the `--configuration=<path>` flag when executing:
```shell {linenos=false}
bifroest run --configuration=/my/config.yaml
```

With the [Helm chart](../setup/kubernetes.md#configuration-sources), place these same settings under the `configuration` value, load a complete YAML file, or reference an existing Secret or ConfigMap. Chart settings such as `replicaCount` and `service` are separate from the Bifröst configuration.

## Properties {#properties}

{{% property name="ssh" typeJSON="{\"title\":\"SSH\",\"ref\":\"connection/ssh.md\"}" %}}
Defines how the SSH connections itself will behave.

{{% property name="http" typeJSON="{\"title\":\"HTTP\",\"ref\":\"connection/http/index.md\"}" %}}
Configures optional HTTPS browser access. Disabled by default. A startup failure in any enabled SSH or HTTPS endpoint prevents the service from starting.

{{% property name="tls" typeJSON="{\"title\":\"Map\",\"args\":[{\"title\":\"TLS\",\"ref\":\"transports/tls/index.md\"}]}" %}}
Named TLS definitions shared by HTTP and monitoring. HTTP selects `tls.default` when its `tls` setting is omitted or `""`; monitoring selects it only with `tls: ""`. Both listeners also accept inline definitions. Unused definitions perform no file or network operations.

{{% property name="session" typeJSON="{\"title\":\"Session\",\"ref\":\"session/index.md\"}" %}}
Defines where and how the sessions inside Bifröst are handled.

{{% property name="flows" typeJSON="{\"title\":\"Array\",\"args\":[{\"title\":\"Flow\",\"ref\":\"flow.md\"}]}" required=true %}}
Defines which flows are evaluated for user sessions.

{{% property name="environments" typeJSON="{\"title\":\"Map\",\"args\":[{\"title\":\"Environment\",\"ref\":\"environment/index.md\"}]}" %}}
Reusable environments keyed by name. Each value is an inline object with `type`
and that environment's settings, not a reference or a wrapper. The map key names
the definition; do not add a definition-name field inside it.
Provider settings such as a local account's `name` or a Kubernetes Pod's `name`
retain their usual meaning; they do not rename the definition.

{{% property name="authorizations" typeJSON="{\"title\":\"Map\",\"args\":[{\"title\":\"Authorization\",\"ref\":\"authorization/index.md\"}]}" %}}
Reusable authorizations keyed by name. Each value is an inline object with `type`
and that authorization's settings, without a separate definition-name field.
A flow selects exactly one authorization, either inline or by name, not a list
or a chain of providers.

For both maps, a `default` entry is optional and never created automatically.
Omitting a flow's corresponding setting, or setting it to `""`, uses
that map's `default` if defined; otherwise the setting is required. Explicit
references to unknown names are configuration errors.

{{% property name="auditlogs" typeJSON="{\"title\":\"Map\",\"args\":[{\"title\":\"Audit log\",\"ref\":\"auditlog/index.md\"}]}" %}}
Audit logs keyed by name, with their settings directly in each value. A defined,
selected logger is active; there is no audit-log `enabled` setting. A flow with
an omitted or empty `auditlog` uses `auditlogs.default` if defined,
otherwise it has no audit logging or recording. No default logger is created
implicitly. Set a flow's `auditlog` to `null` to disable logging and recording even when a default exists. Unknown explicit references are configuration errors.

{{% property name="monitoring" typeJSON="{\"title\":\"Monitoring\",\"ref\":\"monitoring.md\"}" %}}
Configures a separate, optional listener for Prometheus metrics and startup, readiness and liveness probes. Disabled by default.

{{% property name="housekeeping" typeJSON="{\"title\":\"Housekeeping\",\"ref\":\"housekeeping.md\"}" %}}
Defines how Bifröst will clean up its sessions and connections.

{{% property name="alternatives" typeJSON="{\"title\":\"Alternatives\",\"ref\":\"alternatives.md\"}" %}}
Defines how the imp (if needed) behaves to help to bridge context boundaries, for example to enable port-forwarding into an OCI container.

{{% property name="startMessage" typeJSON="{\"title\":\"string\"}" templateContext="context/core.md" templateTitle="Core" defaultJSON="\"\"" %}}
If defined this message will be displayed in the log files of Bifröst on startup.

## Examples {#examples}

1. Simple:
    ```yaml
    ssh:
      addresses: [ ":22" ]
      # ...
    http:
      # ...
    session:
      type: fs
      # ...
    flows:
      - name: local
      # ...
    environments:
      # ...
    authorizations:
      # ...
    auditlogs:
      # ...
    monitoring:
      # ...
    housekeeping:
      # ...
    alternatives:
      # ...
    startMessage: ""
    ```

2. ??? plain "Local-account host configuration"
    ```yaml
    {{% snippet file="repository/contrib/configurations/on-host.yaml" %}}
    ```

3. ??? plain "Reusable Docker configuration with OpenID Connect authorization"
    This example is using the [Docker environment](environment/docker.md) with [OpenID Connect authorization](authorization/oidc/index.md).
    ```yaml
    environments:
      docker:
        type: docker
        image: alpine
    authorizations:
      default:
        type: oidcDeviceAuth
        rememberMe: allowedAndEnabledByDefault
        issuer: https://login.microsoftonline.com/my-great-tenant-uuid/v2.0
        clientId: my-great-client-uuid
        clientSecret: very-secret-secret
        scopes:
          - openid
          - email
          - profile
          - offline_access
    flows:
      - name: docker
        environment: docker
        # authorization is omitted: uses authorizations.default
        discoverAsSlug: docker
        requirement:
          http:
            includedSlug: '^docker$'
    ```
    Configure the [HTTP endpoint](connection/http/index.md) separately, then open `https://bifroest.example.org/#docker`. Without an `auditlogs.default` entry or an explicit flow selection, this example does not log audit events or record sessions.

    To also accept `bla-bla` as a Slug alias, use `includedSlug: '^(docker|bla-bla)$'` while keeping `discoverAsSlug: docker`. Open `/#bla-bla` to use that alias; its tab keeps the corresponding access link.
