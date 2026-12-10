---
description: Start the Bifröst server.
title: serve
heading_title: bifroest serve
heading_id: run
linkTitle: serve
---

Starts Bifröst with the selected [configuration](../configuration.md) and runs until the process receives a termination signal. On Windows, the command also acts as the service entry point when launched by the Service Control Manager.

```shell
bifroest serve
```

## Syntax {#syntax}

{{% cli-syntax command="serve" flagPrefix="run" %}}

`run` is an alias of `serve`.

## Arguments {#arguments}

None.

## Flags { #run-flags }

Includes [all general flags](index.md#general-flags).

{{% flag name="configuration" typeJSON="{\"title\":\"File Path\",\"ref\":\"../data-type.md#file-path\",\"args\":[{\"title\":\"Configuration\",\"ref\":\"../configuration.md\"}]}" idPrefix="run-" heading="3" defaultJSON="\"<os specific>\"" aliases="c" %}}
Configuration file to load.

The default depends on the platform:

* Linux: `/etc/engity/bifroest/configuration.yaml`
* macOS: `/Library/Application Support/Engity/Bifroest/configuration.yaml`
* Windows: `C:\ProgramData\Engity\Bifroest\configuration.yaml`

{{% flag name="watch" typeJSON="{\"title\":\"off | preserve | reconnect | reuse\"}" idPrefix="run-" heading="3" defaultJSON="\"off\"" %}}
Watches the selected configuration file. A bare `--watch` means `--watch=preserve`; without the flag, watching stays off. `false`, `no` and `0` are aliases for `off`; `true` means `preserve`.

`preserve` retains existing connections on their admitted configuration. `reconnect` closes connections of flows with relevant changes. `reuse` preserves connections and additionally permits more existing sessions to be reused after fresh authentication and target/credential checks. Known presentation-only changes do not invalidate browser grants or force reconnection in any mode. Invalid or unsupported candidates are rejected as a whole. See the [mode definitions, supported scope and monitoring](../../setup/operations.md#reload-configuration-without-restarting).

{{% flag name="serviceName" typeJSON="{\"title\":\"string\"}" idPrefix="run-" heading="3" defaultJSON="\"engity-bifroest\"" %}}
Windows only. Name registered with SCM; supplied by [`service install`](service/install.md).

## Output {#output}

Logs are written to stderr. Startup failure returns a nonzero exit status. An interrupt requests shutdown.

## Examples {#examples}

### Start a configured server {#start-a-configured-server}

1. Prepare a valid [host configuration](../../setup/index.md), or the two-flow configuration from [the management guide](../../guides/management.md).
2. Run Bifröst as the intended service user with the required host permissions:

    ```shell
    bifroest serve --configuration /etc/engity/bifroest/configuration.yaml
    ```

    For an installed system service, use its service manager instead of starting a second process on the same address and repositories.

### Opt into live reload {#opt-into-live-reload}

```shell
bifroest serve --configuration configuration.yaml --watch
```

The flag also works with `run` and can be persisted through [`service install`](service/install.md#service-install-flag-watch). It is an invocation option, not a Bifröst YAML property.

## Availability {#availability}

{{% cli-availability %}}

For installation and control through the platform service manager, see [`service`](service/index.md).
