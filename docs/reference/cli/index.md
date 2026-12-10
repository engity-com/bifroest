---
description: Find Bifröst commands, their arguments, and local or remote usage.
title: Command line interface (CLI)
heading_title: Command line interface (CLI)
heading_id: command-line-interface-cli
linkTitle: Command line interface
---

Use `bifroest` to run the server, inspect its state, manage SSH keys, and work with signed audit journals and session recordings.

## Find a command {#find-a-command}

| Command | Purpose |
| --- | --- |
| [`serve`](serve.md) | Run the Bifröst server. |
| [`test`](test.md) | Run offline configuration tests and write text, JSON or JUnit results. |
| [`flow`](flow/index.md) | List configured flows and inspect their settings. |
| [`session`](session/index.md) | Inspect sessions; remotely disconnect or dispose of them. |
| [`metrics`](metrics/index.md) | Query operational metric snapshots through management SSH. |
| [`audit`](audit/index.md) | Inspect audit logs and events; verify, export or merge journals. |
| [`recording`](recording/index.md) | Find, inspect, verify, export and play session recordings. |
| [`key`](key/index.md) | Generate keys and exchange SSH trust material. |
| [`id`](id/index.md) | Convert UUID and Base58 representations locally. |
| [`service`](service/index.md) | Install, enable and control Linux systemd/OpenRC services, Windows services or a macOS LaunchDaemon. |
| [`version`](version.md) | Show version and build information. |

Each executable command's reference documents its syntax, arguments, flags, output, examples and availability.

## Choose how to call it {#choose-how-to-call-it}

* **On the Bifröst host:** `bifroest session ls` reads the configured local storage.
* **From an administrator's workstation:** `bifroest @bifroest-admin session ls` uses the integrated SSH client.
* **Through a standard SSH client:** `ssh management@bifroest.example.org 'session ls'` runs a command in the authorized management flow.
* **With copied evidence:** `bifroest recording verify --expectedProducerId PRODUCER_ID session.bcast` verifies a local artifact.

Read [Invocation and data sources](usage.md) for configuration paths and the difference between an execution mode and a file input. [Remote access](management.md) documents SSH targets, authentication and client settings.

## General flags { #general-flags }

The executable's general flags are:

* [`--help`](usage.md#flag-help)<span id="flag-help"></span>
* [`--log.level`](usage.md#flag-log.level)<span id="flag-log.level"></span>
* [`--log.format`](usage.md#flag-log.format)<span id="flag-log.format"></span>
* [`--log.colorMode`](usage.md#flag-log.colorMode)<span id="flag-log.colorMode"></span>

Command-specific flags such as `--format`, `--configuration` and `--output` are documented on the commands that accept them. Direct SSH uses the server's log settings.

For more background, see [Output and errors](output.md) and [Trust and verification](verification.md).

## Examples {#examples}

For a complete setup followed by actual commands, choose an end-to-end guide:

* [Manage a Bifröst host remotely](../../guides/management.md).
* [Test a configuration before deployment](../../guides/testing.md).
* [Record, find and replay a session](../../guides/recording.md).
* [Verify encrypted evidence on a workstation](../../guides/evidence.md).

For help with an installed version, use `bifroest --help` or `bifroest recording play --help`.
