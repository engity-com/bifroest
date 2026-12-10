---
description: Show help for Bifröst CLI commands.
title: Help
heading_title: bifroest --help
heading_id: bifroest-help
linkTitle: Help
---

Shows command-line help for Bifröst or for a selected command path.

## Syntax {#syntax}

{{% cli-syntax command="" arguments="[<command>...] --help" flagPrefix="help" %}}

{{% cli-syntax command="" arguments="<command>... --help" remote=true flagPrefix="help" %}}

## Arguments {#arguments}

### `command` { #argument-command }

`command` is an optional sequence such as `audit verify` or `key export public`. Without it, Bifröst shows the root help.

## Flags { #help-flags }

{{% flag name="help" typeJSON="{\"title\":\"bool\"}" idPrefix="help-" heading="3" defaultJSON="false" aliases="h" %}}
Shows help without running the selected command. For a remote target, help describes the commands and flags available to the integrated management client and does not open an SSH connection. See [general flags](index.md#general-flags).

## Examples {#examples}

```shell
bifroest --help
bifroest audit verify --help
bifroest @bifroest-admin recording play --help
```

## Availability {#availability}

{{% cli-availability remote=true direct_ssh=true %}}
