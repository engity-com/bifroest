---
description: Print Bifröst version and build information.
title: version
heading_title: bifroest version
heading_id: version
linkTitle: version
---

Prints the version of the current Bifröst executable. Long output additionally includes build, revision, edition, platform, vendor, and feature information.

## Syntax {#syntax}

{{% cli-syntax command="version" %}}

{{% cli-syntax command="version" remote=true %}}

## Arguments {#arguments}

None.

## Flags { #version-flags }

Includes [all general flags](index.md#general-flags).

{{% flag name="long" typeJSON="{\"title\":\"bool\"}" idPrefix="version-" heading="3" defaultJSON="true" %}}
Controls whether detailed build information is printed. Detailed output is the default. Use `--long=false` for the short version format; `--long` (or `--long=true`) selects detailed output explicitly. This also applies to remote management commands.

## Output {#output}

Version text on stdout. Long output includes the build, revision, edition, platform, vendor and enabled features. There is no `--format` flag.

## Examples {#examples}

### Compare workstation and server versions {#compare-workstation-and-server-versions}

1. Inspect the workstation binary:

    ```shell
    bifroest version --long=false
    ```

2. With the [management alias](../../guides/management.md) configured, inspect the server:

    ```shell
    bifroest @bifroest-admin version --long=false
    ```

## Availability {#availability}

{{% cli-availability remote=true direct_ssh=true %}}

Remote queries report the server's version and require `access.version.read`.
