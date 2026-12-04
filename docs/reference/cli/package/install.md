---
description: Finish a native macOS PKG installation or update without changing existing service choices.
---

# `bifroest package install`

Finishes installation of an already deployed macOS PKG payload. Apple's Installer invokes this command from the core package's post-install hook. To deploy a downloaded PKG, use the [native installer](../../../setup/macos.md#installation), not this command.

## Syntax

<<cli_syntax("package install")>>

## Arguments

None.

## Flags {: #package-install-flags }

Includes [all general flags](../index.md#general-flags). There are no command-specific flags.

## Output

For a system installation, adds the optional `/usr/local/bin/bifroest` link when safe and unused. An existing command is preserved. If a valid package-managed service already exists, refreshes it while preserving its configuration path, watch option and loaded/stopped state. Does not create a service on a fresh program-only installation or adopt a manually managed service.

For a user installation, validates the installation location without creating a system service or modifying shell profiles. There is no structured output; errors return a nonzero exit status.

## Examples

### Finish an already deployed system payload

The PKG normally performs this step automatically:

```shell
sudo /Library/Engity/Bifroest/bifroest package install
```

To explicitly add the SSH service afterwards, use [`package configure`](configure.md).

## Availability

<<cli_availability(linux=False, windows=False)>>

Runs only from the fixed PKG program directory. System installations require root; user installations run as the owning user without elevation.
