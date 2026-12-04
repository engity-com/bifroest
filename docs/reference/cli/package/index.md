---
description: Manage native macOS PKG installations and their optional system SSH service.
---

# `bifroest package`

These macOS-only commands finish a native PKG installation, configure its optional system SSH service, or remove the package-owned files. They operate on an existing [PKG installation](../../../setup/macos.md#installation); they do not install a downloaded PKG.

## Commands

| Command | Purpose |
| --- | --- |
| [`install`](install.md) | Finish installation or update while preserving existing service settings. |
| [`configure`](configure.md) | Explicitly configure the package-managed system SSH service. |
| [`uninstall`](uninstall.md) | Remove package-owned files and service registration, preserving persistent data. |

Use the executable in `/Library/Engity/Bifroest` as root for system installations, or the executable in your own `~/Library/Engity/Bifroest` without elevation for user installations. Scope is determined from the executable's location and effective user, not from `HOME` or `SUDO_USER`. Copies outside these locations cannot perform package operations.

For manually deployed TGZ installations, use [`service`](../service/index.md) instead.

## Examples

See the [macOS PKG guide](../../../setup/macos.md#installation) for installation, updates, unattended deployment and removal.
