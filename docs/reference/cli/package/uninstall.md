---
description: Remove a native macOS PKG installation while preserving configuration, host keys, state and logs.
---

# `bifroest package uninstall`

Removes the current macOS PKG installation using its validated `package-files.json` inventory. Only known package-owned files are removed; user-added files, configuration, host keys, state and logs are preserved.

## Syntax

<<cli_syntax("package uninstall")>>

## Arguments

None.

## Flags {: #package-uninstall-flags }

Includes [all general flags](../index.md#general-flags). There are no command-specific flags.

## Output

For a system installation, stops and removes its package-managed service and removes its own optional CLI link when safe. Removes the inventoried program files and forgets the package receipts. An independently managed service is not removed. The program directory is removed only if empty.

On success, prints `Preserved configuration, host keys, state and logs.` Errors return a nonzero exit status. There is no structured output.

## Examples

### Remove a system installation

```shell
sudo /Library/Engity/Bifroest/bifroest package uninstall
```

### Remove your own user installation

Run without elevation:

```shell
"$HOME/Library/Engity/Bifroest/bifroest" package uninstall
```

Do not use `service remove` for a PKG-managed service. `pkgutil --forget` alone removes receipts, not program files.

## Availability

<<cli_availability(linux=False, windows=False)>>

Runs only from the fixed PKG program directory. System installations require root; user installations run as the owning user without elevation.
