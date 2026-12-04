---
description: Download and install Bifröst Generic on macOS arm64 or amd64 with PKG or TGZ, including service setup and package-specific SBOMs.
toc_depth: 3
---

# Installing Bifröst on macOS

Download **Generic** for macOS 13 or later. Choose `arm64` for Apple Silicon or `amd64` for Intel. No additional shared libraries are required. Extended is not available on macOS.

## Editions {: #editions}

### Generic {: #generic}

Use **Generic** on macOS 13 or later. It is available as a native PKG installer or portable TGZ archive for `arm64` (Apple Silicon) and `amd64` (Intel), with no additional shared-library dependencies. Both formats contain the executable, `README.md`, `SECURITY.md`, browser build metadata, license texts and `THIRD_PARTY_NOTICES.txt`.

The asset filenames use `darwin`, Go's operating-system identifier for macOS.

### Extended {: #extended}

No Extended edition is distributed for macOS; use Generic.

## Choose PKG or TGZ

| Format            | Use it when                                                                                                                                                                               |
|-------------------|-------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| **PKG installer** | You want a native setup wizard, user or system installation, and optional system SSH service installation. The same package supports unattended deployment with Apple's `installer` tool. |
| **TGZ archive**   | You want to extract the files yourself, choose how to run Bifröst, and manage its service manually.                                                                                       |

Unlike Windows MSI, PKG does not provide an Apps-style removal entry. Use the [package uninstall command](#updates-and-removal) for PKG-managed installations.

## Packages and SBOMs {: #packages}

<<package_downloads("darwin")>>

Use the SBOMs on the same row as your download: a PKG installer and a TGZ archive have different contents and their own SPDX and CycloneDX inventories. Verify your download with [the SHA-256 checksum file](<<release_asset_url("bifroest-checksums.txt")>>). Older releases may offer only the TGZ archive; the table reflects that release's actual packages.

## PKG installation {: #installation}

1. **Download and verify the PKG** for your Mac's native architecture from the table above. Open it in Finder. Release installers are signed with Developer ID Installer and notarized; the executable has its own Developer ID Application signature.

2. **Choose the installation scope:**

    | Scope       | Program directory           | System SSH service                             |
    |-------------|-----------------------------|------------------------------------------------|
    | Only for me | `~/Library/Engity/Bifroest` | Not supported                                  |
    | All users   | `/Library/Engity/Bifroest`  | Optional; administrator authorization required |

    User installation is for the command-line program, not a login-independent SSH server for other local accounts. Leave the system-service components unchecked when installing into your home directory. No shell profile is modified.

3. **Choose whether to install the system SSH service.** Program-only installation is the default. Select the service to install its LaunchDaemon; leave **Enable and start** unchecked to keep it disabled until the configuration has been reviewed.

    **Port 22 must be free** before enabling a fresh server. The installer never disables Apple's Remote Login, changes its access rules, or grants Full Disk Access. Keep an alternative way to access the Mac.

4. **Review the configuration and check the program.** A service installation creates `/Library/Application Support/Engity/Bifroest/configuration.yaml` only when absent. Existing configuration and host keys are preserved. System installations add `/usr/local/bin/bifroest` only if that path is unused or already belongs to this installation; an existing Homebrew/manual command is never overwritten:

    ```sh
    /Library/Engity/Bifroest/bifroest version
    ```

    For a user installation, use `"$HOME/Library/Engity/Bifroest/bifroest"` instead. Enable a deliberately disabled service after reviewing its configuration with `sudo /Library/Engity/Bifroest/bifroest service start`.

5. **Test SSH if you enabled the service.** Verify its host key before trusting the first connection, then log in with an authorized existing local account:

    ```sh
    ssh "$USER@localhost"
    ```

    macOS privacy protections (TCC) still apply to SSH sessions, including when the daemon runs as root. If access to protected data is required, authorize that access deliberately; managed Macs may use an appropriate PPPC profile.

### Updates and removal

Install the newer PKG in the **same scope**. System updates refresh a package-managed daemon while preserving its configuration path, watch option and running/stopped state. They do not adopt an independently installed LaunchDaemon. Configuration, host keys, state and logs are outside the replaceable program payload.

To uninstall a system PKG installation:

```sh
sudo /Library/Engity/Bifroest/bifroest package uninstall
```

For a user installation:

```sh
"$HOME/Library/Engity/Bifroest/bifroest" package uninstall
```

The uninstaller removes known package-owned files, its own optional CLI link and receipts, and its own system service. It preserves configuration, keys, state, logs and user-added files. Do not separately remove a PKG-managed service with `service remove`; do not use `pkgutil --forget` as a file uninstaller.

### Unattended installation

The same native PKG can be installed with Apple's `installer` tool and standard macOS device-management tooling. The default is **system-wide program files only**, with no dependency on a logged-in user or installation dialogs:

```sh
sudo installer -pkg ./bifroest-darwin-arm64-generic.pkg -target /
```

To explicitly select the SSH service and enable it, use Apple's `-applyChoiceChangesXML` option with the [server choices file](<<asset_url("contrib/packages/macos/server-choices.xml", True)>>), or run `sudo /Library/Engity/Bifroest/bifroest package configure --service --start=true` after deploying and reviewing the configuration. Installer UI choices are not a device-management policy. Product-specific detection, reporting and removal integrations are outside the standard PKG contract; no Intune-specific integration is claimed.

## Manual TGZ installation

This fresh-install example uses **Generic on arm64** and an existing local user. Select the amd64 package above for an Intel Mac. Read the [upgrade notes](upgrade.md) before replacing an existing installation.

Do not use the manual service install/remove commands below for a PKG-managed installation.

1. **Prepare the Mac.** Use an existing local account. **Port 22 must be free:** disable the existing SSH listener before starting Bifröst, and keep another way to access the Mac.

2. **Download, verify and extract the package.** Check it against the release's [SHA-256 checksums](<<release_asset_url("bifroest-checksums.txt")>>) before extracting it:

    ```sh
    curl -fLsS -o bifroest-darwin-arm64-generic.tgz '<<release_asset_url("bifroest-darwin-arm64-generic.tgz")>>'
    sudo install -d /usr/local/bin
    sudo tar -xzf bifroest-darwin-arm64-generic.tgz -C /usr/local/bin bifroest
    ```

3. **Configure Bifröst.** Download the host configuration and review it before starting the service. Keep it readable only by the service account:

    ```sh
    sudo install -d -o root -g wheel -m 0750 '/Library/Application Support/Engity/Bifroest'
    sudo curl -fLsS -o '/Library/Application Support/Engity/Bifroest/configuration.yaml' '<<asset_url("contrib/configurations/on-host.yaml", True)>>'
    sudo chown root:wheel '/Library/Application Support/Engity/Bifroest/configuration.yaml'
    sudo chmod 0640 '/Library/Application Support/Engity/Bifroest/configuration.yaml'
    ```

4. **Install and start the service:**

    ```sh
    sudo /usr/local/bin/bifroest service install
    ```

5. **Test a login** with that user's SSH key or password. Verify any changed SSH host key before continuing:

    ```sh
    ssh "$USER@localhost"
    ```

6. **Check or revert the installation if needed.** Inspect `/Library/Logs/Engity/Bifroest` if login fails. To revert, run `sudo /Library/PrivilegedHelperTools/com.engity.bifroest service remove` and re-enable Remote Login.

## Next steps

* [Configure local-account authentication](../reference/authorization/local.md).
* [Review upgrade notes](upgrade.md) before replacing an existing installation.
* [Return to installation overview](index.md).
