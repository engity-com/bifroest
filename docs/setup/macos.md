---
description: Download and install Bifröst Generic on macOS arm64 or amd64 with PKG
  or TGZ, including service setup and package-specific SBOMs.
toc_depth: 3
title: macOS
heading_title: Installing Bifröst on macOS
heading_id: installing-bifrost-on-macos
linkTitle: macOS
---

Download **Generic** for macOS 13 or later. Choose `arm64` for Apple Silicon or `amd64` for Intel. No additional shared libraries are required. Extended is not available on macOS.

## Editions { #editions}

### Generic { #generic}

Use **Generic** on macOS 13 or later. It is available as a native PKG installer or portable TGZ archive for `arm64` (Apple Silicon) and `amd64` (Intel), with no additional shared-library dependencies. Both formats contain the executable, `README.md`, `SECURITY.md`, browser build metadata, license texts and `THIRD_PARTY_NOTICES.txt`.

The asset filenames use `darwin`, Go's operating-system identifier for macOS.

### Extended { #extended}

No Extended edition is distributed for macOS; use Generic.

## Choose PKG or TGZ {#choose-pkg-or-tgz}

| Format            | Use it when                                                                                                                                                                               |
|-------------------|-------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| **PKG installer** | You want a native setup wizard, user or system installation, and optional system SSH service installation. The same package supports unattended deployment with Apple's `installer` tool. |
| **TGZ archive**   | You want to extract the files yourself, choose how to run Bifröst, and manage its service manually.                                                                                       |

Unlike Windows MSI, PKG does not provide an Apps-style removal entry. To [uninstall](#updates-and-removal), reopen the PKG or use the script included in the program directory.

## Packages and SBOMs { #packages}

{{< tabs group="package" label="Package formats" >}}
{{< package-tab os="darwin" format="deb" >}}
{{< package-tab os="darwin" format="rpm" >}}
{{< package-tab os="darwin" format="archlinux" >}}
{{< package-tab os="darwin" format="apk" >}}
{{< package-tab os="darwin" format="pkg" >}}
{{< package-tab os="darwin" format="msi" >}}
{{< package-tab os="darwin" format="tgz" >}}
{{< package-tab os="darwin" format="zip" >}}
{{< /tabs >}}

Downloads and SBOMs show **Generic | Extended**. PKG and TGZ have their own inventories. Verify your download with [the SHA-256 checksums]({{< release-asset file="bifroest-checksums.txt" >}}). Older releases may offer only TGZ.

## PKG installation { #installation}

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

### Updates and removal {#updates-and-removal}

To update, install the newer PKG in the **same scope**. Existing configuration and service settings are preserved.

To remove only the system service while keeping the program, run `sudo /Library/Engity/Bifroest/bifroest service remove`. Later PKG updates leave it removed unless you explicitly select service installation again. To reinstall it from the CLI, review the existing configuration and run `sudo /Library/Engity/Bifroest/bifroest service install`.

To remove Bifröst graphically, reopen the PKG, choose the **same scope**, and select **Uninstall Bifröst** in the installation-type choices. Installation and removal cannot run together.

Alternatively, run the included script. For a system installation:

```sh
sudo /Library/Engity/Bifroest/uninstall
```

For a user installation:

```sh
"$HOME/Library/Engity/Bifroest/uninstall"
```

The uninstaller removes the program and its package-managed service. Configuration, host keys, state, logs and user-added files are preserved.

### Unattended installation {#unattended-installation}

The same native PKG can be installed with Apple's `installer` tool and standard macOS device-management tooling. The default is **system-wide program files only**, with no dependency on a logged-in user or installation dialogs:

```sh
sudo installer -pkg ./bifroest-darwin-arm64-generic.pkg -target /
```

To explicitly select the SSH service and enable it, use Apple's `-applyChoiceChangesXML` option with the [server choices file]({{< repository-url file="contrib/packages/macos/server-choices.xml" raw=true >}}). Review the configuration before starting the service. Installer UI choices are not a device-management policy.

## Manual TGZ installation {#manual-tgz-installation}

This fresh-install example uses **Generic on arm64** and an existing local user. Select the amd64 package above for an Intel Mac. Read the [upgrade notes](upgrade.md) before replacing an existing installation.

1. **Prepare the Mac.** Use an existing local account. **Port 22 must be free:** disable the existing SSH listener before starting Bifröst, and keep another way to access the Mac.

2. **Download, verify and extract the package.** Check it against the release's [SHA-256 checksums]({{< release-asset file="bifroest-checksums.txt" >}}) before extracting it:

    ```sh
    curl -fLsS -o bifroest-darwin-arm64-generic.tgz '{{< release-asset file="bifroest-darwin-arm64-generic.tgz" >}}'
    sudo install -d /usr/local/bin
    sudo tar -xzf bifroest-darwin-arm64-generic.tgz -C /usr/local/bin bifroest
    ```

3. **Configure Bifröst.** Download the host configuration and review it before starting the service. Keep it readable only by the service account:

    ```sh
    sudo install -d -o root -g wheel -m 0750 '/Library/Application Support/Engity/Bifroest'
    sudo curl -fLsS -o '/Library/Application Support/Engity/Bifroest/configuration.yaml' '{{< repository-url file="contrib/configurations/on-host.yaml" raw=true >}}'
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

## Install from source { #install-from-source}

Follow [Building Bifröst from source](source-builds.md) to build your own executable from the offline source bundle.

## Next steps {#next-steps}

* [Configure local-account authentication](../reference/authorization/local.md).
* [Review upgrade notes](upgrade.md) before replacing an existing installation.
* [Return to installation overview](index.md).
