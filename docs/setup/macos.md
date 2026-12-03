---
description: Download and install Bifröst Generic on macOS, with Apple Silicon and Intel packages, service setup and package-specific SBOMs.
toc_depth: 3
---

# Installing Bifröst on macOS

Download **Generic** for macOS 13 or later. Choose `arm64` for Apple Silicon or `amd64` for Intel. No additional shared libraries are required. Extended is not available on macOS.

## Packages and SBOMs {: #packages}

<<package_downloads("darwin")>>

Each TGZ package has its own SPDX and CycloneDX inventories. Verify your download with [the SHA-256 checksum file](<<release_asset_url("bifroest-checksums.txt")>>).

## Editions {: #editions}

### Generic {: #generic}

Use **Generic** on macOS 13 or later. No additional shared libraries are required. The package contains the executable, `README.md`, `SECURITY.md`, browser build metadata, license texts and `THIRD_PARTY_NOTICES.txt`.

The asset filenames use `darwin`, Go's operating-system identifier for macOS.

### Extended {: #extended}

No Extended edition is distributed for macOS; use Generic.

## Installation {: #installation}

This fresh-install example uses **Generic on arm64** and an existing local user. Select the amd64 package above for an Intel Mac. Read the [upgrade notes](upgrade.md) before replacing an existing installation.

1. **Prepare the Mac.** Use an existing local account.
   **Port 22 must be free:** disable the existing SSH listener before starting Bifröst, and keep another way to access the Mac.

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
