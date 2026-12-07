---
description: Download and install Bifröst on Linux, choose Generic or PAM-enabled Extended, and find the SBOM for each package.
toc_depth: 3
---

# Installing Bifröst on Linux

Choose your architecture and edition below. Only formats supplied for this release are listed; the table does not imply that DEB or RPM packages exist.


## Editions {: #editions}

### Generic {: #generic}

Choose **Generic** when you do not need PAM authentication and want no additional shared-library dependencies. It requires kernel support for `PR_SET_CHILD_SUBREAPER`, available since Linux 3.4; newer architectures can require a newer kernel.

### Extended {: #extended}

Choose **Extended** for [PAM password authentication](../reference/authorization/local.md#property-pamService) with existing local accounts. It runs on Debian 12+, Ubuntu 22.04+ and Fedora 39+ with these libraries:

| Dependency | Shared library | Version |
| --- | --- | --- |
| [GNU C Library](https://www.gnu.org/software/libc/) | `libc.so.6` | 2.34+ |
| [Linux PAM](https://github.com/linux-pam/linux-pam) | `libpam.so.0` | 1.4+ |

PAM is normally installed already. If it is missing on Debian/Ubuntu, install it with `sudo apt install libpam0g`. Extended is available only for the architectures listed above.

## Packages and SBOMs {: #packages}

<<package_downloads("linux")>>

Each package has its own SPDX and CycloneDX inventories. Verify your download with [the SHA-256 checksum file](<<release_asset_url("bifroest-checksums.txt")>>).

## Installation {: #installation}

TGZ packages contain the executable, `README.md`, `SECURITY.md`, browser build metadata, license texts and `THIRD_PARTY_NOTICES.txt`.

The following fresh-install example uses **Extended on amd64** with an existing local user. Select the matching package above for another architecture. Review the [upgrade notes](upgrade.md) before replacing an existing installation.

1. **Prepare the host.** Use an existing local account and install the [Extended dependencies](#extended).
   **Port 22 must be free.** Stop the existing SSH server before starting Bifröst, and keep another way to access the host.

2. **Download, verify and extract the package.** Check it against the release's [SHA-256 checksums](<<release_asset_url("bifroest-checksums.txt")>>) before extracting it:

    ```bash
    curl -fLsS -o bifroest-linux-amd64-extended.tgz '<<release_asset_url("bifroest-linux-amd64-extended.tgz")>>'
    sudo tar -xzf bifroest-linux-amd64-extended.tgz -C /usr/bin bifroest
    ```

3. **Configure Bifröst.** Download the host configuration and review it before starting the service:

    ```bash
    sudo install -d -m 0750 /etc/engity/bifroest
    sudo curl -fLsS -o /etc/engity/bifroest/configuration.yaml '<<asset_url("contrib/configurations/on-host.yaml", True)>>'
    ```

4. **Install and start the systemd service:**

    ```bash
    sudo curl -fLsS -o /etc/systemd/system/bifroest.service '<<asset_url("contrib/systemd/bifroest.service", True)>>'
    sudo systemctl daemon-reload
    sudo systemctl enable --now bifroest.service
    ```

5. **Test a login** with that user's SSH key or password. Verify any changed SSH host key before continuing:

    ```bash
    ssh "$USER@localhost"
    ```

6. **Check or revert the installation if needed.** Inspect `sudo journalctl -u bifroest.service` if login fails. To revert, run `sudo systemctl disable --now bifroest.service` and restart the previous SSH server.

## Install from source {: #install-from-source}

Follow [Building Bifröst from source](source-builds.md) to build your own executable from the offline source bundle.

## Next steps

* Adjust [flows](../reference/flow.md), [local authorization](../reference/authorization/local.md) and [session environments](../reference/environment/index.md).
* [Use Bifröst in GitHub Actions](github-actions.md) for verified archive download and `PATH` setup in a job.
* [Return to installation overview](index.md).
