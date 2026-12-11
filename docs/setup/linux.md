---
description: Install Bifröst on Linux from COPR or with DEB, RPM, Arch, Alpine APK
  or TGZ downloads, including service setup and package-specific SBOMs.
toc_depth: 3
title: Linux
heading_title: Installing Bifröst on Linux
heading_id: installing-bifrost-on-linux
linkTitle: Linux
---

Choose the package matching your distribution, architecture and edition.

## Editions { #editions}

### Generic { #generic}

Use **Generic** without PAM or additional shared-library dependencies. It also runs on Alpine Linux (musl). It requires Linux 3.4 or later; newer architectures can require a newer kernel.

### Extended { #extended}

Use **Extended** for [PAM authentication](../reference/authorization/local.md#property-pamService) with existing local accounts, for example on Debian 12+, Ubuntu 22.04+ or Fedora 39+. It requires:

| Dependency | Shared library | Version |
| --- | --- | --- |
| [GNU C Library](https://www.gnu.org/software/libc/) | `libc.so.6` | 2.34+ |
| [Linux PAM](https://github.com/linux-pam/linux-pam) | `libpam.so.0` | 1.4+ |

Extended is not available for Alpine Linux.

## Choose approach {#choose-approach}

| Approach | Use it when |
| --- | --- |
| [**COPR repository**](#copr) | You want native Extended RPMs and package-manager updates on an enabled Fedora, Enterprise Linux, Amazon Linux 2023 or openSUSE Leap 16.0 target. |
| [**Release package**](#packages) | You want to download and verify a particular release's DEB, RPM, Arch or Alpine APK package yourself. |
| [**TGZ archive**](#archive) | You want to extract the executable and manage its service manually. |

## COPR {#copr}

The upstream-maintained [`engity/bifroest` COPR project](https://copr.fedorainfracloud.org/coprs/engity/bifroest/) builds native **Extended** RPMs from verified release sources using distribution toolchains. The package is named **`bifroest`**, not `bifroest-extended`; there is no edition to select.

1. **Enable the repository and install Bifröst.** Use the instructions for your distribution:

   > [!NOTE]
   > Review the COPR project and its signing key before trusting the repository. Keep package signature verification enabled. Do not install COPR and GitHub release RPMs side by side; back up and remove the previous package before switching.
   >
   > COPR RPMs are signed native distribution builds, not copies of the GitHub release RPMs. GitHub package checksums and SBOMs do not describe them; the installed package includes its own license notices and compiler/browser metadata.

    * **Fedora and compatible Enterprise Linux targets**:

        ```sh
        sudo dnf copr enable engity/bifroest
        sudo dnf install bifroest
        ```

        If `dnf copr` is unavailable, install your distribution's DNF COPR plugin first.

    * **Amazon Linux 2023**:

        ```sh
        sudo curl -fLsS -o /etc/yum.repos.d/engity-bifroest.repo 'https://copr.fedorainfracloud.org/coprs/engity/bifroest/repo/amazonlinux-2023/engity-bifroest-amazonlinux-2023.repo'
        sudo dnf install bifroest
        ```

    * **openSUSE Leap 16.0**:

        ```sh
        sudo zypper addrepo 'https://copr.fedorainfracloud.org/coprs/engity/bifroest/repo/opensuse-leap-16.0/engity-bifroest-opensuse-leap-16.0.repo'
        sudo zypper refresh
        sudo zypper install bifroest
        ```

2. **Verify the installation**:

    ```sh
    bifroest version --long=true
    ```

3. <a id="configure-and-start"></a>(Optional) **Enable and start the service**:

   1. **Review `/etc/engity/bifroest/configuration.yaml`.** The package creates a local-account example without overwriting existing configuration. **Port 22 must be free** before starting Bifröst; keep another way to access the host.

   2. **Enable and start the service when ready.** Installation and updates do **not** enable, start or restart it:

        ```sh
        sudo bifroest service enable
        sudo bifroest service start
        ```

   3. **Test a login** with an authorized local account and verify the SSH host key:

        ```sh
        ssh "$USER@localhost"
        ```

## Release packages { #package }

1. <a id="native-packages"></a><a id="choose-a-package"></a><a id="packages"></a>**Choose a package**:

    {{< tabs group="package" label="Package formats" >}}
    {{< package-tab os="linux" format="deb" >}}
    {{< package-tab os="linux" format="rpm" >}}
    {{< package-tab os="linux" format="archlinux" >}}
    {{< package-tab os="linux" format="apk" >}}
    {{< /tabs >}}

2. **Download and verify the package** for your architecture and edition from the [table above](#packages). Compare `sha256sum <file>` with its entry in the release's [SHA-256 checksums]({{< release-asset file="bifroest-checksums.txt" >}}) before installing.

3. **Install with your package manager.** Examples use amd64 Extended, except Alpine (Generic):

   > [!NOTE]
   > Packages are unsigned. Use APK's `--allow-untrusted` only for the verified local download. Arch likewise needs a policy allowing unsigned local packages; keep repository signature checks enabled.

    * **Debian/Ubuntu**:

      ```shell
      sudo apt install ./bifroest-linux-amd64-extended.deb
      ```
    * **Fedora/Red Hat**:

      ```shell
      sudo dnf install ./bifroest-linux-amd64-extended.rpm
      ```
    * **Arch Linux**:

      ```shell
      sudo pacman -U ./bifroest-linux-amd64-extended.pkg.tar.zst
      ```
    * **Alpine Linux**:

      ```shell
      doas apk add --allow-untrusted ./bifroest-linux-amd64-generic.apk
      ```

4. (Optional) **Enable and start the service**:

   1. **Review `/etc/engity/bifroest/configuration.yaml`.** The package creates a local-account example without overwriting existing configuration. **Port 22 must be free** before starting Bifröst; keep another way to access the host.

   2. **Enable and start the service when ready.** Installation and updates do **not** enable, start or restart it:

        ```sh
        sudo bifroest service enable
        sudo bifroest service start
        ```

        On Alpine use `doas` instead of `sudo`. Services use systemd or OpenRC.

   3. **Test a login** with an authorized local account and verify the SSH host key:

        ```sh
        ssh "$USER@localhost"
        ```

## Archive { #archive }

<a id="installation"></a>This fresh-install example uses **Extended on amd64** with an existing local account and the [required libraries](#extended). **Port 22 must be free**; keep another way to access the host. Read the [upgrade notes](upgrade.md) before replacing an existing installation.

1. {{< package-archive-anchor os="linux" format="tgz" >}}<a id="archives"></a>**Choose an archive**:

   {{< tabs group="package" label="Package formats" >}}
   {{< package-tab os="linux" format="tgz" >}}
   {{< package-tab os="linux" format="zip" >}}
   {{< /tabs >}}

2. **Download, verify and extract the archive** for your architecture and edition from the [table above](#archives). Check the release's [SHA-256 checksums]({{< release-asset file="bifroest-checksums.txt" >}}) before extracting:

    ```bash
    curl -fLsS -o bifroest-linux-amd64-extended.tgz '{{< release-asset file="bifroest-linux-amd64-extended.tgz" >}}'
    sudo tar -xzf bifroest-linux-amd64-extended.tgz -C /usr/bin bifroest
    ```

3. **Configure Bifröst.** Download and review the host configuration:

    ```bash
    sudo install -d -m 0750 /etc/engity/bifroest
    sudo curl -fLsS -o /etc/engity/bifroest/configuration.yaml '{{< repository-url file="contrib/configurations/on-host.yaml" raw=true >}}'
    ```

4. (Optional) **Install and start the service**:

   1. **Install the service**:

       ```bash
       sudo bifroest service install
       ```

   2. **Test a login** and verify the SSH host key:

      ```bash
      ssh "$USER@localhost"
      ```

## Install from source { #install-from-source}

Follow [Building Bifröst from source](source-builds.md) to build your own executable from the offline source bundle.

## Next steps {#next-steps}

* Adjust [flows](../reference/flow.md), [local authorization](../reference/authorization/local.md) and [session environments](../reference/environment/index.md).
* [Use Bifröst in GitHub Actions](github-actions.md) for verified archive download and `PATH` setup in a job.
* [Return to installation overview](index.md).
