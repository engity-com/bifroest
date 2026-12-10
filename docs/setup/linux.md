---
description: Download and install Bifröst on Linux with DEB, RPM, Arch, Alpine APK
  or TGZ, including service setup and package-specific SBOMs.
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

## Choose a package {#choose-a-package}

| Format | Use it on |
| --- | --- |
| **DEB** | Debian, Ubuntu and compatible distributions |
| **RPM** | Fedora and compatible distributions |
| **Arch** (`.pkg.tar.zst`) | Arch Linux and compatible ports |
| **APK** | Alpine Linux; Generic only |
| **TGZ** | Manual installation on any compatible distribution |

Native packages are downloadable release files, not package repositories.

## Packages and SBOMs { #packages}

{{< tabs group="package" label="Package formats" >}}
{{< package-tab os="linux" format="deb" >}}
{{< package-tab os="linux" format="rpm" >}}
{{< package-tab os="linux" format="archlinux" >}}
{{< package-tab os="linux" format="apk" >}}
{{< package-tab os="linux" format="pkg" >}}
{{< package-tab os="linux" format="msi" >}}
{{< package-tab os="linux" format="tgz" >}}
{{< package-tab os="linux" format="zip" >}}
{{< /tabs >}}

Downloads and SBOMs show **Generic | Extended**. Each format has its own inventories. Verify your download with [the SHA-256 checksums]({{< release-asset file="bifroest-checksums.txt" >}}). Older releases may offer only TGZ.

## Native package installation { #native-packages}

1. **Download and verify the package** for your architecture and edition from the [table above](#packages). Compare `sha256sum <file>` with its entry in the release's [SHA-256 checksums]({{< release-asset file="bifroest-checksums.txt" >}}) before installing.

2. **Install with your package manager.** Examples use amd64 Extended, except Alpine (Generic):

    | Distribution | Command |
    | --- | --- |
    | Debian/Ubuntu | `sudo apt install ./bifroest-linux-amd64-extended.deb` |
    | Fedora | `sudo dnf install ./bifroest-linux-amd64-extended.rpm` |
    | Arch Linux | `sudo pacman -U ./bifroest-linux-amd64-extended.pkg.tar.zst` |
    | Alpine Linux | `doas apk add --allow-untrusted ./bifroest-linux-amd64-generic.apk` |

    Packages are unsigned. Use APK's `--allow-untrusted` only for the verified local download. Arch likewise needs a policy allowing unsigned local packages; keep repository signature checks enabled.

3. **Review `/etc/engity/bifroest/configuration.yaml`.** The package creates a local-account example without overwriting existing configuration. **Port 22 must be free** before starting Bifröst; keep another way to access the host.

4. **Enable and start the service when ready.** Installation and updates do **not** enable, start or restart it:

    ```sh
    sudo bifroest service enable
    sudo bifroest service start
    ```

    On Alpine use `doas` instead of `sudo`. Services use systemd or OpenRC.

5. **Test a login** with an authorized local account and verify the SSH host key:

    ```sh
    ssh "$USER@localhost"
    ```

### Updates and removal {#updates-and-removal}

Install a newer package with the same package-manager command. Configuration and existing service state are preserved; restart deliberately to use the updated executable.

Generic is named `bifroest`; Extended is named `bifroest-extended`. Remove it with your package manager. Removal stops/disables the default service but preserves runtime data; purging can delete configuration. Back up before removing or switching editions.

## Manual TGZ installation { #installation}

This fresh-install example uses **Extended on amd64** with an existing local account and the [required libraries](#extended). **Port 22 must be free**; keep another way to access the host. Read the [upgrade notes](upgrade.md) before replacing an existing installation.

1. **Download, verify and extract the TGZ.** Check the release's [SHA-256 checksums]({{< release-asset file="bifroest-checksums.txt" >}}) before extracting:

    ```bash
    curl -fLsS -o bifroest-linux-amd64-extended.tgz '{{< release-asset file="bifroest-linux-amd64-extended.tgz" >}}'
    sudo tar -xzf bifroest-linux-amd64-extended.tgz -C /usr/bin bifroest
    ```

2. **Configure Bifröst.** Download and review the host configuration:

    ```bash
    sudo install -d -m 0750 /etc/engity/bifroest
    sudo curl -fLsS -o /etc/engity/bifroest/configuration.yaml '{{< repository-url file="contrib/configurations/on-host.yaml" raw=true >}}'
    ```

3. **Install and start the service:**

    ```bash
    sudo bifroest service install
    ```

4. **Test a login** and verify the SSH host key:

    ```bash
    ssh "$USER@localhost"
    ```

5. **Check or remove the service if needed.** Inspect the service logs if login fails. Run `sudo bifroest service remove` to remove it, then restart the previous SSH server.

## Named instances and user services {#named-instances-and-user-services}

The [service CLI](../reference/cli/service/install.md) also supports custom names, system/user scope and custom definition directories. User services need an unprivileged configuration, normally on port 2222, at `$XDG_CONFIG_HOME/engity/bifroest/configuration.yaml` (`~/.config` by default).

```sh
bifroest service install --serviceScope=user --serviceName=bifroest-dev
```

Run without `sudo`/`doas`. Binary/configuration files and parent directories must have protected ownership and permissions: root-owned for system services; root or current-user-owned for user services. OpenRC user mode also needs `--user`-capable tools, a private `XDG_RUNTIME_DIR` and an initialized user session. Bifröst does not enable lingering.

Remove additional named/user services before uninstalling their shared executable.

## Install from source { #install-from-source}

Follow [Building Bifröst from source](source-builds.md) to build your own executable from the offline source bundle.

## Next steps {#next-steps}

* Adjust [flows](../reference/flow.md), [local authorization](../reference/authorization/local.md) and [session environments](../reference/environment/index.md).
* [Use Bifröst in GitHub Actions](github-actions.md) for verified archive download and `PATH` setup in a job.
* [Return to installation overview](index.md).
