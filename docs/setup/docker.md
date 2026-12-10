---
description: How to install, configure and run Bifröst inside Docker.
toc_depth: 3
title: Docker/OCI
heading_title: Installing Bifröst in Docker
heading_id: installing-in-docker
linkTitle: Docker/OCI
---

> [!TIP]
>  This guide runs Bifröst in Docker. For host installation, choose [Windows](windows.md), [Linux](linux.md) or [macOS](macos.md); for a cluster, see [Kubernetes with Helm](kubernetes.md).
>

## Before we start {#before-we-start}

Choose the operating system and architecture of the **container host**, not of the workstation from which you run Docker.

## Pull this release {#pull-this-release}

```sh {title="Generic"}
docker pull {{< container-uri tag="generic*" >}}
```

```sh {title="Extended"}
docker pull {{< container-uri tag="extended*" >}}
```

Choose Generic when you do not need PAM, or Extended for PAM support on its supported Linux platforms. Full version tags, including alpha/beta suffixes, select a release. Moving tags such as `latest`, `generic`, `extended`, and major/minor aliases refer only to stable releases. See [all container tags](https://github.com/engity-com/bifroest/pkgs/container/bifroest).

## Supported platforms {#supported-platforms}

{{< compatibility-matrix packaging="image" >}}

Cells show **Generic | Extended** support. macOS hosts run Linux images through their container runtime; there is no native macOS container image. Windows images use Nano Server LTSC 2022 and are subject to Microsoft's host/container version compatibility rules.

### Linux {#linux}

> [!NOTE]
>  This guide assumes you have a Linux distribution with [systemd](https://systemd.io/) running. This reflects the majority of all actual distributions, such as Ubuntu, Debian, Fedora, ...
>

1. [Ensure you have a working docker instance installed.](https://docs.docker.com/engine/install/)

2. Configure Bifröst. For example download the demo configuration and adjust it to your needs (see [documentation of configuration](../reference/configuration.md) for the documentation about it):
   ```shell
   sudo mkdir -p /etc/engity/bifroest/
   sudo curl -sSLf {{< repository-url file="contrib/configurations/simple-inside-docker.yaml" raw=true >}} -o /etc/engity/bifroest/configuration.yaml
   # Adjust it to your needs
   sudo vi /etc/engity/bifroest/configuration.yaml
   ```

3. Enable Bifröst to always run on your system, by downloading [our example service configuration]({{< repository-url file="contrib/systemd/bifroest-in-docker.service" raw=false >}}):
   ```shell
   sudo curl -sSLf {{< repository-url file="contrib/systemd/bifroest-in-docker.service" raw=true >}} -o /etc/systemd/system/bifroest.service
   # Adjust it to your needs
   sudo vi /etc/systemd/system/bifroest.service
   ```

    > [!NOTE]
    >  On a release-specific documentation page, set `Environment=IMAGE={{< container-uri tag="*" >}}` in the service file to run that release. Its default `:latest` selects a moving stable release, not an alpha or beta release.
    >

4. Reload the systemd daemon:
   ```shell
   sudo systemctl daemon-reload
   ```

5. Enable and start Bifröst:
   ```shell
   sudo systemctl enable bifroest.service
   sudo systemctl start bifroest.service
   ```

6. If you're using the [original demo configuration]({{< repository-url file="contrib/configurations/simple-inside-docker.yaml" raw=false >}}), Bifröst will print a demo password to its log files while startup. You can receive it with the following command:
   ```shell
   docker logs bifroest
   ```

7. Now you can log in to Bifröst the first time:
   ```shell
   ssh demo@localhost
   ```

### Windows {#windows}

1. [Ensure you have a working docker instance installed.](https://docs.docker.com/engine/install/)

    > [!NOTE]
    >  This guide assumes you're running a Linux host of Docker on Docker for Windows (default).
    >
    >  Bifröst also supports Windows Containers (Windows native). The image is based on Nano Server LTSC 2022, so Microsoft's host and container version compatibility rules apply. You also have to adjust the path below accordingly.
    >

2. Open a Powershell Terminal with Administrator privileges.

3. Configure Bifröst. For example download the demo configuration and adjust it to your needs (see [documentation of configuration](../reference/configuration.md) for the documentation about it):
   ```powershell
   mkdir -Force 'C:\ProgramData\Engity\Bifroest'
   curl -sSLf {{< repository-url file="contrib/configurations/simple-inside-docker-windows.yaml" raw=true >}} -o 'C:\ProgramData\Engity\Bifroest\configuration.yaml'
   # Adjust it to your needs
   notepad 'C:\ProgramData\Engity\Bifroest\configuration.yaml'
   ```

4. Enable and start Bifröst:
   ```shell
   docker run -d --restart unless-stopped --name bifroest -p 22:22 -v //var/run/docker.sock:/var/run/docker.sock -v C:\ProgramData\Engity\Bifroest:/etc/engity/bifroest -v C:\ProgramData\Engity\Bifroest:/var/lib/engity/bifroest {{< container-uri tag="*" >}} run --log.colorMode=always
   ```

5. Now you can log in to Bifröst the first time:
   ```shell
   ssh demo@localhost
   ```

## Image references and SBOMs { #image-sboms}

{{< images >}}

Select an image reference to copy it. If copying is unavailable, the link opens the container package. When supplied by the release manifest, the reference includes the immutable platform digest. SPDX and CycloneDX downloads describe that exact platform image, not an archive, MSI/PKG installer or multi-platform index.

Linux images store license texts and `THIRD_PARTY_NOTICES.txt` in `/usr/share/licenses/bifroest/`; Windows images use `C:\Program Files\Engity\Bifroest\`.

## Next steps {#next-steps}

* [Configuration details](../reference/configuration.md)
* [Kubernetes with Helm](kubernetes.md)
* [Installation overview](index.md)
