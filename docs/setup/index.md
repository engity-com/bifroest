---
description: Download and install Bifröst on Windows, Linux or macOS, in Docker, in Kubernetes with Helm, or in GitHub Actions.
toc_depth: 2
---

# Installing Bifröst

Bifröst runs as a host service ([Linux](linux.md), [macOS](macos.md) or [Windows](windows.md)), an [OCI/Docker image](docker.md), or a [Helm](kubernetes.md) deployment. Choose your platform below: its page includes downloads, requirements, package-specific SBOMs and installation instructions.

Updating an existing installation? Read the [upgrade notes](upgrade.md) first. For production and HA deployments, see [operations and availability](operations.md).


## Choose your installation {: #installation}

| Platform | Use it when |
| --- | --- |
| [Docker/OCI](docker.md) | Run Bifröst with your container runtime, mounted configuration and durable storage. |
| [GitHub Actions](github-actions.md) | Download verified archives and add the executable to `PATH` in a workflow job. |
| [Kubernetes/Helm](kubernetes.md) | Operate Bifröst in an existing cluster with persistent volumes and enforced NetworkPolicy. |
| [Linux](linux.md) | Run a host service; choose Extended for PAM password authentication with local accounts. |
| [macOS](macos.md) | Install with a PKG wizard on Apple Silicon or Intel, or extract a TGZ archive and manage the service yourself. |
| [Windows](windows.md) | Install with an MSI wizard, or extract a ZIP package and manage the service yourself. |

Installing Bifröst in a container or Pod does not automatically grant access to host accounts or permission to create session containers or Pods.

## Quick Downloads {: #downloads}

Packages for **<<release_name()>>**.

<<download_matrix()>>

Platform cells show **Generic | Extended**, with all available package formats on each side. An empty circle means that edition is not available. When available, the **Source** row links the complete offline source bundle for all platforms; see the [build instructions](source-builds.md). Hover or focus an icon for its description.

For native setup, choose **PKG on macOS** or **MSI on Windows**. Portable **TGZ** and **ZIP** archives remain available for manual installation. Only formats listed in that release's manifest are shown; older releases may not include an installer.

Verify your package with [the SHA-256 checksum file](<<release_asset_url("bifroest-checksums.txt")>>). The [release manifest](<<release_asset_url("bifroest-release-manifest.json")>>) identifies its packages, images and SBOMs.

## Checksums, licenses and SBOMs

Every package and container image includes the project license, applicable license texts and its own `THIRD_PARTY_NOTICES.txt`, including notices for the [browser components](../legal/license.md#embedded-browser-components). Archives place these files at the top level; MSI and PKG installers put them beside the executable.

SPDX and CycloneDX SBOMs are inventories, not signatures. Download the matching inventory on the [Windows](windows.md#packages), [Linux](linux.md#packages), [macOS](macos.md#packages), or [Docker/OCI](docker.md#image-sboms) page. Each describes one particular package or platform image, so PKG, TGZ, MSI, ZIP and image inventories remain separate.

## What's next?

For OIDC login, an SSH gateway or session recording, follow the [task guides](../guides/index.md). See the [use cases](../usecases.md) and [configuration reference](../reference/configuration.md) to choose your access policy.
