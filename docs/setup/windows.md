---
description: Download and install Bifröst on Windows amd64 or arm64 with MSI or ZIP,
  including service setup and package-specific SBOMs.
toc_depth: 3
title: Windows
heading_title: Installing Bifröst on Windows
heading_id: installing-bifrost-on-windows
linkTitle: Windows
---

Select the package matching the **native architecture of Windows**: `amd64` or `arm64`.

## Editions { #editions}

### Generic { #generic}

Use **Generic** on Windows 10, Windows Server 2016, or later. It is available as an MSI installer or ZIP package for `amd64` and `arm64`, with no additional shared-library dependencies.

### Extended { #extended}

No Extended edition is distributed for Windows; use Generic. Windows local-account authentication does not need the Linux-specific PAM support provided by Extended.

## Choose approach {#choose-approach}

| Approach | Use it when |
| --- | --- |
| [**WinGet**](#winget) | You want to install or upgrade Bifröst from the command line. WinGet selects the MSI for your architecture. |
| [**MSI installer**](#msi-installation) | You want a setup wizard to choose the installation scope and service mode. |
| [**ZIP package**](#manual-zip-installation) | You want to extract the files yourself, choose how to run Bifröst, and manage its service manually. |

## Packages and SBOMs { #packages}

{{< tabs group="package" label="Package formats" >}}
{{< package-tab os="windows" format="deb" >}}
{{< package-tab os="windows" format="rpm" >}}
{{< package-tab os="windows" format="archlinux" >}}
{{< package-tab os="windows" format="apk" >}}
{{< package-tab os="windows" format="pkg" >}}
{{< package-tab os="windows" format="msi" >}}
{{< package-tab os="windows" format="tgz" >}}
{{< package-tab os="windows" format="zip" >}}
{{< /tabs >}}

Downloads and SBOMs show **Generic | Extended**. MSI and ZIP have their own inventories. Verify your download with [the SHA-256 checksums]({{< release-asset file="bifroest-checksums.txt" >}}).

## WinGet installation {#winget}

1. **Install Bifröst from the WinGet community catalog.** Choose one of these scopes:

   * <a id="winget-all-users"></a>**For all users:** Run from an administrative terminal. On a fresh install, the `engity-bifroest` service starts immediately and runs automatically at boot. Make sure TCP port `22` is available.

     ```powershell
     winget install Engity.Bifroest --scope machine
     ```

   * <a id="winget-current-user"></a>**For the current user only:** No Windows service is installed.

     ```powershell
     winget install Engity.Bifroest --scope user
     ```

2. **Verify the installation** in a new terminal:

    ```powershell
    bifroest version
    ```

## MSI installation {#msi-installation}

1. **Download and verify the MSI** for your Windows architecture using the [packages above](#packages) and the release's [SHA-256 checksums]({{< release-asset file="bifroest-checksums.txt" >}}).

2. **Open the installer and choose its scope:**

    | Scope | Default program directory | Service |
    | --- | --- | --- |
    | **For all users** | `C:\Program Files\Engity\Bifroest` | Requires administrator permission; choose a service mode below. |
    | **Only for me** | `%LOCALAPPDATA%\Programs\Engity\Bifroest` | Installs program files only; never installs a system service. |

3. **Choose a service mode** for an all-users installation:

    * **Install service, start now and automatically:** installs and starts `engity-bifroest`.
    * **Install service, but leave it disabled:** installs the service without starting it. Enable its startup mode deliberately when you are ready.
    * **Install program files only (no service):** installs the executable and license files without registering a service.

    Before starting the service, ensure its listening port is free and review `%ProgramData%\Engity\Bifroest\configuration.yaml`. The installer creates this configuration for service installations without overwriting an existing file. To review a newly created configuration first, leave the service disabled.

4. **Complete setup and open a new terminal.** The program directory is added to the corresponding system or user `PATH`. Run `bifroest version` to check the installation.

5. **Use Windows-managed uninstall or maintenance.** Use **Windows Settings → Apps** or the MSI maintenance wizard; do not remove its service separately with the CLI. Configuration is preserved. If Windows reports a service as marked for deletion, close Services and other tools holding its service handle.

## Manual ZIP installation {#manual-zip-installation}

The following fresh-install example uses **Generic on amd64** and an existing local user, not a domain account. Select the arm64 package above for native ARM64 Windows. Read the [upgrade notes](upgrade.md) before replacing an existing installation.

Do not use these service-install/remove commands for an MSI-managed installation.

1. **Prepare Windows and open an elevated PowerShell window.** Use an existing local account.
   **Port 22 must be free** before starting Bifröst. Keep another way to access the machine while replacing an existing SSH server.

2. **Download, verify and extract the ZIP.** Check it against the release's [SHA-256 checksums]({{< release-asset file="bifroest-checksums.txt" >}}) before extracting it:

    ```powershell
    $archive = Join-Path $env:TEMP 'bifroest-windows-amd64-generic.zip'
    Invoke-WebRequest -Uri '{{< release-asset file="bifroest-windows-amd64-generic.zip" >}}' -OutFile $archive
    New-Item -ItemType Directory -Force 'C:\Program Files\Engity\Bifroest' | Out-Null
    Expand-Archive -LiteralPath $archive -DestinationPath 'C:\Program Files\Engity\Bifroest'
    ```

3. **Configure Bifröst.** Download the host configuration and review it before starting the service:

    ```powershell
    New-Item -ItemType Directory -Force 'C:\ProgramData\Engity\Bifroest' | Out-Null
    Invoke-WebRequest -Uri '{{< repository-url file="contrib/configurations/on-host.yaml" raw=true >}}' -OutFile 'C:\ProgramData\Engity\Bifroest\configuration.yaml'
    ```

4. **Install and start the service:**

    ```powershell
    & 'C:\Program Files\Engity\Bifroest\bifroest.exe' service install --configuration 'C:\ProgramData\Engity\Bifroest\configuration.yaml'
    ```

5. **Test a login** with that user's SSH key or password. Verify any changed SSH host key before continuing:

    ```powershell
    ssh "$env:USERNAME@localhost"
    ```

6. **Check or remove the installation if needed.** Inspect Windows Event Viewer if login fails. To remove this manually installed service, run `& 'C:\Program Files\Engity\Bifroest\bifroest.exe' service remove` and restart the previous SSH server.

## Install from source { #install-from-source}

Follow [Building Bifröst from source](source-builds.md) to build your own executable from the offline source bundle.

## Next steps {#next-steps}

* [Configure local-account authentication](../reference/authorization/local.md).
* [Review upgrade notes](upgrade.md) before replacing an existing installation.
* [Return to installation overview](index.md).
