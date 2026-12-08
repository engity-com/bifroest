---
description: Build Bifröst from a release source bundle or a development checkout.
toc_depth: 3
---

# Building Bifröst from source

Build from source when you need your own executable or want to change Bifröst. For a ready-to-use package, choose [Linux](linux.md), [macOS](macos.md) or [Windows](windows.md) instead.

One source bundle covers Linux, macOS and Windows, including dependencies, license evidence and the root build scripts. The build instructions are also included as `source-bundle.md` in the archive root.

--8<-- "source-bundle.md:requirements"

## Download, verify and extract {: #download}

<<source_downloads()>>

<% set bundle = source_bundle_download() %>
<% if bundle %>
Choose your platform below. Save the archive as `source.tar.zst` in an empty working directory and open a terminal there. Run each step separately, and stop if a command fails.

### Linux

Requires `sha256sum`, GNU `tar` and `zstd` on `PATH`; `curl` is optional.

1. **Download** using the link above, or run:

    ```sh
    curl -fL '<<bundle.url>>' -o source.tar.zst
    ```

2. **Check SHA-256:**

    ```sh
    sha256sum source.tar.zst
    ```

    Manually compare the displayed hash with the entry for `<<bundle.name>>` in [the checksum file](<<bundle.checksum_url>>). **Only continue if they match.**

3. **Extract** into a new directory:

    ```sh
    mkdir bifroest-source
    tar --zstd -xf source.tar.zst -C bifroest-source
    ```

### macOS

Requires `shasum`, `tar` and `zstd` on `PATH`. Install `zstd` before going offline; the standard macOS tools provide the other commands.

1. **Download** using the link above, or run:

    ```sh
    curl -fL '<<bundle.url>>' -o source.tar.zst
    ```

2. **Check SHA-256:**

    ```sh
    shasum -a 256 source.tar.zst
    ```

    Manually compare the displayed hash with the entry for `<<bundle.name>>` in [the checksum file](<<bundle.checksum_url>>). **Only continue if they match.**

3. **Extract** into a new directory:

    ```sh
    zstd -d source.tar.zst
    mkdir bifroest-source
    tar -xf source.tar -C bifroest-source
    ```

### Windows (PowerShell)

Requires PowerShell 5.1+ and [7-Zip](https://www.7-zip.org/) with `7z` on `PATH`. Use PowerShell, not CMD.

1. **Download** using the link above, or run:

    ```powershell
    Invoke-WebRequest -UseBasicParsing -Uri '<<bundle.url>>' -OutFile source.tar.zst
    ```

2. **Check SHA-256:**

    ```powershell
    Get-FileHash source.tar.zst -Algorithm SHA256
    ```

    Manually compare the displayed hash with the entry for `<<bundle.name>>` in [the checksum file](<<bundle.checksum_url>>). **Only continue if they match.**

3. **Extract** into a new directory:

    ```powershell
    7z x source.tar.zst
    7z x source.tar -obifroest-source
    ```
<% endif %>

--8<-- "source-bundle.md:build"

## Build a development checkout {: #development}

For a development checkout, install [MISE](https://mise.jdx.dev/getting-started.html), clone the repository, then run `mise trust` and `mise run build:go:binary:single`. Unlike a release bundle, this needs network access to obtain dependencies. The root build scripts are added only to release bundles, not development checkouts.

## Next steps

* [Configure Bifröst](../reference/configuration.md).
* Follow the manual installation instructions for [Linux](linux.md#installation), [macOS](macos.md#manual-tgz-installation) or [Windows](windows.md).
* [Return to installation overview](index.md).
