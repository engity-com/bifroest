---
description: Build Bifröst offline from complete sources or a prepared WebUI bundle, using release tools or a distribution Go toolchain.
toc_depth: 3
---

# Building Bifröst from source

Build from source when you need your own executable or want to change Bifröst. For a ready-to-use package, choose [Linux](linux.md), [macOS](macos.md) or [Windows](windows.md) instead.

Both offline source bundles cover Linux, macOS and Windows, including dependency sources, license evidence and the root build scripts. Choose **Complete** to rebuild or modify the WebUI, or **Prepared WebUI** to build without Bun. The build instructions are also included as `source-bundle.md` in the archive root.

## Download, verify and extract {: #download}

<% set bundles = [source_bundle_download(), source_bundle_download(prepared_webui=True)] | reject('none') | list %>
<% if not bundles %>
<<source_downloads()>>
<% else %>
New releases use the version-independent filenames `bifroest-source-bundle.tzst` and `bifroest-source-with-webui-bundle.tzst`. The download URL's release tag selects the version. The links and checksum entries below follow the selected release's manifest, so older releases retain their original versioned filenames.

Choose your platform, then select the source bundle below it.

<% for platform, title in [('linux', 'Linux'), ('macos', 'macOS'), ('windows', 'Windows')] %>
### <<title>> {: #<<platform>> }

<% if platform == 'linux' %>
Requires `sha256sum`, GNU `tar` and `zstd` on `PATH`; `curl` is optional.
<% elif platform == 'macos' %>
Requires `shasum`, `tar` and `zstd` on `PATH`. Install `zstd` before going offline; the standard macOS tools provide the other commands.
<% else %>
Requires PowerShell 5.1+ and [7-Zip](https://www.7-zip.org/) with `7z` on `PATH`. Use PowerShell, not CMD.
<% endif %>

<% for bundle in bundles %>
<% if bundles | length > 1 %>
=== "<<bundle.label>>"
<% endif %>

<% filter indent(width=4 if bundles | length > 1 else 0, first=True) %>
<% if bundle.prepared_webui %>
**Prepared WebUI** reuses the supplied JavaScript/CSS. Its npm package inputs and licenses are included, but frontend build/test tools are not. Go rebuilds the backend, WASM and matching JavaScript runtime. Choose this for native distribution packaging or a custom binary without rebuilding the frontend.

**Required toolchain (release pin):**

--8<-- "source-bundle.md:requirement-go"

No Bun or Node/npm is needed. To use the distribution's Go instead of the release pin, follow [Distribution toolchains](#distribution-toolchains).
<% else %>
**Complete** rebuilds everything: frontend JavaScript/CSS, backend and Go/WASM. It includes the frontend dependencies and build tools. Choose this to modify or rebuild the WebUI.

**Required toolchains (release pins):**

--8<-- "source-bundle.md:requirement-go"
--8<-- "source-bundle.md:requirement-bun"
<% endif %>

--8<-- "source-bundle.md:offline-tools"

<<source_downloads(prepared_webui=bundle.prepared_webui)>>

Save this archive as `source.tar.zst` in an empty working directory and open a terminal there. Run each step separately, and stop if a command fails.

1. **Download** using the link above, or run:

<% if platform == 'windows' %>
    ```powershell
    Invoke-WebRequest -UseBasicParsing -Uri '<<bundle.url>>' -OutFile source.tar.zst
    ```
<% else %>
    ```sh
    curl -fL '<<bundle.url>>' -o source.tar.zst
    ```
<% endif %>

2. **Check SHA-256:**

<% if platform == 'windows' %>
    ```powershell
    Get-FileHash source.tar.zst -Algorithm SHA256
    ```
<% elif platform == 'macos' %>
    ```sh
    shasum -a 256 source.tar.zst
    ```
<% else %>
    ```sh
    sha256sum source.tar.zst
    ```
<% endif %>

    Manually compare the displayed hash with the entry for `<<bundle.name>>` in [the checksum file](<<bundle.checksum_url>>). **Only continue if they match.**

3. **Extract** into a new directory:

<% if platform == 'windows' %>
    ```powershell
    7z x source.tar.zst
    7z x source.tar -obifroest-source
    ```
<% elif platform == 'macos' %>
    ```sh
    zstd -d source.tar.zst
    mkdir bifroest-source
    tar -xf source.tar -C bifroest-source
    ```
<% else %>
    ```sh
    mkdir bifroest-source
    tar --zstd -xf source.tar.zst -C bifroest-source
    ```
<% endif %>
<% endfilter %>
<% endfor %>
<% endfor %>
<% endif %>

--8<-- "source-bundle.md:build"

## Build a development checkout {: #development}

For a development checkout, install [MISE](https://mise.jdx.dev/getting-started.html), clone the repository, then run `mise trust` and `mise run build:go:binary:single`. Unlike a release bundle, this needs network access to obtain dependencies. The root build scripts are added only to release bundles, not development checkouts.

## Next steps

* [Configure Bifröst](../reference/configuration.md).
* Follow the manual installation instructions for [Linux](linux.md#installation), [macOS](macos.md#manual-tgz-installation) or [Windows](windows.md).
* [Return to installation overview](index.md).
