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
Choose your platform below. Each snippet creates a new `bifroest-source` directory and leaves the verified sources in `bifroest-source/source`. An existing directory is deliberately not reused. Only the source bundle's checksum entry is checked; the other release assets do not need to be downloaded.

### Linux

Requires `curl`, `sha256sum`, GNU `tar` and `zstd` on `PATH`.

```sh
(
    set -eu
    mkdir bifroest-source
    cd bifroest-source
    archive='<<bundle.name>>'
    curl -fL -o "$archive" '<<bundle.url>>'
    curl -fL -o checksums.txt '<<bundle.checksum_url>>'
    awk -v file="$archive" '$2 == file { print }' checksums.txt |
        sha256sum --check --strict -
    mkdir source
    tar --zstd -xf "$archive" -C source
)
```

### macOS

Requires `curl`, `shasum`, `tar` and `zstd` on `PATH`. Install `zstd` before going offline; the standard macOS tools provide the other commands.

```sh
(
    set -eu
    mkdir bifroest-source
    cd bifroest-source
    archive='<<bundle.name>>'
    curl -fL -o "$archive" '<<bundle.url>>'
    curl -fL -o checksums.txt '<<bundle.checksum_url>>'
    awk -v file="$archive" '$2 == file { print }' checksums.txt |
        shasum -a 256 --check -
    zstd -d "$archive" -o source.tar
    mkdir source
    tar -xf source.tar -C source
)
```

### Windows (PowerShell)

Requires PowerShell 5.1+ and [7-Zip](https://www.7-zip.org/) with `7z` on `PATH`. Use PowerShell, not CMD, for this snippet. The two extraction commands avoid a binary pipeline, which Windows PowerShell 5.1 would corrupt.

```powershell
& {
    $ErrorActionPreference = 'Stop'
    New-Item -ItemType Directory 'bifroest-source' | Out-Null
    Push-Location 'bifroest-source'
    try {
        $archive = '<<bundle.name>>'
        Invoke-WebRequest -UseBasicParsing -Uri '<<bundle.url>>' -OutFile 'source.tar.zst'
        Invoke-WebRequest -UseBasicParsing -Uri '<<bundle.checksum_url>>' -OutFile 'checksums.txt'
        $pattern = '^[0-9a-fA-F]{64}  ' + [regex]::Escape($archive) + '$'
        $entry = @(Get-Content 'checksums.txt' | Where-Object { $_ -match $pattern })
        if ($entry.Count -ne 1) { throw 'Expected exactly one source bundle checksum.' }
        $actual = (Get-FileHash -Algorithm SHA256 'source.tar.zst').Hash
        if ($actual -ine $entry[0].Substring(0, 64)) { throw 'SHA-256 mismatch.' }
        & 7z x 'source.tar.zst'
        if ($LASTEXITCODE -ne 0) { throw 'Zstandard extraction failed.' }
        & 7z x 'source.tar' '-osource'
        if ($LASTEXITCODE -ne 0) { throw 'TAR extraction failed.' }
    }
    finally {
        Pop-Location
    }
}
```
<% endif %>

--8<-- "source-bundle.md:build"

## Build a development checkout {: #development}

For a development checkout, install [MISE](https://mise.jdx.dev/getting-started.html), clone the repository, then run `mise trust` and `mise run build:go:binary:single`. Unlike a release bundle, this needs network access to obtain dependencies. The root build scripts are added only to release bundles, not development checkouts.

## Next steps

* [Configure Bifröst](../reference/configuration.md).
* Follow the manual installation instructions for [Linux](linux.md#installation), [macOS](macos.md#manual-tgz-installation) or [Windows](windows.md).
* [Return to installation overview](index.md).
