# Building from an offline source bundle

This guide is included in the source archive. Verify its SHA-256 against the release checksums before extracting or executing anything.

<!-- --8<-- [start:requirements] -->
## Requirements

Install these tools for the **build host** and make them available on `PATH` before going offline:

<!-- --8<-- [start:requirement-go] -->
* [Go](https://go.dev/dl/) `1.27.5`.
<!-- --8<-- [end:requirement-go] -->
<!-- --8<-- [start:requirement-bun] -->
* [Bun](https://bun.sh/docs/installation) `1.4.5` — complete bundle only.
<!-- --8<-- [end:requirement-bun] -->

<!-- --8<-- [start:offline-tools] -->
Release tool versions are pinned in `mise.tools.yaml`. The scripts never download dependencies or install external tools. `go-licenses` is built locally from its included, isolated vendor tree. Git, Node and MISE are not required.
<!-- --8<-- [end:offline-tools] -->

The complete `bifroest-source-bundle.tzst` rebuilds the frontend with Go and Bun. The additional `bifroest-source-with-webui-bundle.tzst` includes prepared JS/CSS and its npm package input sources/licenses, without frontend build/test tools. It needs no Bun: Go rebuilds the backend, WASM components and matching JavaScript runtime. Use the complete bundle to change the frontend.

The filenames are version-independent. The release tag in the download URL selects the version; `source-bundle.json` records the version and revision inside each archive. Use the filenames listed in that release's manifest and checksums, including versioned filenames for older releases.
<!-- --8<-- [end:requirements] -->

## Download, verify and extract

Use the [platform-specific download, SHA-256 verification and extraction commands](https://bifroest.engity.org/setup/source-builds/#download) for your release. Extract into an empty directory with 7-Zip or TAR/Zstandard; do not execute anything before verification succeeds.

<!-- --8<-- [start:build] -->
## Build a release

1. **Open a terminal in the extracted directory** (`bifroest-source` when using the download snippets).
2. **Build:**

    Linux/macOS:

    ```sh
    ./build.sh
    ```

    Windows:

    ```cmd
    build.cmd
    ```

    In PowerShell, use `.\build.ps1` or `.\build.cmd`. The scripts respect Windows execution policies.

3. **Check the result:** `var/dist/bifroest` (`bifroest.exe` on Windows), alongside its `.third-party-notices.txt`. Run the executable with `version` on its target platform.

The default is one unsigned **Generic** executable for the build host. It does not install a service, create installers or publish anything. Extended/PAM builds additionally need the appropriate C compiler and development libraries.

## Distribution toolchains

For native Linux packaging, use the prepared WebUI bundle with the distribution's Go satisfying `go.mod` (currently **Go 1.26.9+**). For example, in a POSIX shell:

```sh
BIFROEST_SKIP_TOOL_VERSION_CHECKS=1 ./build.sh --edition extended
```

This omits only exact Go/Bun/go-licenses release-version comparisons. Integrity, license and compiler/WASM-runtime pairing checks remain enabled; metadata records the actual tools. Normal package tools and Extended's C/PAM development dependencies are still required. No MISE, Bun, Node/npm or preinstalled `go-licenses` is needed, and the build stays offline.

The bundled npm inputs do not guarantee that every dependency contains its preferred source form for Debian. Official distribution inclusion still needs source, license and packaging review.

## Select another target

Pass options directly to the script. For Linux/amd64:

```sh
./build.sh --os linux --arch amd64 --output var/dist/bifroest-linux-amd64
```

On Windows, use `.\build.cmd --os linux --arch amd64 --output var/dist/bifroest-linux-amd64`. Use `--arch arm64` for Linux/ARM64. `check-tools` checks the prerequisites without building; `--help` lists the build options.
<!-- --8<-- [end:build] -->
