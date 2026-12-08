# Building from an offline source bundle

This guide is included in the source archive. Verify its SHA-256 against the release checksums before extracting or executing anything.

<!-- --8<-- [start:requirements] -->
## Requirements

Install these tools for the **build host** and make them available on `PATH` before going offline:

| Tool | Version |
| --- | --- |
| [Go](https://go.dev/dl/) | `1.27.4` |
| [Bun](https://bun.sh/docs/installation) | `1.4.5` |
| [go-licenses](https://github.com/google/go-licenses) | `2.0.1` |

The versions are pinned in `mise.tools.yaml`. The scripts check the tools and fail if one is missing or incompatible; they never install tools or download dependencies. Git, Node and MISE are not required.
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

## Select another target

Pass options directly to the script. For Linux/amd64:

```sh
./build.sh --os linux --arch amd64 --output var/dist/bifroest-linux-amd64
```

On Windows, use `.\build.cmd --os linux --arch amd64 --output var/dist/bifroest-linux-amd64`. Use `--arch arm64` for Linux/ARM64. `check-tools` checks the prerequisites without building; `--help` lists the build options.
<!-- --8<-- [end:build] -->
