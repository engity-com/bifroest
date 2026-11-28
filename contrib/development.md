# Development tooling

Use MISE 2026.10.17 or newer and invoke tasks, for example `mise run install:go`,
`mise run install:web` and `mise run test:go:native`. Each executable task declares
its own MISE tools; running it installs missing tools as needed. Go is the only
global MISE prerequisite: Go-backed installers need it before task-local PATH
activation. Its version still comes exclusively from the catalog. All other
tools are task-local; `mise install` installs only Go. System dependencies such as
a container daemon, native compiler/PAM headers and OpenSSH remain host requirements.

`mise run lint:lua` installs its catalog-pinned Luacheck release binary and
Aqua-backed StyLua without APT, LuaRocks or administrator privileges. The upstream
Luacheck binaries support Linux/x64 (glibc 2.38+) and Windows/x64; this task fails
on unsupported hosts rather than selecting another platform's binary. StyLua
checks formatting; Luacheck retains the repository's strict global allowlist.
`mise run format:lua` remains a StyLua-only task.
CI checks all Lua sources once inside the existing Windows `Lint` job, sharing
its MISE setup and cache save. Linux/macOS keep checking Go only: the Linux lint
container uses Debian 12 (glibc 2.36), and upstream has no native macOS binary.

`mise.tools.yaml` is the version catalog, imported into MISE's `vars`. Every entry
is a quoted `tool_version_<tool>` string. Tasks reference those variables; backend
aliases live in `[tool_alias]` in `mise.toml`. Add a tool there rather than adding
versions or job-specific tool lists to workflows.

JavaScript/TypeScript build, test and CI helpers run exclusively with Bun. Vite,
Vitest, Playwright and TypeScript are invoked explicitly through Bun rather than
their Node shebangs. `node:` API imports and transitive compatibility type
definitions are supported by Bun; they do not require a Node executable.
The shared TypeScript project selects Node-compatible API types (provided
transitively by `@types/bun`), not Bun's global browser-API augmentations, so
browser `fetch`/streams are checked against browser APIs rather than Bun-only
extensions such as `fetch.preconnect`. Bun-specific APIs are checked/executed by
the pinned Bun runtime itself.
Browser inventories use the Bun-only `bifroest-browser-build-v2` schema.

Current workflows require these tasks and this catalog in the selected source
revision. Rebuilding older tags without them is not supported.

The existing daily dependency PR also checks this catalog. It generates a
temporary MISE `[tools]` configuration and uses `mise outdated --bump --json`;
MISE selects versions and preserves request precision without installing updates.
`mise run dependencies:tools:check` previews the proposals without editing files or
GitHub (like the other build CLI commands, it requires `GITHUB_TOKEN`).
All dependency checks must succeed before the bot publishes a combined update.

Tool updates are not auto-merged. Go license assets/metadata and the reviewed
browser runtime checks still require explicit review when their toolchains change;
do not bypass failing validation by weakening those checks.

## Building one binary

```sh
mise run build:go:binary:single
```

This builds exactly one **generic** Bifröst binary for `GOOS`/`GOARCH`, defaulting
each unset value to the build host. The default output is `var/dist/bifroest`
(`bifroest.exe` for Windows), with a self-contained adjacent
`.third-party-notices.txt`. WebUI and Go/WASM assets are built and embedded first.
Tools are installed through MISE as needed, and web dependencies are installed
with the frozen Bun lockfile and dependency lifecycle scripts disabled.

This is not a release build: it never initializes the GitHub command tree,
requests a token, queries releases, updates CA certificates, creates containers,
archives, SBOMs or docs, publishes anything, or runs Developer ID signing or
notarization. A release-looking `--version` and ambient CI/signing variables do
not change that. Go's platform-required linker signing is not release signing.
The build helper always runs on the host, even during cross-compilation. Only
supported target/edition combinations are accepted; there is no fallback to a
different target and no platform or edition matrix.

The task also clears target-specific Go variables when MISE installs
`go-licenses`, so a first cross-build cannot accidentally install a target
executable as a host build tool.

Arguments include `--output`, `--version`, `--revision`, `--vendor`,
`--edition=extended` and `--skip-web-install`. Extended builds require their
existing native compiler/PAM dependencies. `GOARCH=arm` uses `GOARM=6` or `7`
(default `7`, or the native ARMv6 host variant). The existing platform restrictions
apply, including native-only Darwin builds. Run
`mise run build:go:binary:single --help` for details.

For example, in Nushell:

```nu
with-env { GOOS: "linux", GOARCH: "arm64" } {
    mise run build:go:binary:single --output var/dist/bifroest-arm64
}
```

Or in Bash:

```sh
GOOS=linux GOARCH=arm64 mise run build:go:binary:single \
  --output var/dist/bifroest-arm64
```

Version metadata defaults to `development`; revision defaults to local
`git rev-parse HEAD`. A source archive without `.git` must supply `--revision`
(the full 40-character lowercase commit SHA). This metadata never triggers an
API lookup. Packager-provided frontend revisions are conservatively marked dirty,
not represented as verified clean release checkouts. Asset/input hashes and all
existing license/toolchain checks still apply.

Set `SOURCE_DATE_EPOCH` to a nonnegative Unix timestamp for reproducible embedded
build time. Reproducibility also requires identical source, dependency and tool
inputs; the timestamp alone is not a reproducibility guarantee.

### Nix / externally supplied build tools

Nix should provide the tools and dependencies; MISE should only run the task.
Do **not** run `mise install` inside a sandbox or copy a mutable MISE installation
cache into the derivation.

The tool requirements come from `mise.tools.yaml`: Go, Bun and
`go_licenses` (the executable is `go-licenses`). The current frontend and notice
checks require the exact reviewed versions, not arbitrary latest Nixpkgs tools.
The Go WASM runtime must be the unmodified `GOROOT/lib/wasm/wasm_exec.js` belonging
to that Go version. A Nix-wrapped `go-licenses` must expose its real Go executable
on `PATH`: the checker reads its module path/version from Go build information
(`github.com/google/go-licenses/v2`, `v2.0.1`). A tool built with `(devel)` metadata
is not interchangeable; retain the versioned install metadata, for example by
building with `go install ...@v2.0.1` against prefetched module inputs. Do not patch
out these checks.

Before the build phase, prepare:

- All Go dependencies in a usable module cache **or** a complete vendor tree.
  Vendoring must include build helpers and browser WASM entry packages as well
  as the main binary, with the dependency license/NOTICE files.
- `web/node_modules`, matching the frozen Bun lockfile and the build host
  (including the native Vite/Rolldown dependencies). Use
  `--skip-web-install` so the task does not run an installer.
- A writable source tree and writable Go/MISE cache/state directories in the
  derivation's temporary build directory. No Git checkout is needed.

The following is a **build-phase example**, not a complete Nix derivation. Fetching
and hashing sources/dependencies and selecting the pinned tools belong in the
downstream package definition. Inside a Nix build phase (Bash):

```sh
export MISE_ENABLE_TOOLS=""
export MISE_AUTO_INSTALL=false
export MISE_OFFLINE=true
export MISE_TRUSTED_CONFIG_PATHS="$PWD"
export MISE_DATA_DIR="$TMPDIR/mise-data"
export MISE_CACHE_DIR="$TMPDIR/mise-cache"
export MISE_STATE_DIR="$TMPDIR/mise-state"
export GOENV=off
export GOWORK=off
export GOTOOLCHAIN=local
export GOPROXY=off
export GOSUMDB=off
export GOCACHE="$TMPDIR/go-build"
export GOFLAGS="-mod=vendor" # omit this line when using a prepared module cache
# Supply GOOS/GOARCH explicitly when the Nix target differs from the build host.
# Supply SOURCE_DATE_EPOCH and the exact source version/revision from the derivation.
mise run build:go:binary:single --skip-web-install \
  --version "$version" --revision "$revision" --output "$TMPDIR/bifroest"
```

An empty `MISE_ENABLE_TOOLS` disables MISE tool selection, including task-local
tools, so the Nix-provided `PATH` is used. Disabling auto-install alone is not
enough: existing MISE-managed tools could still be activated. `MISE_OFFLINE`
controls MISE, not every subprocess; the Nix sandbox is the network boundary.
Disabling Go's proxy/checksum service here assumes dependencies have already
been verified in the Nix fetching phase. The shared release build continues to
use readonly module mode; only the single build explicitly supports vendor mode.

In vendor mode, `go-licenses` can report a dependency version as `Unknown`.
Only this missing-tool-metadata case is resolved from Go's matching module
inventory (`vendor/modules.txt` for WASM, the same version inventory embedded in
the target binary for native notices). Concrete version conflicts, unlisted
modules, missing texts and license-policy failures remain errors. The vendored
source itself must be verified by the downstream dependency-fetching phase.

Install the binary into `$out/bin` and its adjacent notice into
`$out/share/licenses/bifroest`. No signing credentials are required.

### Single-build integration test

On Linux, after preparing the pinned tools, module cache and `web/node_modules`:

```sh
mise run test:build:single
# With user/network namespaces available, also prove no network is used:
unshare -Urn mise run test:build:single
```

This test copies the source without `.git`, vendors the dependencies, supplies
tools on an independent `PATH`, empties the module cache and disables MISE tool
selection/installation. It checks a native binary, a byte-identical repeat build,
Linux and Windows cross-binaries, complete frontend assets and license notices, and the
absence of extra output binaries or unexpected Git/Node/tool-download activity. This
is an offline packaging contract test, not a full downstream Nix derivation.

The opt-in installer test additionally starts with empty MISE tool storage and
an intentionally unusable ambient Go. It requests a Windows/ARM64 target and
verifies that `go-licenses` is nevertheless compiled for the host with the
catalog compiler. This test downloads the compiler and installs the tool:

```sh
BIFROEST_TEST_MISE_INSTALLS=1 go test ./cmd/build \
  -run '^TestMiseGoBackedInstallerUsesCatalogCompilerFromEmptyData$' -count=1
```
