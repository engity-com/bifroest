# Source-bundle tool

Maintainer commands for creating and checking source snapshots. For building Bifröst, see the [user guide](../../docs/setup/source-builds.md).

The archive root includes `build.sh`, `build.cmd`, `build.ps1` and the [offline quickstart](../../source-bundle.md). The scripts come from [templates/](templates/) and are added only when preparing the bundle; development checkouts use `mise run build:go:binary:single`. These entry points check the pinned tools and run the offline single build without MISE or downloads.

## Create

```sh
mise run build:source-bundle -- --version vX.Y.Z
```

Requires a clean checkout and network access. Produces `var/dist/bifroest-source-bundle.tzst` and its SHA-256 sidecar, including Go/Bun dependencies, isolated vendored `go-licenses` sources and original license evidence. The filename is version-independent; `source-bundle.json` records the version, revision and source date. `--allow-dirty` is development-only. Compilers and system/browser/container runtimes remain external.

Release packaging must receive that exact archive through `BIFROEST_SOURCE_BUNDLE_ARCHIVE` and its digest through `BIFROEST_SOURCE_BUNDLE_SHA256`; it must not reconstruct the archive.

After the existing frontend build, `mise run build:source-with-webui-bundle` derives `var/dist/bifroest-source-with-webui-bundle.tzst` as a second immutable archive. It retains the prepared UI, its conservative runtime dependency input sources and licenses, but omits frontend dependency packs and all Go-generated browser outputs. Backend and WASM builds need only Go plus the edition's native prerequisites. Each archive has its own manifest, source SBOM and checksum; npm package contents are build inputs, not an assertion that every upstream package includes its preferred source form for Debian review.

`go-licenses` is never installed by MISE or selected from `PATH`. Source preparation vendors its catalog-selected module in `offline/tools/go-licenses`; checkout builds prepare the same isolated sources in `.cache/build-tools`. Tool execution always uses a local binary built from that vendor tree, offline in either source bundle. No separate version pin is maintained.

## Extract and verify

Extraction requires the expected SHA-256 and an empty output directory:

```sh
go run ./cmd/source-bundle extract --archive PATH.tzst --sha256 EXPECTED_HEX --output EMPTY_DIRECTORY --profile backend
go run ./cmd/source-bundle verify --root EMPTY_DIRECTORY --profile backend
```

| Profile | Purpose |
| --- | --- |
| `all` | Complete snapshot |
| `frontend` | Sources, vendor tree and current host's Bun pack |
| `backend` | Sources and vendor tree, without frontend packs |

All profiles retain project sources, including documentation and test vectors; only generated frontend dependency packs are filtered. Profiles are defined in [internal/sourcebundle](../../internal/sourcebundle/). Override the frontend host with `--host linux`, `--host darwin` or `--host win32`.

## Test

```sh
mise run test:source-bundle
```

For the Linux offline integration check, set `BIFROEST_TEST_SOURCE_BUNDLE` and `BIFROEST_TEST_SOURCE_BUNDLE_SHA256`, then run `unshare --user --map-root-user --net mise run test:build:single`. It checks native repetition, cross-builds and the backend CI entry point.
