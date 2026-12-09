# COPR: native Extended builds

COPR builds **`bifroest` with Extended/PAM**, initially for `x86_64` and `aarch64`.
It creates the SRPM, compiles the prepared WebUI source bundle and publishes
signed RPMs. No prebuilt release executable, nFPM or local SRPM build is used.

## Set up the project

1. Set `upstream_version` in `bifroest.spec` to the release version, then publish
   that release with the recipe, bootstrap and staging command included.
2. In `engity/bifroest`, select Fedora chroots providing the Go minimum from
   `go.mod` and the C/PAM build dependencies. Network access during builds is not needed.
3. Submit the **raw HTTPS URL** of `contrib/packages/linux/bifroest.spec` at the
   selected Git tag/commit through **New Build → URLs**. Do not use a moving
   branch URL. COPR downloads `Source0`/`Source1` and creates the SRPM itself.

No COPR credentials, webhook or additional GitHub release job is needed for this
manual first build. Do not trigger before the source bundle and checksums exist.

New releases publish `bifroest-source-with-webui-bundle.tzst` and
`bifroest-checksums.txt` under the selected release tag. The archive filename is
version-independent; the tag in `Source0` pins the version. Older releases, such
as `v1.1.0`, retain their original versioned filenames. When adapting the recipe
for an older release, use its manifest's filename in both `Source0` and the
checksum lookup.

After a successful build, users install it with `sudo dnf copr enable engity/bifroest`
and `sudo dnf install bifroest`. There is no edition-specific package to select.

## Build policy

- `bifroest-source-with-webui-bundle.tzst` is checked against the release checksum list
  before extraction. It contains prepared JS/CSS and npm input sources/licenses,
  without frontend build/test tools or Go-generated WASM/runtime files.
- The build uses Fedora's Go with `GOTOOLCHAIN=local`, `GOPROXY=off` and
  `GOSUMDB=off`. No Bun, MISE, downloaded compiler or prebuilt tool is needed.
- `BIFROEST_SKIP_TOOL_VERSION_CHECKS=1` omits exact release-tool pin comparisons.
  Minimum module versions, integrity, ownership and license checks still apply.
- Backend, WASM and the isolated vendored `go-licenses` tool are built locally.
  WASM uses that compiler's matching `wasm_exec.js`, license and actual version
  metadata; release compiler metadata is not copied into the COPR inventory.
- The original Go license comes from `GOROOT/LICENSE`. For Fedora's
  `<prefix>/lib/golang` SDK layout, a missing SDK notice is resolved at
  `<prefix>/share/licenses/golang/LICENSE` instead (normally
  `/usr/share/licenses/golang/LICENSE`). The selected SDK is not modified;
  changed or broken existing notices are never hidden by this fallback.
  The license text must still match the reviewed BSD notice byte for byte.
- Existing file policy, license collection, systemd rendering and service hooks
  are shared with release packaging. Installation does not enable/start a service.
- COPR is a **native distribution build**. RPM derives its actual ABI requirements
  from the buildroot. It does not claim the portable GitHub RPM's maximum glibc
  2.34 ABI baseline. The portable package checks remain unchanged.
- Browser metadata/notices describe the COPR build. GitHub package hashes/SBOMs
  must not be presented as inventories of these different, COPR-signed RPMs.

Run `mise run test:packages:copr` for small, network-free fixture tests.
The first real source build still needs validation in COPR. Keep Fedora/COPR's
license requirements in mind for every bundled component and build tool.
