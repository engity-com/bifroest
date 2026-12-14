# COPR: native Extended builds

COPR builds **`bifroest` with Extended/PAM** for 32/64-bit x86, `aarch64`, `riscv64`,
`ppc64le` and `s390x`, including AlmaLinux's `x86_64_v2` RPM target.
It creates the SRPM, compiles the prepared WebUI source bundle and publishes
signed RPMs. No prebuilt release executable, nFPM or local SRPM build is used.

Fedora/Enterprise Linux targets install `/etc/pam.d/bifroest` as
`%config(noreplace)`, delegating to the existing `password-auth`/`postlogin`
stacks. The RPM requires `authselect`; Bifröst does not change its selected
system profile or depend on OpenSSH's `sshd` PAM file. Linux Extended defaults
to `pamService: bifroest`. No runtime `/etc/os-release` detection is involved.
Amazon Linux 2023 uses the same authselect policy. openSUSE Leap 16.0
instead selects `pam-suse`, delegating to `common-auth` and
`common-account` and requiring `pam-config`. Neither profile changes the
administrator's shared stacks or invokes their configuration tools.

## Release handoff

The GitHub release workflow submits a **Custom source** build after its existing
test/package/publication gate succeeds. The existing Go release CLI handles
submission through `mise run release:copr` (`go run ./cmd/build copr submit`).
COPR runs the reviewed [`copr-source.py`](copr-source.py) script to prepare sources, then creates the
SRPM itself. No additional Spec release asset or local SRPM build is needed.

The two responsibilities are separate: Go verifies the published metadata and
submits one webhook request; Python only prepares sources inside COPR. The
standalone Python script has no submission command and never receives the
webhook secret. Submission uses the repository's pinned Go tool through MISE,
like the other release tasks; COPR itself still needs no MISE.

The payload contains `schemaVersion: 1`, the fixed release `tag`, its `revision`
and the prepared archive's `sourceSHA256` from that same workflow run. COPR
receives it as `hook_payload`.

The Go submitter verifies the release manifest's project, tag, revision, archive
digest and media type, plus the published manifest/archive checksum entries.
The standalone script then:

1. Validates the payload and downloads `bifroest-source-with-webui-bundle.tzst`
   from its fixed release tag using `curl`. Initial requests and redirects must
   use HTTPS; download size, time and redirect count are bounded.
2. Checks the complete archive's SHA-256 against the payload **before reading
   any archive metadata**. This binds every source file, including the Spec.
3. Reads only bounded `source-bundle.json` and Spec contents with `tar`, without
   extracting or executing source files. It checks the clean snapshot's version
   and revision. Full snapshot/schema, prepared-WebUI and source inventory checks
   run in the existing offline builder before product compilation.
4. Renders `@UPSTREAM_VERSION@` in a temporary Spec. It places that Spec, the
   unchanged archive and an archive-only `bifroest-checksums.txt` generated from
   the verified payload digest in `COPR_RESULTDIR`. This local list is not a copy
   of, or a replacement for, the full published release checksum inventory.

The script uses COPR's `hook_payload`/`COPR_RESULTDIR` protocol directly; it has
no submission command or alternate payload CLI.

The repository Spec is a **template**. Do not submit its raw URL through
**New Build → URLs**: the URL's Git tag does not set RPM macros.

## Full local RPM validation without a release

On a native Fedora/Mock host, from a **clean, committed PR checkout**, run:

```sh
python3 contrib/packages/linux/copr-local.py --chroot alma+epel-9-x86_64
```

The equivalent managed-tool entry point is
`mise run build:packages:copr:local -- --chroot alma+epel-9-x86_64`.
Host prerequisites are Python 3.12+, `git`, authenticated `gh`, `zstd`,
`mock` and its `mock-core-configs` (normally pulled in by `copr-rpmbuild`).
Run as your normal user; Mock may request administrative authorization.
Do not run the whole helper with `sudo`, which loses your GitHub login.

The helper only reads GitHub; it never submits a build or publishes a package.
It selects the latest PR CI run for **exactly HEAD** in this repository and
requires its prepared `bifroest-source-with-webui-bundle.tzst` artifact. Wait
for that run's **Browser assets and inventory** job if it is not available yet;
there is no automatic waiting, dispatch or fallback to an older release.
The artifact is retained for seven days. No local frontend build is needed.

Before reading archive contents, the helper verifies the artifact's declared
size and GitHub SHA-256. It then streams and hashes every archive member, rejects
links/unlisted source files, checks all committed source bytes/modes against
HEAD's Git blobs and verifies the prepared UI's input/asset inventory. The
original archive and its metadata are **not rewritten**. A PR merge revision
may differ from HEAD; it is retained only when the complete project tree matches.

The separate generated Spec uses `0.0.0-0.local.<epoch>.<source-revision>` and
passes explicit `--local` to the shared build/check helper. This permits clean
CI development versions **only for that opt-in path**; ordinary COPR remains
release-only. Source cleanliness, offline/vendor operation, Go/Python minimums,
ELF checks, original licenses, payload checks and service hooks are unchanged.
Local test packages are unsigned and must not be published.

Mock prepares distribution dependencies normally, then runs the full native
Extended build and `%check` without build-network access. It uses a fresh,
private root and never installs Bifröst on the host. Native AlmaLinux 9 with or
without EPEL, Amazon Linux 2023/2027, openSUSE Leap 16.0 and the reviewed
Tumbleweed architectures are accepted; an x86_64 host does not emulate aarch64.
The additional targets can be tested independently:

```sh
python3 contrib/packages/linux/copr-local.py --chroot amazonlinux-2023-x86_64
python3 contrib/packages/linux/copr-local.py --chroot opensuse-leap-16.0-x86_64
python3 contrib/packages/linux/copr-local.py --chroot amazonlinux-2027-x86_64
python3 contrib/packages/linux/copr-local.py --chroot opensuse-tumbleweed-x86_64
```

Run these full product builds yourself, serially, after the new PR's browser
source artifact is available. The ELF, compiler-license, source and payload
checks remain active; `%check` also binds the installed PAM policy to the
explicitly selected family. A small fixture pass is not a full target build.

Every invocation keeps its sources, Spec, configuration, provenance, SRPM, RPMs
and logs under a new `var/copr-local/<head>-<unique>/` directory. Final build
logs are under `rpm-result/`. `--prepare-only` performs download/verification
and writes the local inputs **without invoking Mock or compiling the product**.
The helper's normal unit tests are part of `mise run test:packages:copr`.
For an additional small real EL9 Spec/SRPM/RPM fixture (not the product), run
`BIFROEST_TEST_COPR_LOCAL_RUNTIME=podman python3 -m unittest discover -s test -p 'test_copr_local.py'`
in Bash, or set that variable with your shell's native syntax.
That fixture also checks EL9, both Amazon versions, Leap and Tumbleweed macro
expansion and identical portable SRPM build requirements. Empty RPMs in a private
database exercise both branches
of the split SDK runtime dependency. Real DNF `builddep` resolution against a
tiny offline repository verifies automatic runtime selection, no split-runtime
requirement without `golang-bin`, and rejection of a missing runtime provider.
It does not install or compile a product on those targets.

## One-time COPR setup

These are administrator actions, not actions performed by the release workflow.
Run the CLI examples in Bash on a Fedora host with `copr-cli` configured, from
the repository root at a reviewed commit.

1. Under **Settings → Project Details**, enable the reviewed [build targets](#build-targets)
   with distribution Go satisfying `go.mod`. Leave external repositories empty
   and **Enable internet access during builds** disabled.
   Source preparation has network access; the subsequent product build does not.
2. Disable auto-rebuild on the old SCM entry `Bifroest`, if it still exists.
   Create a separate Custom-source entry named **`bifroest`**:

   ```sh
   copr-cli add-package-custom engity/bifroest \
     --name bifroest \
     --script contrib/packages/linux/copr-source.py \
     --script-chroot fedora-45-x86_64 \
     --script-builddeps 'python3 curl tar zstd' \
     --webhook-rebuild on
   ```

   COPR limits stored Custom scripts to **4096 characters**. This standalone
   script fits that limit (enforced by tests), without a wrapper, minification,
   encoded code or downloading another script.

   The command uploads the **script content** to COPR; COPR does not fetch it
   from a mutable branch for each build. To deploy a reviewed script update,
   repeat with `edit-package-custom` instead of `add-package-custom`. This is
   also how to replace an earlier bootstrap in an existing Custom-source entry;
   include the updated build dependencies and do not delete builds. Ordinary
   releases need no script update, extra pin commit or release-specific script.
3. Under **Settings → Integrations**, copy the **Custom** webhook URL, appending
   `/bifroest/` for the package if needed. Its complete form for this project is:

   ```text
   https://copr.fedorainfracloud.org/webhooks/custom/275032/<UUID>/bifroest/
   ```

   Treat the complete URL as a secret: possession permits build submissions.
   The helper deliberately accepts only this HTTPS host, project ID and package.
   Do not use the GitHub/tag-push webhook: it fires before source assets exist.

See COPR's [Custom source method](https://docs.copr.fedorainfracloud.org/custom_source_method.html)
and [Custom webhook](https://docs.copr.fedorainfracloud.org/user_documentation.html#custom-webhook)
documentation for the underlying protocol.

## Build targets

| Chroot families | Architectures |
| --- | --- |
| `fedora-44`, `fedora-45` | `i386`, `x86_64`, `aarch64`, `riscv64`, `ppc64le`, `s390x` |
| `rhel-9`, `centos-stream-9`, `epel-9`, `centos-stream+epel-next-9` | `x86_64`, `aarch64`, `ppc64le`, `s390x` |
| `almalinux-9`, `alma+epel-9` | `x86_64`, `aarch64`, `ppc64le`, `s390x` |
| `rhel-10`, `centos-stream-10`, `epel-10`, `rhel+epel-10` | `x86_64`, `aarch64`, `ppc64le`, `s390x` |
| `almalinux-10`, `alma+epel-10` | `x86_64_v2` |
| `rocky-10` | `riscv64` |
| `amazonlinux-2023` | `x86_64`, `aarch64` |
| `opensuse-leap-16.0` | `x86_64`, `aarch64`, `ppc64le`, `s390x` |

Append the architecture to the family, e.g. `alma+epel-10-x86_64_v2`.
EL9 and Amazon Linux 2023 use the distribution's parallel `python3.12` package without changing their
system Python. Other targets require `python3 >= 3.12`; all retain the Go minimum
from `go.mod`. The Spec passes its RPM target explicitly: Fedora's `i386` chroot
uses RPM `i686` / Go `386`, even on a 64-bit kernel. The v2 RPM target uses Go `amd64`.
Native RISC-V Extended builds do not require a Debian release build image.
`ppc64le` and `s390x` are native-only targets: they are never enumerated by the
normal release artifact pipeline. Portable RPM/DEB and existing RISC-V Generic
releases are unchanged. ELF validation enforces little endian on `ppc64le`
and big endian on `s390x`, with the same system PAM/library checks.

Enabling a chroot schedules it for future release builds; it does not certify
installation or authentication. Each target needs its own validation before
announcing support; fixture tests do not certify every distribution. Kitten, Rawhide and ELN remain
optional development targets. COPR's Fedora i386/riscv64 roots may use unreleased
Koji packages or emulation. EL8 and arbitrary other RPM/PAM families are not
covered by this recipe.

### Amazon Linux and openSUSE validation

| Chroot family | Native architectures | PAM policy/runtime dependency |
| --- | --- | --- |
| `amazonlinux-2023` | `x86_64`, `aarch64` | `redhat` / `authselect` |
| `opensuse-leap-16.0` | `x86_64`, `aarch64`, `ppc64le`, `s390x` | `suse` / `pam-config` |

All six targets were enabled in the live COPR project on 2026-12-11, preserving
the existing 55 targets, disabled build-network access and empty external build
repositories. No build was submitted during activation; the next release
handoff includes these targets.

Full local native x86_64 builds and `%check` passed for both distributions at
`aebeddea`, using the unchanged prepared source archive from PR CI run
48833456439. Installation/upgrade/removal and real authentication tests remain
outstanding; the other native architectures are not yet fully validated.
Require those checks before announcing support for a target. The additional
candidates below are a separate extension. Portable GitHub RPM/DEB targets and
their PAM defaults remain unchanged.

The native x86_64 repositories were inspected on 2026-12-11 without installing
or executing RPM payloads: Amazon provides Go 1.26.11/Python 3.12.16; Leap 16.0
provides a `go` metapackage advertising `golang = 1.27`, selecting Go 1.27.4,
and Python 3.13.16. This satisfies the unchanged SRPM minimums using distribution
repositories only. Package availability may change and other architectures
still need their own validation.

### Additional candidates: Amazon Linux 2027 and Tumbleweed

| Chroot family | Native architectures | PAM policy/runtime dependency |
| --- | --- | --- |
| `amazonlinux-2027` | `x86_64`, `aarch64` | `redhat` / `authselect` |
| `opensuse-tumbleweed` | `x86_64`, `aarch64`, `ppc64le` | `suse` / `pam-config` |

These five targets are accepted by the local helper, **not enabled automatically
in the live COPR project**. They reuse the existing source recipe and explicit
PAM-family selection. Amazon Linux 2027 uses its distribution `python3`, not
AL2023's parallel `python3.12`. Go/Python minimums, offline operation, original
compiler-license checks and passive service hooks are unchanged.

Distribution repository metadata was inspected on 2026-12-14 for every listed
architecture:

| Target | Go compiler | Python providing `python3` |
| --- | --- | --- |
| Amazon Linux 2027, `x86_64` / `aarch64` | 1.26.11 | 3.15.3 |
| Tumbleweed, `x86_64` | 1.27.5 | 3.13.18 |
| Tumbleweed, `aarch64` | 1.27.4 | 3.13.18 |
| Tumbleweed, `ppc64le` | 1.27.2 | 3.13.16 |

Read-only x86_64 RPM inspection confirms the matching WASM runtime in
Amazon's `golang-tests` and Tumbleweed's versioned Go SDK. Both original compiler
licenses match the reviewed 1453-byte notice. Tumbleweed supplies
`common-auth`/`common-account` in its vendor PAM directory. Package bytes were
checked against repository metadata without installing or executing a target
compiler; this does not establish a successful product build or authentication.

Run full native builds and `%check`, then installation/upgrade/removal and real
authentication tests before announcing support. Tumbleweed's COPR `i586` target
is deliberately excluded from this extension; the existing `i386`/`i686`
support is not widened implicitly. COPR does not currently list a Tumbleweed
`s390x` target. Rawhide and ELN remain separate, optional development targets,
not part of this local-helper extension or a change to live release targets.

## One-time GitHub setup

In `engity-com/bifroest`:

1. Under **Settings → Environments**, create the environment **`copr`**.
   Add **`COPR_WEBHOOK_URL`** as an **Environment secret** containing the complete
   Custom webhook URL above. Keep this secret only in that environment: if a
   repository/organization copy already exists, migrate it and remove its access
   from this repository so it cannot act as a fallback outside the environment.
2. Configure optional required reviewers and allowed branches/tags there.
   For manual `workflow_dispatch`, protection rules evaluate the selected workflow
   ref, not the release version input; account for this when restricting refs.
   The job uses `deployment: false`: environment protection and secret scoping
   apply without creating an application deployment.
3. After reviewing/testing the COPR configuration, under
   **Settings → Secrets and variables → Actions → Variables**, add repository
   variable **`COPR_ENABLED`** with the exact value **`true`**.
   This must remain a repository variable, not an environment variable: the
   job-level `if` is evaluated before environment variables are available.

Without that variable the new job is skipped; nothing is submitted. If enabled,
a missing/invalid secret fails the job rather than silently skipping COPR.
No COPR API login/token is needed by GitHub Actions.

The `copr` job in `.github/workflows/release.yml` depends on the successful
`build` job, not just the `release.published` event or a tag push. It selects the
`copr` environment, consumes the same verified source snapshot as the other jobs
and receives the webhook secret only in its final step. Documentation and
release-description updates do not depend on COPR availability.

Submission reports a COPR build link in the job summary. It **does not wait for
the COPR product build**; check that linked build before announcing Fedora
availability. The job applies to the validated stable, alpha and beta releases
handled by the existing release workflow; it does not submit PR/development builds.

No automatic POST retries are used: a lost response may still mean COPR accepted
the build. Concurrency serializes submissions of the same tag, but manually
rerunning the job submits another build. Check COPR first after an uncertain
response. Disable future automatic submissions by removing `COPR_ENABLED` or
setting it to `false`; this does not cancel builds already submitted.

## Dry run and an already published release

From a reviewed checkout, obtain the exact revision and prepared-source digest
from the published release manifest. Validate without a webhook or submission:

```sh
mise run release:copr -- \
  --tag v1.1.0 --revision '<40-hex-revision>' --source-sha256 '<64-hex-digest>' \
  --dry-run
```

Replace the angle-bracket arguments with the real manifest values. This checks
the public release metadata and prints the pinned JSON payload. To submit one
manual build after setup, provide `COPR_WEBHOOK_URL` through your shell's secret
environment handling and omit `--dry-run`. Do not paste the secret into logs or
commit it. Do not rerun the entire GitHub release merely to submit an old release.

Source preparation also recognizes a single static `upstream_version` definition
inside older published bundles (including `1.0.0` in the original `v1.1.0` Spec)
and renders it to the requested version. The original Spec is covered by the
archive digest, and its inventory is checked by the offline builder. Preparation
never alters the source archive, Git tag or release assets.
This helper requires the version-independent prepared archive
name in the release manifest; older versioned archive names are not accepted.

The published `v1.1.1` source bundle contains build defects: native ARM64 is
rejected by its platform matrix, and package staging incorrectly requires
`-ldflags` in trimpath build information. Updating the Custom script cannot fix
those archived Go sources. Use a new release containing the fixes; do not replace
the old tag/assets or expect an unchanged rebuild to repair them.

After a successful build, users install it with `sudo dnf copr enable engity/bifroest`
and `sudo dnf install bifroest`. There is no edition-specific package to select.

## Build policy

- `bifroest-source-with-webui-bundle.tzst` is checked against the verified archive checksum
  before extraction. It contains prepared JS/CSS and npm input sources/licenses,
  without frontend build/test tools or Go-generated WASM/runtime files.
- The build uses the target distribution's Go with `GOTOOLCHAIN=local`, `GOPROXY=off` and
  `GOSUMDB=off`. No Bun, MISE, downloaded compiler or prebuilt tool is needed.
- `BIFROEST_SKIP_TOOL_VERSION_CHECKS=1` omits exact release-tool pin comparisons.
  Minimum module versions, integrity, ownership and license checks still apply.
- Backend, WASM and the isolated vendored `go-licenses` tool are built locally.
  WASM uses that compiler's matching `wasm_exec.js`, license and actual version
  metadata; release compiler metadata is not copied into the COPR inventory.
  The shared SRPM requests `golang-tests` when the selected SDK provides
  `golang-bin`: Amazon Linux 2023 ships its matching runtime in that package.
  A conditional file-path requirement is insufficient for DNF 4 `builddep`;
  use the package capability instead. SUSE's versioned SDK does not provide
  `golang-bin` and is unaffected. No alternate runtime or SDK path is substituted.
- Native Linux Extended builds use the host C compiler and PAM headers, including
  ARM64-on-ARM64. Known cross-compiler rules remain separate from native support.
- Linux Extended builds append `-D_GNU_SOURCE` to `CGO_CPPFLAGS`, preserving
  distributor flags. This exposes PAM's `RTLD_NEXT` use with strict C99 and
  glibc 2.34 headers; Generic, macOS and Windows builds are unchanged.
- `-trimpath` remains enabled. Since Go omits linker arguments from trimpath
  build information, staging checks the actual `version --long=true` output
  for exact version, revision, edition, platform and Go values instead. Execution
  time/output are bounded; native ELF/PAM and compiler inventory checks still run.
- The original Go license comes from `GOROOT/LICENSE`. For the resolved
  `<prefix>/lib/golang` SDK layout, a missing SDK notice is resolved under the
   same prefix: first `share/licenses/golang/LICENSE` (Fedora/Amazon), then
   `share/doc/golang/LICENSE` (EL9). For SUSE's resolved
   `<prefix>/lib{,64}/go/<major.minor>` SDK, only the matching
   `<prefix>/share/doc/packages/go/<major.minor>/LICENSE` is accepted.
   The selected SDK is not modified; changed or broken existing notices are
   never hidden by a lower-priority fallback or another Go version.
  The license text must still match the reviewed BSD notice byte for byte.
- Existing file policy, license collection, systemd rendering and service hooks
  are shared with release packaging. Installation does not enable/start a service.
- COPR is a **native distribution build**. RPM derives its actual ABI requirements
  from the buildroot. It does not claim the portable GitHub RPM's maximum glibc
  2.34 ABI baseline. The portable package checks remain unchanged.
- Browser metadata/notices describe the COPR build. GitHub package hashes/SBOMs
  must not be presented as inventories of these different, COPR-signed RPMs.

Run `mise run test:packages:copr` for small, network-free fixture tests.
`mise run test:build:pam:el9` prepares GCC/PAM packages from distribution
repositories in a pinned AlmaLinux 9 container, then compiles only the selected
PAM dependency and a tiny caller with network access disabled.
The RPM/SRPM lifecycle test uses a tiny fixture builder, not the product. A
complete corrected custom-source/product build still needs validation in COPR. Keep Fedora/COPR's
license requirements in mind for every bundled component and build tool.
