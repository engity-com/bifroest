# Native Linux packages

DEB, RPM, Arch Linux (`.pkg.tar.zst`) and Alpine APK consume the same verified binaries and source snapshot as TGZ/OCI packaging. They do not rebuild Bifröst, replace Cgo/PAM, bundle glibc/PAM or change the binary support matrix. APK is strictly Generic-only because Alpine uses musl.

The Linux assembly job provisions the nFPM version pinned in `mise.tools.yaml`, creates the native formats and generates SPDX/CycloneDX inventories from their extracted final payloads. The release manifest and checksums bind those inventories and packages to the same build. Package/repository signing, AUR publication and hosting package repositories are outside this implementation.

For native Extended builds and repository hosting by COPR, see [COPR setup](COPR.md).
That recipe builds from sources in COPR; it does not upload/reuse the release RPM.
An opt-in release webhook supplies the version, revision and source digest;
COPR renders the Spec template during SRPM preparation.

## Layout and lifecycle

- `/usr/bin/bifroest`: executable, root-owned mode 0755.
- `/etc/engity/bifroest/configuration.yaml`: root-owned mode 0640, Debian conffile / RPM `%config(noreplace)` / Pacman backup / APK-protected `/etc` file.
- `/etc/pam.d/bifroest` (Extended only): root-owned mode 0644, protected configuration using the same conffile/noreplace/backup rules. DEB delegates to Debian/Ubuntu's `common-auth` and `common-account`; RPM targets Fedora/Enterprise Linux and delegates to `password-auth`/`postlogin`; Arch delegates to `system-remote-login`. Required PAM runtime/profile packages are declared as dependencies. This does not support arbitrary RPM distributions by file format alone.
- `/usr/lib/systemd/system/bifroest.service`: the existing systemd unit (DEB/RPM/Arch).
- `/etc/init.d/bifroest`: OpenRC service (APK only; no hard OpenRC dependency).
- `/usr/share/doc/bifroest/`: project licenses, original third-party notices, browser metadata, README and security instructions.

Generic is `bifroest`; Extended is `bifroest-extended`. Both provide `bifroest-server` and conflict with the other edition. Generic has no shared-library requirements. Extended declares glibc 2.34+ and PAM 1.4+ using each package manager's syntax; ELF inspection rejects a payload requiring a newer glibc or an undeclared library.

Hooks call `bifroest service install --enabled=false --start=false` with the explicit systemd/OpenRC backend. They never enable/start/restart the service, and only stop/disable the default packaged service on final removal, not on upgrade. The renderer is shared with the public service CLI in `internal/service/linux`; packaging does not maintain a second set of templates. OpenRC's package-owned dispatcher can use CLI-owned configuration overrides/custom definition paths without replacing the package file.

Linux Extended defaults to `pamService: bifroest`; macOS retains `sshd`.
The package installs only its own PAM policy, never rewrites central stacks or
runs `authselect`/`pam-config`, and never reads `/etc/os-release` to select a login policy.
All profiles enforce `pam_nologin` during the account phase (including
password-based resumption); unused password-change/session phases deny access.
Generic/APK and TGZ do not install a PAM profile. Manual/TGZ users must provision
one of `pam-debian`, `pam-redhat`, `pam-suse` or `pam-archlinux` explicitly and protect their
existing policy. Missing profiles warn during authorizer initialization and
are diagnosed after native PAM failures with a rate-limited server ERROR.
PAM's result is authoritative, including its system `other` fallback, which
can permit login; successful transactions perform no additional profile check.
There is no application-level direct-password fallback.

CLI-owned registrations live under `/var/lib/engity/bifroest/services` (system) or `$XDG_STATE_HOME/engity/bifroest/services` (user). Definition locations, backend and protected file hashes are recorded; removal refuses modified/foreign files and preserves package-owned definitions and all executable/configuration/runtime data. Package removal handles the default instance only: additional named/user instances sharing the executable must be removed explicitly.

Release versions map `v1.2.3-beta1` to `1.2.3~beta1-1` (DEB/RPM), `1.2.3beta1-1` (Arch) and `1.2.3_beta1-r1` (APK), with the corresponding final version sorting later. Non-release builds use a `0.0.0` base and the reproducible build timestamp; APK uses `0.0.0_git<timestamp>-r1` because its version syntax cannot represent arbitrary branch labels. Binary/browser metadata still records the original version.

## Build and test

The normal `mise run build` path includes the `deb`, `rpm`, `archlinux` and `apk` stages on Linux. Use `--os=linux --arch=amd64 --stages=binary,deb,rpm,archlinux,apk,sbom,digest --version=vX.Y.Z` to limit a local build.

The `--stages=deb,rpm,archlinux,apk,sbom,digest` selection is also available on the build command's local `package` entry point when matching verified binary metadata is already present. Unsigned native package creation does not require repository/signing credentials. Public releases still use the existing publication gate.

`mise run test:packages:linux` creates small fixture packages twice, checks reproducible bytes, safely extracts all four formats, and checks configuration/dependency metadata. It does not compile product binaries or install anything on the host. See the [installation guide](../../../docs/setup/linux.md#native-packages) for user-facing instructions.

`mise run test:packages:pam` tests the shipped profiles using Linux-PAM's
`pam_start_confdir` and temporary, controlled system stacks. It checks delegated
authentication/account denial, maintenance denial during account-only
resumption, and rejection of unsupported password/session operations even with
a permissive fixture `other` policy. It never writes host PAM configuration,
checks real passwords or changes accounts. Real target-system PAM/SSSD/MFA tests
are still required before claiming distribution-level login compatibility.

`mise run test:packages:linux:lifecycle` additionally tests the registration engine and installs, upgrades and removes fixture packages in digest-pinned Debian, Fedora, Arch and Alpine containers. The fixture is the small, already compiled test executable; it dispatches the real service engine without compiling/running the product. Tests check permissions, configuration preservation, registration/cleanup and the absence of enable/start/restart during upgrades. It requires a local Docker daemon; for Podman, run the Go test with `BIFROEST_TEST_LINUX_PACKAGE_RUNTIME=podman` and nFPM on `PATH`. CI runs it in a native Linux job and requires success before publication.
