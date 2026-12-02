# Nano Server local-environment integration

This opt-in test runs the pinned `mcr.microsoft.com/windows/nanoserver:ltsc2022` image used by Bifroest. It checks that the Windows Bifroest executable starts in Nano Server, required DLL exports resolve at runtime, and ConPTY produces output. A new feature-gated Nano Server test exercises creation, managed-group enrollment, display-name update and deletion of a disposable local SAM account. A separate pinned Server Core LTSC2022 image verifies the temporary LocalSystem service, passwordless S4U, Exec and PTY with a local SAM account, followed by the actual embedded browser against the native Windows Bifroest service.

These are opt-in capability tests, not proof that Nano Server SAM or S4U works on all runtimes, or a test of the released image's default entrypoint as a LocalSystem service. The default container startup does not run Bifroest as LocalSystem; runtime S4U with `environment.type: local` requires a proper service-based startup configuration. The SAM calls try `netapi32.dll` first, then `samcli.dll` from System32 if an export is unavailable; this fallback does not imply that undocumented APIs are officially supported.

Run it on a Windows host (or Windows VM) with a working **Windows-container** Docker daemon, Hyper-V isolation support, and Go 1.27. From the repository root in Nushell:

The `cmd/build` binary stage requires `GITHUB_TOKEN`; the GitHub Actions workflow supplies a read-only token. Set it explicitly when running these tasks outside CI.

```nu
$env.BIFROEST_TEST_NANOSERVER = "1"
mise run install:web
mise run install:web:browser
mise run build:web
mise run build:go:binary -- --os=windows --arch=amd64 --edition=generic
mise run test:e2e:nanoserver
```

Without `BIFROEST_TEST_NANOSERVER=1` the test is skipped. With it enabled, a missing or Linux Docker daemon is a **failure**, not a skip. Hyper-V isolation is the default; `BIFROEST_TEST_NANOSERVER_ISOLATION=process` is an explicit opt-in to weaker process isolation on a compatible Windows host. Do not run this test on a production Windows host.

The test uses the Windows/amd64 binary built by `cmd/build`, builds temporary test helpers and ephemeral images from both pinned bases, uses no writable host mounts and publishes no ports, then removes its image tags. Base images may remain in the Docker cache. Nano Server's built-in `ContainerUser` is not a local SAM account. The guarded Nano SAM lifecycle test runs as `ContainerAdministrator` and creates a random account and group **only inside a disposable Nano Server container**; it checks their SIDs, direct membership and display name, then deletes the account. The guarded Server Core helper likewise creates a random account only inside its disposable container and starts a temporary LocalSystem service to test S4U, user-profile loading, Exec and PTY. No host account or service is changed.

The GitHub Actions `Nano Server Integration` workflow runs this task on a disposable `windows-2022` runner with process isolation, if its Windows Docker daemon is available. For Hyper-V isolation use a dedicated Windows Docker runner instead. A successful cross-build or a native Windows host test does **not** replace these container tests; the Nano SAM lifecycle and Server Core S4U tests must pass separately before claiming those capabilities for the tested runtime.

## Session privilege E2E

The required `servercore-native-privileges` subtest uses the **real built
Bifröst LocalSystem service** in separate disposable containers for an omitted
`privilegeLevel`, explicit `standard`/`full`, and authorization-dependent templates
returning `standard`, `full` or an invalid value. Each creates a new
random SAM account in Administrators and Power Users; bootstrap requires both
ContainerAdministrator's container-specific SID and the owned image marker.
No host accounts, services or UAC policies are changed, no host directories are
mounted, and no ports are published.

Real SSH exec and ConPTY children independently observe SID, profile, integrity,
group attributes and remaining privileges. They must retain a writable user
profile. An administrator-only file is inaccessible in both restricted cases
and readable in the full-rights positive control. A real SFTP subsystem must
show the same separation while retaining profile read/write access. Elevation
metadata is recorded but is not mistaken for effective administrative rights.
Both template modes must resolve the authorized account's actual SID. Invalid
template results must reject exec, ConPTY and SFTP after successful SSH
authentication, without starting the observation probe.
The existing Windows 2022/2025 CI matrix includes this subtest.

For SFTP, `pkg/sftp` v1.13.13 maps Windows `ERROR_ACCESS_DENIED` to generic
`SSH_FX_FAILURE` rather than `SSH_FX_PERMISSION_DENIED`. The test accepts this
known mapping only if its complete error message matches the independently
observed native access denial for the same control file, including its path
and localized Windows message. Arbitrary failures, missing files and successful
opens remain failures; no dependency fork or production workaround is used.

Ownership is checked separately: `TokenOwner` is the token's default owner, not
the process object's owner. Each probe independently reads the real security
descriptors of itself, its `cmd.exe` parent, and (for ConPTY) the Bifröst relay
started by the service. A fresh, exclusively created profile file observes the
file owner without changing its ACL or owner. The container controller also
reads the actual owner of an exclusively created SFTP file. Missing observations,
owner-query failures, and broken parent chains fail the test.

Both omitted and explicit `standard` must use the fixture user's SID for all
these owners. `full` preserves Windows defaults: either the user or
Administrators may own these objects; the exact observations are logged.
These are assertions awaiting native CI verification, not a claim that the
Windows token API has already been observed to normalize every owner.

Prepare/cross-compile this test locally if needed, but execute native privilege
operations only in the explicitly enabled disposable Windows-container suite.
A passing unit test or cross-compile does not establish native E2E acceptance.

## ConPTY startup diagnostics

ConPTY relay test children emit at most 64 fixed operation milestones with elapsed
times, covering private DLL preparation, pseudoconsole/process startup and
release/drain/close. Normal production calls install no observer and emit no
phase output. No environment, input frames or credentials enter these milestones.
Events may interleave across goroutines. A native call returning does not prove
successful completion or child readiness; existing result/EOF assertions decide that.

On a timeout, `lastObservedPhase` is extracted from the capture **after** killing
and joining the child. It is not a native-state snapshot at the deadline or proof
of a root cause. Existing 20-second limits, native output/EOF assertions, protected
DLL handling and shutdown order remain unchanged. These observations improve
failure diagnosis; they do not establish a fix for sporadic ConPTY stalls.

## Actual Server Core / browser path

The required `servercore-native-browser` subtest starts the **real built Windows
Bifroest executable** through its existing Windows service runner as LocalSystem.
The registered command explicitly includes the hidden `--internal.windowsService` and its registered
`--serviceName`; parent-process detection alone is not reliable inside Server Core
containers. The ordinary foreground default remains unchanged. A small marked
LocalSystem preparation service creates the private fixture state with the correct
native owner before the real gateway starts. It is only a file/bootstrap step,
not a substitute gateway or an authorization server. Private-key owner/DACL checks
remain unchanged; ContainerAdministrator-owned keys are not accepted by exception.
Bootstrap requires ContainerAdministrator, an explicit container-only environment
gate and the owned Server Core image marker. Only a new random container-local
SAM account is used; no host service, account, logon right or TCB privilege is
changed. Server state and keys are separate from the target-readable executable
directory. The test client private key stays on the host, outside even the Docker
build context; only its public key enters the image.

Pinned host Chromium uses the embedded key-WASM/xterm UI over direct TLS/HTTP2 to
the container's private IPv4 address (exact Host/SNI/Origin `app.example.org:8443`).
No host ports are published and no SSH tunnel, iframe, management CLI web action
or substitute test server is involved. A separate native Go SSH client keeps a
real execution alive while the browser closes a live sibling tab, reloads and
logs out. A native helper reports its actual process token SID, profile, reserved
session/connection IDs and console dimensions. A changed size must reach the
actual ConPTY before the helper confirms it. Profile-marker reads through an
independent container inspection confirm that the workload survives each action.

Five deliberate browser shells and three SSH executions (including an actual
SSH PTY reference using the real executable, not the test-binary relay) share one
stored native session, have distinct connection IDs, and retain the same target
SID. Browser exits 7 and 0 must be explicitly validated; live transport retirement
must not infer a successful exit. After a clean Windows-service stop, the existing
Go audit/recording verifiers check every signed artifact against the independent
fixture producer pin and correlate all eight task/connection/operation records.
The copied session association must still identify the original local SID and
must not be disposed. This key-only case does not exercise Windows SAM password
RememberMe; the separate password case is described below. Service installation
inside the container is not the released image's default entrypoint. A
cross-build alone is not native runtime acceptance.

## Native password-policy observations (not RememberMe activation)

The required `servercore-native-password-policy` test uses a separate owned
Server Core container and the marked temporary LocalSystem service. It creates
only random container-local SAM accounts/groups. Each restriction must actually
reject regular `LogonUserW` network authentication with the fixture's in-memory
password before S4U observations are accepted as useful evidence. The matrix
includes disabled/expired accounts, denied logon hours, workstation restriction,
required password change, direct/group-based denied network-logon rights and
blank-password network rejection with and without the password-required flag,
actual elapsed password-age expiry and actual account lockout.
The latter creates new accounts without an initial password rather than resetting
a strong password to empty (which would require weakening password complexity).
Their initial password-expired marker is explicitly cleared and read back only
on those owned fixture accounts; otherwise a forced-password-change rejection
could be mistaken for a blank-password policy rejection.
The same account must first authenticate with the blank restriction disabled and
then fail with it enabled. These exact DWORD changes affect only the separate
owned container's local registry view; the original value is restored and verified.
No host registry or host policy is accessed and password complexity is unchanged.
Only those newly created SID-bound records/rights are changed and cleaned up;
Host accounts, host security settings and privileges are not modified.

Both existing S4U flags0 and `MSV1_0_S4U_LOGON_FLAG_CHECK_LOGONHOURS` (2) are
observed, including the actual resulting token SID. A denied reference followed
by S4U success is logged as a policy gap, **not** converted into eligibility or a
feature pass. This primitive matrix alone does not validate password/interactive
RememberMe. The combined adapter and browser case below additionally check
identity replacement, current authorization and cleanup. Expiry/lockout
references must pass natively too.

The expiry/lockout fixtures first bind `NetUserModalsGet(2)` to their owned local
SAM domain SID and machine name. Only that separate container's maximum password
age or lockout threshold/window is tightened; scalar original policies are restored
and read back. Minimum password age, minimum length, complexity and history are
never lowered. The expiry fixture refuses an incompatible minimum age rather
than weakening it. Lockout must follow an actual wrong-password logon, not an
injected lockout flag. No host SAM policy is accessed.

Accepted S4U tokens additionally expose only their own native logon-data size and
nonsecret password timestamps through `LsaGetLogonSessionData`, with strict native
structure-size/LUID/SID checks. Microsoft explicitly permits `PasswordLastSet` to
remain uninitialized. A zero timestamp is recorded as missing evidence, never as
a credential generation or permission; no profile, environment, secret or rights
snapshot is read or replayed by this observation.

The candidate additionally reads fresh `NetUserGetInfo(3)` and
`NetUserModalsGet(0)` data, binds the returned RID to the selected SID and checks
disabled/locked/expired accounts, forced password changes and password-age limits.
In particular, the observed S4U password-must-change bypass must be rejected by
this separate read. This remains a **preliminary restriction check**, not an
eligibility interface: no missing blank-password, native logon-right, current
identity/template or cleanup/cancellation proof is inferred from an empty reason.

An additional required **observation**, not an eligibility gate, queries only
SAM domain creation/update metadata through the local client library with
connect/lookup and read-other-parameters access. It records whether ordinary
password/S4U logons leave that marker unchanged and whether a strong password
reset on its own account changes it. Missing exports/unsupported metadata are
reported explicitly as unavailable, not converted into permission. No user
password/hash/private SAM information is queried. The documented SAMR RPC
structure does not establish a stable local DLL ABI or complete update coverage;
both need native evidence before any production use. A domain-wide marker would
also have wider revocation effects and needs a separate design/security decision.

A separate required research observation queries **only local SAM class 29**
(`UserLogonUIInformation`), described in System Informer's `ntsam.h` as the two
booleans `PasswordIsBlank` and `AccountIsDisabled`. It compares owned strong,
strong-with-not-required-flag, blank, blank-with-required-flag and disabled
accounts. A same-account blank-to-strong reset retains `PASSWORD_NOT_REQUIRED`,
requires a fresh query before any reference logon, one real strong-password logon
and two further fresh query handles afterward, without a login-warmed cache as
the only source of evidence.
Only its own fixture password is changed; no machine password policy is relaxed.
The query requests read-only
user/domain access, never user-all/internal/password/hash/private information.
Unknown exports/classes, non-BOOLEAN layouts, identity drift, cancellation and
cleanup errors yield no observation, not eligibility. This reverse-engineered
header is not a Microsoft ABI/support or security-contract guarantee; neither
its availability nor correct behavior is assumed before native execution, and
even passing fixture observations do not activate password resumption.

The native Query29 bindings use the same private synchronous operation flow as
the portable fault models. Those models inject null outputs, errors with and
without returned resources, invalid BOOLEANs, identity drift, cancellation at
each boundary and every free/close failure. Each issued resource must receive
exactly one cleanup attempt, and any cleanup error must discard the observation;
the models do not claim successful native release after an error. Identity is
rechecked after successful cleanup too. Model passes do not prove
native ABI compatibility or reproduce an actual Windows API failure; the
refactored Windows binding still requires its own fresh native run.

The S4U token primitive also has a synchronous context-bound ownership flow.
Existing profile/SSH callers retain flags `0`; the native policy matrix exercises
the context-aware flags `0`/`2` paths. Cancellation is checked between native
registration, package lookup, LUID allocation and network logon, and after
cleanup. Profile buffers and registration outputs, including resources returned
with an error, each receive one cleanup attempt. A token transfers to the caller
only after successful profile cleanup/deregistration and a live context; any
error or cancellation closes an issued token and returns none. Failed cleanup
does not imply successful physical release. This is not account-policy
eligibility, does not verify the caller's target SID by itself, and grants or
enables no TCB/logon privilege. Windows native revalidation remains required.

The prospective password-checker context guard pins the caller from its initial
check through delegation/join and its final check, without requiring an outer
caller pin. It joins a separate pinned worker, checks
the worker before/after native work and lets Go retire that OS thread instead of
returning it to the scheduler pool. Cancellation never abandons the callback or
cleanup. The join covers callback/cleanup completion, not a promise that physical
OS-thread termination has already happened at return; native controls wait for
that subsequent termination separately. Production guard code neither impersonates nor calls `RevertToSelf` nor
enables privileges. Any thread token, even LocalSystem impersonation, is denied.

Go parks its startup thread (`m0`) rather than physically terminating it. The
guard therefore excludes that thread from native work: Windows records its ID
during documented startup-thread package initialization; Linux models identify
it by PID/TID. If a candidate is the startup thread, it remains pinned only as a
temporary handoff reservation while a second candidate is joined; no native
inspector/action runs on the reservation, and it is then unlocked unchanged.
The handoff is bounded to one reservation. Unknown or contradictory placement
denies instead of repeatedly dispatching. Actual native work still never unlocks
its thread and must pass the existing physical-termination controls.
Required owned-container controls cover a normal S4U/target-SID worker and real
thread retirement, rejected caller impersonation with unchanged token identity/
authentication/modification statistics, and rejected worker
impersonation with retirement rather than reversion. Only those marked fixture
threads deliberately adopt a token; fixture cleanup restores its own caller.
These guard tests do not by themselves validate password resumption. Their
API/cleanup models and native controls must pass independently of the combined
adapter and browser case below.

The fresh blank-password network-policy reader opens only the local LSA registry
key with `QUERY_VALUE`, never create/set/remote-registry access. Only an actual
`REG_DWORD` value `0` or `1` is known; missing values, other types, read/open/close
failures and cancellation are unavailable, not an assumed Windows default.
The existing owned-container `LimitBlankPasswordUse` positive/negative controls
also verify this fresh reader after each change, while retaining their exact
original-value restoration. This read alone is not account eligibility.

A private combined restriction kernel now exercises those exact primitives
together inside the isolated System/thread guard. It binds the same local
name/SID, checks INFO3/Modals restrictions plus Query29 and the native blank
network policy, uses Network-S4U flag `2`, validates the token SID and closes the
token before repeating fresh restrictions/identity checks. Errors, cancellation
and cleanup failures reject. The reference matrix compares both operator
`AllowEmpty` choices on each owned fixture; native blank restrictions override
operator allowance. Negative cases must report their controlled SAM/blank
restriction or the direct flag-2 native logon error, not an unrelated API error.

The Query29 flow and native binding share one private implementation with the
models and combined restriction kernel. These primitive checks alone do not
validate the resume adapter. Query29's
third-party ABI provenance, OS/build/architecture coverage and current snapshots
remain explicit limitations. Repeated reads are not an atomic SAM/registry
transaction or a password-generation/revocation proof. Fresh group/template/
target/session authorization and final grant/race checks belong to the separate
adapter and browser integration below. Darwin policy parity is not claimed.

The prospective group-binding reader rereads the existing direct local/BUILTIN
aliases inside the same System/thread guard, binding the account name/SID before
and after. It returns a copied, canonically ordered, request-local comparison
value, never a persisted rights cache. Missing/ambiguous identities, native or
cleanup errors and cancellation yield no value. Existing SSH/template group
lookups keep their direct-membership scope and order; their shared native reader
only gains optional context checkpoints. A required marked-container fixture
creates one owned alias, observes add/remove of the same owned user SID without
an intervening password login and removes that alias after SID verification.
Cleanup responsibility is registered immediately after creation. If subsequent
SID binding fails, cleanup reports the unresolved ownership and leaves the alias
to the disposable container teardown instead of deleting by name alone.
No deny/logon rights, host groups or machine policies are changed by this new
fixture. This is not yet a complete group/template/target/grant integration, an
atomic group snapshot or a native password-resume capability.

The profile/home lookup retains flags `0`, Network logon, `PI_NOUI` and the same
primary-token access as the existing key/SSH path. Its shared synchronous flow
now accepts context checkpoints, owns outputs returned with errors, and joins
profile unload then primary/impersonation-token close before final identity
checks. Any API/cleanup/context failure discards the path. Existing callers use
a background context; a prospective password checker runs it inside the strict
System/thread guard. A required owned-container control compares guarded and
legacy lookup of the same fresh account's home after both complete cleanup.
Portable fault models check each boundary, null output and combined cleanup
errors; they do not promise physical release after a failed native cleanup API.

Windows password/interactive resumption now assembles a request-local current
account view from those shared native primitives. It restores only the retained
name/SID selector, checks the original method and current empty-password rule,
uses the existing environment/target validation, then rereads native state and
requires equal identity, display/profile/shell/groups before returning. The view
is cleared on every return path: later admissions with the same bearer use the
normal fresh native getters, not an earlier group's request snapshot. The final
session state is reloaded from its repository, not checked on an old FS object. Group
rendering preserves the primary reader's order, including indexed templates;
only the independent comparison reader normalizes its own copy. No view data,
environment, token or primary password is persisted into the session.

The additional `servercore-native-password-remember` case uses its own marked
container, strong temporary account credential and private browser profiles.
Passwords never enter fixture JSON, process arguments, diagnostics or browser
storage; only protected owned temporary files supply the deliberate primary
login. The archive is streamed directly into an already owner-protected host
handle; no ordinary initial host password file is created. Each password/interactive flow must enroll explicitly, retain independent
non-exportable IndexedDB keys, resume after browser/profile and real SCM service
restart, reject the same account while disabled, and resume after exact flag
restoration without another primary login. A membership-only fixture alias also
gates `loginAllowed`: remove it and a new connection with the same bearer must
receive `connection-denied` without another Remember proof; restore it and that
same bearer must admit a new connection. No native rights are attached to this
owned alias. Confirmed logout must remove the local registration. Ten fresh PTY executions share the same persisted session
and are independently correlated to signed audit/recording evidence.

Only the test variant permits expected restart stops and exposes the owned
restart/disable/restore controls. It verifies the selected SID around mutations,
restores and reads back original account flags, grants no privileges and changes
no host account or machine policy. Both browser variants retain their separate
two-minute harness budget; the legacy key-only case remains unchanged. Deliberate
401 proof denials are asserted by request identity; no unrelated HTTP/network
failure is ignored. This expanded native flow requires its own successful run,
not a prior primitive/model pass.
