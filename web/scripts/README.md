# Browser build scripts

## xterm patch

[xterm-document.ts](xterm-document.ts) fixes xterm 6.0.0's `documentOverride` handling during bundling so styles can receive CSP nonces. Review or remove it when updating xterm.

## Build metadata

[browser-release.ts](browser-release.ts) writes `browser-build.json` with asset hashes, a component/license inventory, revision and dirty status. This is build metadata, not a source attestation.

[Tool versions](../../internal/toolcatalog/) and [license checks](../../internal/build/licensing/) live in Go. [build-command.ts](build-command.ts) is only the host-process/JSON adapter.
