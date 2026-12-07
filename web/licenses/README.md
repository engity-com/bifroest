# npm license supplements

This directory supplies original publisher license texts omitted from locked npm archives. Builds use these checked-in files offline.

## Required evidence

- Every included package needs primary license evidence, including build/test dependencies and optional native variants. A nested fixture license does not qualify.
- Missing evidence stops source-bundle preparation. Generic replacement texts and invented copyright statements are not allowed.

## Maintaining supplements

1. Obtain the publisher's original evidence for the exact locked package version.
2. Record the version, source URL, license file and SHA-256 in [supplements.json](supplements.json). Package archive integrity remains pinned in [bun.lock](../bun.lock).
3. Review each new version independently. Supplements establish license-text provenance, not source-to-binary equivalence.

## Historical evidence

`react-remove-scroll-bar@2.3.8` is no longer a dependency. Its [provenance record](react-remove-scroll-bar-2.3.8-evidence.json) is retained for reference; the version's source commit remains unavailable, so it does not prove source-to-tarball reproducibility.
