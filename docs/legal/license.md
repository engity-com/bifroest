---
no_index: True
description: Bifröst is licensed under Apache License Version 2.0
---

# License

Bifröst's own source code is licensed under the Apache License, Version 2.0, unless file-level metadata states otherwise. Third-party code and data retain their own licenses.

## Source tree

The repository follows [REUSE](https://reuse.software/spec/). [REUSE.toml](<<asset_url("REUSE.toml")>>), file headers and [LICENSES/](<<asset_url("LICENSES/")>>) record copyright and license metadata for tracked files; `reuse lint` checks this information.

## Release artifacts

Packages and container images include the project license, applicable third-party license texts and an artifact-specific `THIRD_PARTY_NOTICES.txt`. Download matching SPDX and CycloneDX SBOMs from the [installation pages](../setup/index.md#checksums-licenses-and-sboms). These inventories are not signatures.

Image inventories also cover base-image packages. Their license metadata does not imply Go-policy approval; unknown conclusions remain `NOASSERTION`.

## Embedded browser components

The embedded browser's third-party license texts and notices are included in the release artifacts.

## Go dependencies

Modules linked into each executable must satisfy the [Go license policy](<<asset_url("internal/build/licensing/third-party-license-policy.json")>>). Unclassified licenses require manual review and fail the build until a reviewed decision is recorded.

## Offline source bundle

The bundle additionally includes Go/Bun build and test dependencies and optional native variants. Original license, copyright and NOTICE evidence is retained in `offline/licenses/`, with an SPDX inventory at `offline/source-bundle.spdx.json`. Inclusion does not imply product-policy approval, and REUSE annotations do not override upstream licenses.

Missing primary npm license texts stop preparation; reviewed supplements are described in the [supplement guide](<<asset_url("web/licenses/README.md")>>).

## Apache License 2.0

Original license: <<asset_link("LICENSE", "LICENSE")>>.

<pre>
--8<-- "LICENSE"
</pre>
