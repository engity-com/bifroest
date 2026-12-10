---
no_index: true
description: Bifröst is licensed under Apache License Version 2.0
title: License
heading_title: License
heading_id: license
linkTitle: License
---

Bifröst's own source code is licensed under the Apache License, Version 2.0, unless file-level metadata states otherwise. Third-party code and data retain their own licenses.

## Source tree {#source-tree}

The repository follows [REUSE](https://reuse.software/spec/). [REUSE.toml]({{< repository-url file="REUSE.toml" raw=false >}}), file headers and [LICENSES/]({{< repository-url file="LICENSES/" raw=false >}}) record copyright and license metadata for tracked files; `reuse lint` checks this information.

## Release artifacts {#release-artifacts}

Packages and container images include the project license, applicable third-party license texts and an artifact-specific `THIRD_PARTY_NOTICES.txt`. Download matching SPDX and CycloneDX SBOMs from the [installation pages](../setup/index.md#checksums-licenses-and-sboms). These inventories are not signatures.

Image inventories also cover base-image packages. Their license metadata does not imply Go-policy approval; unknown conclusions remain `NOASSERTION`.

## Embedded browser components {#embedded-browser-components}

The embedded browser's third-party license texts and notices are included in the release artifacts.

## Go dependencies {#go-dependencies}

Modules linked into each executable must satisfy the [Go license policy]({{< repository-url file="internal/build/licensing/third-party-license-policy.json" raw=false >}}). Unclassified licenses require manual review and fail the build until a reviewed decision is recorded.

## Offline source bundle {#offline-source-bundle}

The bundle additionally includes Go/Bun build and test dependencies and optional native variants. Original license, copyright and NOTICE evidence is retained in `offline/licenses/`, with an SPDX inventory at `offline/source-bundle.spdx.json`. Inclusion does not imply product-policy approval, and REUSE annotations do not override upstream licenses.

Missing primary npm license texts stop preparation; reviewed supplements are described in the [supplement guide]({{< repository-url file="web/licenses/README.md" raw=false >}}).

## Apache License 2.0 {#apache-license-20}

Original license: [LICENSE]({{< repository-url file="LICENSE" raw=false >}}).

<pre>
{{% snippet file="repository/LICENSE" %}}
</pre>
