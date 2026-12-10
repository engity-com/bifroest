---
description: Build Bifröst offline from complete sources or a prepared WebUI bundle,
  using release tools or a distribution Go toolchain.
toc_depth: 3
title: Build from source
heading_title: Building Bifröst from source
heading_id: building-bifrost-from-source
linkTitle: Build from source
---

Build from source when you need your own executable or want to change Bifröst. For a ready-to-use package, choose [Linux](linux.md), [macOS](macos.md) or [Windows](windows.md) instead.

Both offline source bundles cover Linux, macOS and Windows, including dependency sources, license evidence and the root build scripts. Choose **Complete** to rebuild or modify the WebUI, or **Prepared WebUI** to build without Bun. The build instructions are also included as `source-bundle.md` in the archive root.

## Download, verify and extract { #download}

{{% source-downloads intro=true %}}

{{% source-platform platform="linux" %}}
{{< tabs group="source-linux" >}}
{{< source-bundle-tab platform="linux" kind="complete" >}}
{{< source-bundle-tab platform="linux" kind="prepared" >}}
{{< /tabs >}}
{{% /source-platform %}}

{{% source-platform platform="macos" %}}
{{< tabs group="source-macos" >}}
{{< source-bundle-tab platform="macos" kind="complete" >}}
{{< source-bundle-tab platform="macos" kind="prepared" >}}
{{< /tabs >}}
{{% /source-platform %}}

{{% source-platform platform="windows" %}}
{{< tabs group="source-windows" >}}
{{< source-bundle-tab platform="windows" kind="complete" >}}
{{< source-bundle-tab platform="windows" kind="prepared" >}}
{{< /tabs >}}
{{% /source-platform %}}

{{% snippet file="repository/source-bundle.md" section="build" %}}

## Build a development checkout { #development}

For a development checkout, install [MISE](https://mise.jdx.dev/getting-started.html), clone the repository, then run `mise trust` and `mise run build:go:binary:single`. Unlike a release bundle, this needs network access to obtain dependencies. The root build scripts are added only to release bundles, not development checkouts.

## Next steps {#next-steps}

* [Configure Bifröst](../reference/configuration.md).
* Follow the manual installation instructions for [Linux](linux.md#installation), [macOS](macos.md#manual-tgz-installation) or [Windows](windows.md).
* [Return to installation overview](index.md).
