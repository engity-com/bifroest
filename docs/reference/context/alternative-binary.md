---
description: In cases when Bifröst needs to obtain an alternative variant of its binaries,
  this context provides the required information.
title: Alternative Binary
heading_title: Context Alternative Binary
heading_id: context-alternative-binary
linkTitle: Alternative Binary
---

In cases when Bifröst needs to obtain an alternative variant of its binaries, this context provides the required information.

## Properties {#properties}

{{% property name="os" typeJSON="{\"title\":\"string\"}" %}}

Holds the name of the operating system, such as `linux` or `windows`.

{{% property name="arch" typeJSON="{\"title\":\"string\"}" %}}

Holds the name of the architecture, such as `amd64` or `arm64`.

{{% property name="version" typeJSON="{\"title\":\"string\"}" %}}

Holds the actual version, such as `{{< release-name >}}`.

{{% property name="ext" typeJSON="{\"title\":\"string\"}" %}}

Holds the extension for the target binary, such as `<empty>` or `.exe`.

{{% property name="packageExt" typeJSON="{\"title\":\"string\"}" %}}

Holds the extension for the package, such as `.tgz` or `.zip`.
