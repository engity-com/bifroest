---
title: 'Migration "regression" & <fixtures>'
description: 'Use "Keycloak" & Bifröst <locally>.'
meta:
  - name: custom:example
    content: 'Use "Keycloak" & Bifröst <locally>.'
draft: true
search_exclude: true
toc_hide: true
toc_depth: 5
---

This draft is built only by the explicit integration-test task. It is not
product documentation.

## Defaults {#configuration}

{{% property name="zero" type="integer" defaultJSON="0" %}}
{{% property name="emptyArray" type="Array" defaultJSON="[]" %}}
{{% property name="structured" type="object" defaultJSON=`{"command":["sh","-c"],"environment":{"LANG":"en_US.UTF-8"}}` %}}
{{% property name="compound" typeJSON=`{"title":"Map","ref":"/reference/data-type.md#environment-variables","args":[{"title":"File path","ref":"/reference/data-type.md#file-path"},{"title":"Array","args":[{"title":"string"}]}]}` requirement="configuration" optional=true %}}
{{% property name="*" type="string" idPrefix="fixture-" %}}

###### Below the page's outline depth {#fixture-deep-heading}

Linkable, but excluded from this page's TOC.

## Native tabs and disclosure

{{< tabs >}}
{{< tab label="Text" >}}
```text
RESULT: 0 PASSED, 1 FAILED, 3 SKIPPED
```
{{< /tab >}}
{{< tab label="JSON" >}}
```json
{"summary":{"passed":0,"failed":1,"skipped":3,"errors":0}}
```
{{< /tab >}}
{{< /tabs >}}

> [!EXAMPLE]- Copyable template example
> ```yaml
> banner: "Hello, {{.authorization.user.name}}!\n"
> ```

## Coverage-note escaping

| Minimum | Repeated | Escaping |
| --- | --- | --- |
| {{< minimum-version version="8.15.0" tested="curl 8.18.0 on Linux." >}} | {{< minimum-version version="8.15.0" tested="curl 8.18.0 on Linux." >}} | {{< minimum-version version=`8.15.0<script>alert("version")</script>` tested=`curl "8.18.0" <img src=x onerror="alert(1)"> & others.` >}} |
