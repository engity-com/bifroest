---
description: An environment created for demonstration purposes, it simply prints a
  message and exists immediately.
toc_depth: 5
title: Dummy
heading_title: Dummy environment
heading_id: dummy-environment
linkTitle: Dummy
---

An environment created for demonstration purposes, it simply prints a message and exists immediately.

This feature is usually only makes sense for cases where you want to create dummy configurations of Bifröst to demonstrate some functionality, like we're utilizing it in our demonstration configurations: [contrib/configurations/dummy-windows.yaml]({{< repository-url file="contrib/configurations/dummy-windows.yaml" raw=false >}}).


## Configuration { #configuration}

{{% property name="type" typeJSON="{\"title\":\"Environment Type\"}" required=true defaultJSON="\"dummy\"" %}}
Has to be set to `dummy` to enable the dummy environment.

{{% property name="loginAllowed" typeJSON="{\"title\":\"bool\"}" templateContext="../context/authorization.md" templateTitle="Authorization" defaultJSON="true" %}}
Whether an authenticated user may enter this environment. Evaluated before a successful login is accepted and checked again when ensuring the environment. `false` or a template evaluation error denies access, before the banner is displayed.

<h4 id="property-loginAllowed-examples">Example</h4>

```yaml
# Allows users with the field `shell` is equal to `true`
# in their ID Token returned by the IdP to login.
loginAllowed: '{{ eq .authorization.idToken.shell "true" }}'
```

The IdP must include the `shell` claim in the ID token. A missing or malformed claim must not be treated as permission to enter. The dummy still provides no shell or command execution.

{{% property name="banner" typeJSON="{\"title\":\"string\"}" templateContext="../context/authorization.md" templateTitle="Authorization" defaultJSON="\"\"" %}}
Will be displayed to the user upon connection to its environment.

<h4 id="property-banner-examples">Examples</h4>

1. If [simple user](../authorization/simple.md) is used, show its name in a message:
   ```yaml
   banner: "Hello, {{.authorization.entry.name}}!\n"
   ```
2. If [users authorized via OIDC](../authorization/oidc/index.md) is used, show its name in a message:
   ```yaml
   banner: "Hello, {{.authorization.idToken.name}}!\n"
   ```

{{% property name="exitCode" typeJSON="{\"title\":\"int64\"}" templateContext="../context/authorization.md" templateTitle="Authorization" defaultJSON="0" %}}
After [`banner`](#property-banner) was printed to the user, the environment will exit with this code.

### Examples { #examples}

1. Simple:
   ```yaml
   type: dummy
   ```
2. With message:
   ```yaml
   type: dummy
   banner: "Hello, {{.authorization.idToken.name}}!\n"
   ```

## Compatibility {#compatibility}

| {{% dist os="linux" %}} | {{% dist os="darwin" %}} | {{% dist os="windows" %}} |
| - | - | - |
| {{< compatibility-editions generic="true" extended="true" os="linux" >}} | {{< compatibility-editions generic="true" extended="none" os="darwin" >}} | {{< compatibility-editions generic="true" extended="none" os="windows" >}} |
