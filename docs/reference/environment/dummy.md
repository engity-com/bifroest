---
description: An environment created for demonstration purposes, it simply prints a message and exists immediately.
toc_depth: 5
---

# Dummy environment

An environment created for demonstration purposes, it simply prints a message and exists immediately.

This feature is usually only makes sense for cases where you want to create dummy configurations of Bifröst to demonstrate some functionality, like we're utilizing it in our demonstration configurations: [contrib/configurations/dummy-windows.yaml](<<asset_url("contrib/configurations/dummy-windows.yaml")>>).


## Configuration {: #configuration}

<<property("type", "Environment Type", default="dummy", required=True)>>
Has to be set to `dummy` to enable the dummy environment.

<<property("loginAllowed", "bool", template_context="../context/authorization.md", default=True)>>
Whether an authenticated user may enter this environment. Evaluated before a successful login is accepted and checked again when ensuring the environment. `false` or a template evaluation error denies access, before the banner is displayed.

<h4 id="property-loginAllowed-examples">Example</h4>

```yaml
# Allows users with the field `shell` is equal to `true`
# in their ID Token returned by the IdP to login.
loginAllowed: '{{ eq .authorization.idToken.shell "true" }}'
```

The IdP must include the `shell` claim in the ID token. A missing or malformed claim must not be treated as permission to enter. The dummy still provides no shell or command execution.

<<property("banner", "string", template_context="../context/authorization.md", default="")>>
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

<<property("exitCode", "int64", template_context="../context/authorization.md", default=0)>>
After [`banner`](#property-banner) was printed to the user, the environment will exit with this code.

### Examples {: #examples}

1. Simple:
   ```yaml
   type: dummy
   ```
2. With message:
   ```yaml
   type: dummy
   banner: "Hello, {{.authorization.idToken.name}}!\n"
   ```

## Compatibility

| <<dist("linux")>> | <<dist("darwin")>> | <<dist("windows")>> |
| - | - | - |
| <<compatibility_editions(True,True,"linux")>> | <<compatibility_editions(True,None,"darwin")>> | <<compatibility_editions(True,None,"windows")>> |
