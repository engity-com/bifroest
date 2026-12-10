---
toc_depth: 3
description: How to authorize an user request via credentials stored in htpasswd format
  with Bifröst.
title: Htpasswd
heading_title: Htpasswd authorization
heading_id: htpasswd-authorization
linkTitle: Htpasswd
---

Authorizes a user request via credentials stored in [htpasswd format](#format).

## Properties {#properties}

{{% property name="type" typeJSON="{\"title\":\"Authorization Type\"}" required=true defaultJSON="\"htpasswd\"" %}}
Has to be set to `htpasswd` to enable the htpasswd authorization.

{{% property name="rememberMe" typeJSON="{\"title\":\"RememberMe\",\"ref\":\"../data-type.md#rememberme\"}" defaultJSON="\"forbidden\"" %}}
Controls saved browser and SSH access.

{{% property name="remoteName" typeJSON="{\"title\":\"string\"}" templateContext="../context/authorization-request.md" templateTitle="Authorization Request" defaultJSON="\"{{.remote.user}}\"" %}}
Name used for case-sensitive lookup in the htpasswd file or inline entries. The original requesting name remains unchanged in flow requirements and audit records; see the [example](#login-name-with-an-ssh-suffix).

{{% property name="file" typeJSON="{\"title\":\"File Path\",\"ref\":\"../data-type.md#file-path\"}" defaultJSON="\"<os specific>\"" %}}
A file where each line contains an entry in [htpasswd format](#format).

The default value varies depending on the platform Bifröst runs on:

* Linux: `/etc/engity/bifroest/htpasswd`
* Darwin: `/Library/Application Support/Engity/Bifroest/htpasswd`
* Windows: `C:\ProgramData\Engity\Bifroest\htpasswd`

#### Examples {#property-file-examples}
```yaml {title="/etc/engity/bifroest/htpasswd"}
foo:$apr1$zapgfl56$eXIHR/wBYFypkUEXWdCZN/
bar:$apr1$wqkvo7c2$dqi5g.hK67jLMY4SJzrjq.
```

{{% property name="entries" typeJSON="{\"title\":\"string\"}" %}}

This is similar to [`file`](#property-file), but does contain the [htpasswd entries](#format) directly inside the configuration.

#### Examples {#property-entries-examples}
```yaml
authorization:
  type: htpasswd
  rememberMe: allowedAndEnabledByDefault
  entries: |
    foo:$apr1$zapgfl56$eXIHR/wBYFypkUEXWdCZN/
    bar:$apr1$wqkvo7c2$dqi5g.hK67jLMY4SJzrjq.
```

## Format {#format}

htpasswd is a format created for [Apache HTTP Server](https://httpd.apache.org/) to enable an easy way to configure [Basic Authentication](https://en.wikipedia.org/wiki/Basic_access_authentication) for web servers. Nowadays, it is used in more web server projects than just the Apache HTTP Server and also in other project types like Bifröst. The reason: There is a huge toolset available to create those files.

## Tools {#tools}

1. [Apache HTTP Server command line tool](https://httpd.apache.org/docs/2.4/programs/htpasswd.html) which can be easily installed on many systems such as:
    * Ubuntu:
      ```shell
      sudo apt-get install apache2-utils -y
      ```
    * Fedora/RedHat:
      ```shell
      sudo apt install apache2-utils -y
      ```
* [Helm for Kubernetes function](https://helm.sh/docs/chart_template_guide/function_list/#htpasswd)
* [Ansible module](https://docs.ansible.com/ansible/latest/collections/community/general/htpasswd_module.html)
* [Terraform/OpenTofu plugin](https://registry.terraform.io/providers/loafoe/htpasswd/latest/docs/resources/password)
* ...

## Context {#context}

This authorization will produce a context of type [Authorization Htpasswd](../context/authorization.md#htpasswd).

## Examples {#examples}

1. Using [dedicated file](#property-file) from default location:
   ```yaml
   type: htpasswd
   rememberMe: allowedAndEnabledByDefault
   ```
2. Using [dedicated file](#property-file) from custom location:
   ```yaml
   type: htpasswd
   rememberMe: allowedAndEnabledByDefault
   file: /etc/foo/bar
   ```
3. Using [embedded entries](#property-entries):
   ```yaml
   type: htpasswd
   rememberMe: allowedAndEnabledByDefault
   entries: |
     foo:$apr1$zapgfl56$eXIHR/wBYFypkUEXWdCZN/
     bar:$apr1$wqkvo7c2$dqi5g.hK67jLMY4SJzrjq.
   ```

### Login name with an SSH suffix {#login-name-with-an-ssh-suffix}

Authenticate SSH login `foo@bar` against htpasswd entry `foo`, while keeping HTTP login names unchanged:

```yaml
type: htpasswd
rememberMe: allowedAndEnabledByDefault
file: /etc/engity/bifroest/htpasswd
remoteName: >
  {{- if eq .connection.transport "ssh" -}}
    {{- regexReplaceAll "@[^@]+$" .remote.user "" -}}
  {{- else -}}
    {{- .remote.user -}}
  {{- end -}}
```

[Flow requirements](../flow.md#requirement) still match the original name: use `requirement.ssh.includedRequestingName: '@bar$'` for this suffix and, for example, `requirement.http.includedSlug: '^docker$'` for the browser link. Connect with `ssh -l 'foo@bar' bifroest.example.org`, or open `/#docker` and enter `foo`. Sharing credentials across flows does not merge their sessions.

## Compatibility {#compatibility}

| {{% dist os="linux" %}} | {{% dist os="darwin" %}} | {{% dist os="windows" %}} |
| - | - | - |
| {{< compatibility-editions generic="true" extended="true" os="linux" >}} | {{< compatibility-editions generic="true" extended="none" os="darwin" >}} | {{< compatibility-editions generic="true" extended="none" os="windows" >}} |
