---
description: When using Docker environments, each user session runs in a separate
  Docker container.
toc_depth: 5
title: Docker
heading_title: Docker environment
heading_id: docker-environment
linkTitle: Docker
---

When using Docker environments, each user session runs in a separate Docker container. This is in contrast to the [local environment](local.md), where each user session runs on the same host as Bifröst.

This is useful if you explicitly do not want to give users access to the host itself, but to environments where they can work with defined toolsets. This is especially true, if you want to create demo or training environments.

In another use case you can set up a [Bastion/Jump host](../../usecases.md#bastion), what allows the user to jump from one server to another network. Using different [networks](#property-networks) can be beneficial, too.

## Configuration { #configuration}

{{% property name="type" typeJSON="{\"title\":\"Environment Type\"}" required=true defaultJSON="\"docker\"" %}}
Has to be set to `docker` to enable the docker environment.

{{% property name="variables" typeJSON="{\"title\":\"Environment Variables\",\"ref\":\"../data-type.md#environment-variables\"}" templateContext="../context/authorization.md" templateTitle="Authorization" %}}
Defines environment variables for commands and shells in the container. They override image values and values received from the SSH client, `authorized_keys` and authorization. Bifröst-generated runtime variables take precedence.

{{% property name="clientVariableAllowed" typeJSON="{\"title\":\"bool\"}" templateContext="../context/client-environment-variable.md" templateTitle="Client Environment Variable" defaultJSON="true" %}}
Limits client-supplied variables for shell, command, and subsystem sessions (including SFTP).

<h4 id="property-clientVariableAllowed-examples">Example</h4>

Accept only terminal and locale preferences:

```yaml
clientVariableAllowed: "{{ eq .name `TERM` `COLORTERM` `NO_COLOR` `LANG` }}"
```

{{% property name="loginAllowed" typeJSON="{\"title\":\"bool\"}" templateContext="../context/authorization.md" templateTitle="Authorization" defaultJSON="true" %}}
Has to be true (after being evaluated) that the user is allowed to use this environment.

<h4 id="property-loginAllowed-examples">Examples</h4>

1. Require that the existing [local user](../authorization/local.md) has the group `ssh`:
   ```yaml
   loginAllowed: |
      {{ or
          (.authorization.user.group.name | eq "ssh" )
          (.authorization.user.groups     | firstMatching `{{.name | eq "ssh"}}`)
      }}
   ```

{{% property name="host" typeJSON="{\"title\":\"string\"}" templateContext="../context/authorization.md" templateTitle="Authorization" defaultJSON="\"{{ env `DOCKER_HOST` }}\"" %}}
URL how to connect to the [API endpoint of the docker compatible daemon](https://docs.docker.com/reference/api/engine/latest/).

Accepted protocols are:

1. `http`
2. `https`
3. `tcp`
4. `unix` (only supported on unix based systems)
5. `npipe` (only supported on Windows)

If this variable is empty (which can be also the case if <code>{{ env \`DOCKER_HOST\` }}</code> evaluates to empty, because the environment variable is not set), the system specific connection will be chosen:

* Unix (such as Linux): `unix:///var/run/docker.sock`
* Windows: `npipe:////./pipe/docker_engine`

{{% property name="apiVersion" typeJSON="{\"title\":\"string\"}" templateContext="../context/authorization.md" templateTitle="Authorization" defaultJSON="\"{{ env `DOCKER_API_VERSION` }}\"" %}}
Defines which version of Docker API should be chosen for communication. In doubt leave this blank.

{{% property name="certPath" typeJSON="{\"title\":\"File path\",\"ref\":\"../data-type.md#file-path\"}" templateContext="../context/authorization.md" templateTitle="Authorization" defaultJSON="\"{{ env `DOCKER_CERT_PATH` }}\"" %}}
Is a directory which should contain the following files:

* `key.pem`: Private key Bifröst should connect to the Docker API with.
* `cert.pem` Certificate Bifröst should present when connect to the Docker API.
* `ca.pem`: Certificate authorities to check the certificate of the Docker API Host against.

If this variable is empty (which can be also the case if <code>{{ env \`DOCKER_CERT_PATH\` }}</code> evaluates to empty) and [`tlsVerify`](#property-tlsVerify) is set to `false`, all Docker API Hosts are accepted.

{{% property name="tlsVerify" typeJSON="{\"title\":\"bool\"}" templateContext="../context/authorization.md" templateTitle="Authorization" defaultJSON="\"{{ env `DOCKER_TLS_VERIFY` | ne `` }}\"" %}}
If this variable is `false` (which can be also the case if <code>{{ env \`DOCKER_TLS_VERIFY\` }}</code> evaluates to empty), all Docker API Hosts are accepted.

> [!DANGER]
>  Setting this to `false` is only recommend, if connecting to the local socket connection (on the same machine - see [`host`'s default behavior](#property-host)).
>

{{% property name="image" typeJSON="{\"title\":\"string\"}" templateContext="../context/authorization.md" templateTitle="Authorization" defaultJSON="\"alpine\"" %}}
Which OCI/Docker image should be used for this environment.

Everything available within this image will be also available to the user who is connecting to the container using this image. Therefore, you should consider to creating your custom images if you need additional features like [`kubectl`](https://kubernetes.io/docs/reference/kubectl/), [`skopeo`](https://github.com/containers/skopeo), ... and use this one here.

This image needs to contain a valid [shell executable](#property-shellCommand).

[`ENTRYPOINT`](https://docs.docker.com/reference/dockerfile/#entrypoint) and [`CMD`](https://docs.docker.com/reference/dockerfile/#cmd) settings of the image will be ignored.

On Linux, image [`ENV`](https://docs.docker.com/reference/dockerfile/#env) values are not inherited by SSH commands. Bifröst deliberately clears them before starting its privileged IMP and exec wrapper, then supplies only the environment assembled for the individual authorization and SSH execution. This prevents image-controlled loader variables such as `LD_PRELOAD` from affecting the privileged wrapper. Windows containers retain their image environment for IMP and wrapper startup; the SSH target command still receives only its explicitly assembled execution environment.

{{% property name="imagePullPolicy" typeJSON="{\"title\":\"Pull Policy\",\"ref\":\"../data-type.md#pull-policy\"}" templateContext="../context/authorization.md" templateTitle="Authorization" defaultJSON="\"ifAbsent\"" %}}
Defines what should happen if the container starts with the required image of the container.

If the image needs to be pulled, it will trigger the [`image-pull` preparation process](#preparationProcess-pull-image).

{{% property name="imagePullCredentials" typeJSON="{\"title\":\"Docker Pull Credentials\",\"ref\":\"../data-type.md#docker-pull-credentials\"}" templateContext="../context/authorization.md" templateTitle="Authorization" %}}
Defines credentials which should be used to pull the defined [`image`](#property-image).

<h4 id="property-imagePullCredentials-examples">Examples</h4>

1. Using direct json:
   ```yaml
   imagePullCredentials: |
    {"username":"foo","password":"bar"}
   ```
2. Using base64 URL encoded json:
   ```yaml
   imagePullCredentials: |
    eyJ1c2VybmFtZSI6ImZvbyIsInBhc3N3b3JkIjoiYmFyIn0
   ```
3. Using content from file:
   ```yaml
   imagePullCredentials: "{{ file `/etc/engity/bifroest/secrets/my-great-secret` }}"
   ```
4. Using content from environment variable:
   ```yaml
   imagePullCredentials: "{{ env `MY_GREAT_SECRET` }}"
   ```

{{% property name="networks" typeJSON="{\"title\":\"Array\",\"args\":[{\"title\":\"string\"}]}" templateContext="../context/authorization.md" templateTitle="Authorization" defaultJSON="[\"default\"]" %}}
Defines the container networks this container should be connected to.

Empty always defaults to `["default"]`.

> [!NOTE]
>  As long as [`impPublishHost`](#property-impPublishHost) isn't set, the **first** network should be always reachable by Bifröst itself. This can be either the case if Bifröst itself runs inside of Docker (Bifröst in Docker) or it runs on the host machine and there is a valid route (which is the default Linux native, but not on Docker/Podman for Desktop).
>

{{% property name="volumes" typeJSON="{\"title\":\"Array\",\"args\":[{\"title\":\"string\"}]}" templateContext="../context/authorization.md" templateTitle="Authorization" %}}
Defines which volumes should be mounted into the container. Each entry is an individual mount statement.

This is the equivalent of `-v`/`--volume` flag of Docker. See [Bind mounts documentation of Docker](https://docs.docker.com/engine/storage/volumes/) about the syntax of these entries.

We recommend to use [`mounts`](#property-mounts) instead, because it is easier to understand. `volumes` is the older version of the notation and known by experienced users.

{{% property name="mounts" typeJSON="{\"title\":\"Array\",\"args\":[{\"title\":\"string\"}]}" templateContext="../context/authorization.md" templateTitle="Authorization" %}}
Defines which volumes should be mounted into the container. Each entry is an individual mount statement.

This is the equivalent of `--mount` flag of Docker. See [Bind mounts documentation of Docker](https://docs.docker.com/engine/storage/volumes/) about the syntax of these entries.

{{% property name="capabilities" typeJSON="{\"title\":\"Array\",\"args\":[{\"title\":\"string\"}]}" templateContext="../context/authorization.md" templateTitle="Authorization" %}}
List of Unix kernel capabilities to be added to the container. This enables a more fine-grained version in contrast to give all capabilities to the container with [`privileged`](#property-privileged) = `true`.

Does only work on Unix based systems.

{{% property name="privileged" typeJSON="{\"title\":\"bool\"}" templateContext="../context/authorization.md" templateTitle="Authorization" defaultJSON="false" %}}
If this is set to `true` this container will have all capabilities of the system.

> [!DANGER]
>  Only enable this feature if you really need this, and you know what you're doing.
>

{{% property name="dnsServers" typeJSON="{\"title\":\"Array\",\"args\":[{\"title\":\"string\"}]}" templateContext="../context/authorization.md" templateTitle="Authorization" %}}
Defines a list of external DNS server the container should use.

{{% property name="dnsSearch" typeJSON="{\"title\":\"Array\",\"args\":[{\"title\":\"string\"}]}" templateContext="../context/authorization.md" templateTitle="Authorization" %}}
Defines custom DNS search domains for the container.

{{% property name="shellCommand" typeJSON="{\"title\":\"Array\",\"args\":[{\"title\":\"string\"}]}" templateContext="../context/authorization.md" templateTitle="Authorization" defaultJSON="\"<os specific>\"" %}}
The shell which should be used to execute the user into.

If not defined, the following command will be used:

* Linux: `["/bin/sh"]`
* Windows: `["C:\WINDOWS\system32\cmd.exe"]`

{{% property name="execCommand" typeJSON="{\"title\":\"Array\",\"args\":[{\"title\":\"string\"}]}" templateContext="../context/authorization.md" templateTitle="Authorization" defaultJSON="\"<os specific>\"" %}}
If execute is used, this is the command prefix which will used for the command.

If not defined, the following command will be used:

* Linux: `["/bin/sh", "-c"]`
* Windows: `["C:\WINDOWS\system32\cmd.exe", "/C"]`

{{% property name="sftpCommand" typeJSON="{\"title\":\"Array\",\"args\":[{\"title\":\"string\"}]}" templateContext="../context/authorization.md" templateTitle="Authorization" defaultJSON="[\"bifroest\",\"sftp-server\"]" %}}
Defines the sftp server command which should be used. Usually you should not be required to modify this, because by default Bifröst is handling this by itself.

{{% property name="directory" typeJSON="{\"title\":\"File Path\",\"ref\":\"../data-type.md#file-path\"}" templateContext="../context/authorization.md" templateTitle="Authorization" %}}
Defines the working directory of the initial process inside the container for each execution.

If not defined the value [`WORKDIR`](https://docs.docker.com/reference/dockerfile/#workdir) will be used. If this is absent it defaults to: `/`.

{{% property name="user" typeJSON="{\"title\":\"string\"}" templateContext="../context/authorization.md" templateTitle="Authorization" %}}
Defines the user will run with inside the container.

If not defined the value [`USER`](https://docs.docker.com/reference/dockerfile/#user) will be used. If this is absent it defaults to: `root`.

Inside Linux containers, the IMP starts as root so that it can switch to this target identity. The SSH command itself runs as the selected target user and receives that user's supplementary groups when they can be resolved. Numeric UID/GID values do not require an `/etc/passwd` or `/etc/group` entry.

{{% property name="banner" typeJSON="{\"title\":\"string\"}" templateContext="../context/authorization.md" templateTitle="Authorization" defaultJSON="\"\"" %}}
Will be displayed to the user upon connection to its environment.

<h4 id="property-banner-examples">Examples</h4>

1. If [local user](../authorization/local.md) is used, show its name in a message:
   ```yaml
   banner: "Hello, {{.authorization.user.name}}!\n"
   ```
2. If [users authorized via OIDC](../authorization/oidc/index.md) is used, show its name in a message:
   ```yaml
   banner: "Hello, {{.authorization.idToken.name}}!\n"
   ```

{{% property name="portForwardingAllowed" typeJSON="{\"title\":\"bool\"}" templateContext="../context/authorization.md" templateTitle="Authorization" defaultJSON="true" %}}
If `true`, users are allowed to use SSH's port forwarding mechanism, subject to the applicable authorized-key policy. For `ssh -R`, the listener binds inside the session's container network namespace, not on the Bifröst host. An empty bind host uses loopback inside the container; an explicit `*` requests a wildcard bind that may be reachable over the container network, subject to policy and network configuration. The forwarded destination is reached from the SSH client. Reverse forwarding does not automatically publish a Docker host port.

Each container accepts at most 64 simultaneous reverse-forwarded TCP connections across all its reverse listeners. Additional connections are closed. This limit is independent of the SSH channel limits.

On Linux, reverse TCP ports 1-1023 require a target user with UID 0 (for example `user: root` or `user: "0"`). An empty `user` setting is also permitted when the resolved image user is root. An unresolvable user cannot authorize these ports. Port `0` and ports 1024 and above are unchanged. Windows containers do not have this restriction.

{{% property name="impPublishHost" typeJSON="{\"title\":\"string\"}" %}}
If this property is set, only the IMP port `8683` is published with a dynamically allocated host port in addition to being exposed on the container network. Other ports declared with the image's `EXPOSE` instruction are not published automatically.

At this address Bifröst will then connect to the published IMP port. The value is not passed to the Docker daemon as a host-interface binding; the daemon chooses the publish interface according to its own defaults. This property is static and does not support template evaluation.

> [!WARNING]
>  To set this property makes only sense as long you have a firewall in place, which prevents external attackers to connect to the host ports, and you have no other choice. Usually Bifröst can connect via the container networks to IMP directly (see [`networks`](#property-networks)).
>

This is usually required, if you run Bifröst on a Docker/Podman for Desktop installation (such as on Windows or macOS) where the Docker daemon does not run on the host directly, but inside a virtual machine.

{{% property name="cleanOrphan" typeJSON="{\"title\":\"bool\"}" templateContext="../context/container.md" templateTitle="Container" defaultJSON="true" %}}
Unscoped automatic orphan scans are currently disabled by the service: a flow label alone does not prove runtime ownership, particularly after configuration changes or a restart. `cleanOrphan` does not authorize removing another instance's or an unassigned session's container. Cleanup through a known session owner remains active. Verify and reconcile truly orphaned containers manually.

## Execution lifecycle and upgrades {#execution-lifecycle-and-upgrades}

Docker containers created by the current version carry the labels `org.engity.bifroest/execution-lifecycle=execution-id-v1` and `org.engity.bifroest/imp-protocol-revision=2`. These declare the execution-lifecycle and IMP protocol revisions assigned when the container was created; they do not verify the actual IMP binary, whether it is running or whether an execution is reachable. Bifröst uses a unique execution ID to route signals and exit statuses to the correct command and supervises the command's process tree.

On Windows, the command is resumed only after it has been assigned to Bifröst's kill-on-close Job Object. If restrictions on an inherited Job Object reject nested assignment, the command fails while still suspended rather than running without descendant-cleanup guarantees.

On Linux, execution-scoped signaling requires Linux kernel 5.3 or later for `pidfd_open` and `pidfd_send_signal` support. The container's seccomp policy must allow both system calls; Bifröst rejects the signal request rather than falling back to an unsafe numeric PID when they are unavailable.

Containers without matching declared lifecycle and IMP protocol revisions cannot be reused. A missing IMP protocol revision is treated as revision 1. A normal login rejects reuse without deleting the container, even when automatic cleanup is allowed. For sessions with a known, retained runtime owner, housekeeping proactively disposes known incompatible sessions as a whole, even if still active and not expired, including their environments. Unassigned or unproven sessions are not cleaned through a newly configured provider. This includes Docker sessions after a process restart without a supported ownership proof. Preserve them for operator review and follow the [upgrade contract](../../setup/upgrade.md#existing-sessions-no-import). Invalid metadata or failed inspections also require operator review. Session storage is deleted only after the required cleanup succeeds and its retention period has elapsed.

> [!WARNING]
> Removing the container can destroy container-local data and anonymous volumes. Back up anything you need before upgrading or allowing disposal; metadata alone is not a guarantee that the container or its data will be preserved.
>

## Preparation Processes { #preparationProcesses }

If events about preparation processes are emitted by this environment, they are picked up by connections (like [SSH](../connection/ssh.md#preparationMessages)) and handled.

The docker environment emits the following processes:

### `pull-image` { #preparationProcess-pull-image }

In cases an [image](#property-image) needs to be pulled, either it does not exist or [`imagePullPolicy`](#property-imagePullPolicy) is to [`always`](../data-type.md#pull-policy), the image pull process starts. As this will block the user interaction with its session, this process event is emitted. It makes it possible to show the progress of download to the user.

#### Properties {#properties}

{{% property name="image" typeJSON="{\"title\":\"string\"}" idPrefix="preparationProcess-pull-image-" heading="5" %}}
Holds the tag of the image to be downloaded.


## Examples { #examples}

1. Simple:
   ```yaml
   type: docker
   ```
2. With ubuntu image:
   ```yaml
   type: docker
   image: ubuntu
   ## Using /bin/bash instead of /bin/sh,
   ## because it does exist in the image
   shellCommand: [/bin/bash]
   execCommand: [/bin/bash, -c]

   variables:
     APPLICATION_ENV: production

   ## Only allow login if the OIDC's groups has "my-great-group-uuid"
   ## ...and the tid (tenant ID) is "my-great-tenant-uuid"
   loginAllowed: |
       {{ and
         (.authorization.idToken.groups | has "my-great-group-uuid")
         (.authorization.idToken.tid    | eq  "my-great-tenant-uuid")
       }}
   ```
3. Using my own registry with secret from file:
   ```yaml
   type: docker
   image: my.own.registry.com/foo/bar
   ## Using the pull credentials, which are stored inside:
   ## /etc/engity/bifroest/secrets/my.own.registry.com
   imagePullCredentials: "{{ file `/etc/engity/bifroest/secrets/my.own.registry.com` }}"
   ```
4. Using my own registry with secret from environment variable:
   ```yaml
   type: docker
   image: my.own.registry.com/foo/bar
   ## Using the pull credentials, which are stored inside
   ## MY_GREAT_SECRET environment variable
   imagePullCredentials: "{{ env `MY_GREAT_SECRET` }}"
   ```

## Compatibility {#compatibility}

| {{% dist os="linux" %}} | {{% dist os="darwin" %}} | {{% dist os="windows" %}} |
| - | - | - |
| {{< compatibility-editions generic="true" extended="true" os="linux" >}} | {{< compatibility-editions generic="true" extended="none" os="darwin" >}} | {{< compatibility-editions generic="true" extended="none" os="windows" >}} |
