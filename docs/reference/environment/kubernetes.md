---
description: When using Kubernetes environments, each user session runs in a separate
  POD in a defined cluster.
toc_depth: 5
title: Kubernetes
heading_title: Kubernetes environment
heading_id: kubernetes-environment
linkTitle: Kubernetes
---

When using Kubernetes environments, each user session runs in a dedicated [Pod](https://kubernetes.io/docs/concepts/workloads/pods/) inside a defined [Kubernetes cluster](https://kubernetes.io/docs/concepts/architecture/). This is in contrast to the [local environment](local.md), where each user session runs on the same host as Bifröst.

To install **Bifröst itself** in a cluster, use the [Helm installation guide](../../setup/kubernetes.md). The chart does not grant the API credentials or RBAC permissions needed for these session Pods; configure them separately.

## With Bifröst {#with-bifrost}

As the resulting Pod runs inside of Kubernetes and the terminal session will be connected to this Pod, the user can access (depending on the cluster settings) access everything directly inside the cluster.

You can prepare images with all required tolls installed (like database client, [curl](https://curl.se/), ...) and can access all resource directly with the cluster internal addresses like `my-service.my-namespace` (or `my-service.my-namespace.svc.cluster.local`). Assuming at `my-service.my-namespace` is a REST service running at port `80` the following command will run out-of-the box once you connected via ssh:
```shell
curl http://my-service.my-namespace
```

The SSH-client port-forwarding, works too and even the SOCKS5 proxy, where you can call every cluster internal URL from within your desktop browser.

If there is also [kubectl](https://kubernetes.io/docs/reference/kubectl/) installed in the used image and an adequate [serviceAccount](#property-serviceAccountName) is configured, you can even use `kubectl` without any further authorizations.

This simply means: You do not need tools like `kubectl` locally installed and configured, your favorite SSH-client is enough.

## Without Bifröst {#without-bifrost}

Usually there are the following scenarios used to access resources inside a kubernetes cluster:

1. Directly from the local command line via [kubectl](https://kubernetes.io/docs/reference/kubectl/) using dedicated credentials, which needs direct access to the cluster API, which may not always be desirable.
2. Using a [Bastion/Jump Host](https://en.wikipedia.org/wiki/Bastion_host) where all the stuff is already installed, as in point 1.

Or to interact with resources inside the cluster itself (like connect to a database, REST service, ...), usually the following scenarios are used:

1. Using kubectl (in any way as described before), using [port forwarding](https://kubernetes.io/docs/tasks/access-application-cluster/port-forward-access-application-cluster/).
2. Or (also with kubectl) [execute inside an existing inside the desired cluster](https://kubernetes.io/docs/tasks/debug/debug-application/get-shell-running-container/) with all required tools installed.

## Configuration { #configuration}

{{% property name="type" typeJSON="{\"title\":\"Environment Type\"}" required=true defaultJSON="\"kubernetes\"" %}}
Has to be set to `kubernetes` to enable the Kubernetes environment.

{{% property name="variables" typeJSON="{\"title\":\"Environment Variables\",\"ref\":\"../data-type.md#environment-variables\"}" templateContext="../context/authorization.md" templateTitle="Authorization" %}}
Defines environment variables for commands and shells in the Pod. They override image values and values received from the SSH client, `authorized_keys` and authorization. Bifröst-generated runtime variables take precedence.

{{% property name="clientVariableAllowed" typeJSON="{\"title\":\"bool\"}" templateContext="../context/client-environment-variable.md" templateTitle="Client Environment Variable" defaultJSON="true" %}}
Limits client-supplied variables for shell, command, and subsystem sessions (including SFTP).

<h4 id="property-clientVariableAllowed-examples">Example</h4>

Accept only terminal and locale preferences:

```yaml
clientVariableAllowed: "{{ eq .name `TERM` `COLORTERM` `NO_COLOR` `LANG` }}"
```

{{% property name="config" typeJSON="{\"title\":\"Kubeconfig\",\"ref\":\"../data-type.md#kubeconfig\"}" templateContext="../context/core.md" templateTitle="Core" %}}
Holds a [kubeconfig](https://kubernetes.io/docs/concepts/configuration/organize-cluster-access-kubeconfig/) (in YAML format) which defines the access to the desired Kubernetes cluster.

Ensure that the used configuration points to a user/service account with sufficient permissions to get/list/watch/create/modify/delete pods, secrets (depends on the configuration of Bifröst) and namespaces (depends on the configuration of Bifröst).

If the content is explicitly set to `incluster` it assumes that Bifröst runs inside a Kubernetes Pod and a [valid service account was configured](https://kubernetes.io/docs/reference/access-authn-authz/rbac/#service-account-permissions), all required resources are present (`KUBERNETES_SERVICE_HOST` and `KUBERNETES_SERVICE_PORT` environment variable, `/var/run/secrets/kubernetes.io/serviceaccount/token`, `/var/run/secrets/kubernetes.io/serviceaccount/ca.crt` and `/var/run/secrets/kubernetes.io/serviceaccount/namespace`).

<h4 id="property-config-default">Default behavior</h4>

If this property is not defined, the following steps will be evaluated:

1. If the environment variable `KUBE_CONFIG` exists, its content will be evaluated.
2. If the environment variable `KUBECONFIG` exists it should contain file names, these will be read and its content will be evaluated.
3. If the file `~/.kube/config` exists, its content will be read and its content will be evaluated.
4. If all dependencies like `incluster` exists, it will be used.
5. Fail.

<h4 id="property-config-examples">Examples</h4>

1. Using direct yaml:
   ```yaml
   config: |
        clusters:
        - cluster:
          name: my-cluster
            server: https://k8s.example.org/k8s/clusters/c-xxyyzz
        users:
        - name: my-auth
            token: foo
        current-context: my-context
        contexts:
        - context:
          name: my-context
            user: my-auth
            cluster: my-cluster
   ```
2. Using content from file:
   ```yaml
   config: "{{ file `/etc/engity/bifroest/kubernetes/my-config` }}"
   ```
3. Using content from environment variable:
   ```yaml
   config: "{{ env `MY_GREAT_CONFIG` }}"
   ```
4. Use `incluster` config:
   ```yaml
   config: "incluster"
   ```

{{% property name="context" typeJSON="{\"title\":\"string\"}" templateContext="../context/core.md" templateTitle="Core" %}}
Defines which context of the [config](#property-config) should be used.

If not defined the default one of the [config](#property-config) will be used. If also there is nothing defined, this will result in an error.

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

{{% property name="name" typeJSON="{\"title\":\"string\"}" templateContext="../context/authorization.md" templateTitle="Authorization" defaultJSON="\"bifroest-{{.session.id | toString | sha256sum | trunc 32}}\"" %}}
[Kubernetes name](https://kubernetes.io/docs/concepts/overview/working-with-objects/names/#names) of the Pod which will be created.

The default derives a DNS-compatible name from the session ID. Custom templates must produce a valid Kubernetes name.

{{% property name="namespace" typeJSON="{\"title\":\"string\"}" templateContext="../context/authorization.md" templateTitle="Authorization" %}}
[Kubernetes namespace](https://kubernetes.io/docs/concepts/overview/working-with-objects/namespaces/) where the Pod will be created inside.

If this is empty, the configured namespace of the provided [config](#property-config) will be used. If this is empty too, `default` will be used.

If the namespace does not exist, it will be created.

{{% property name="os" typeJSON="{\"title\":\"Os\",\"ref\":\"../data-type.md#os\"}" templateContext="../context/authorization.md" templateTitle="Authorization" defaultJSON="\"linux\"" %}}
Defines the operating system the resulting container should use. There are only support values supported where also a [distribution of Bifröst](../../setup/index.md#downloads) in combination with the matching value of the [arch](#property-arch) property exists.

{{% property name="arch" typeJSON="{\"title\":\"Arch\",\"ref\":\"../data-type.md#arch\"}" templateContext="../context/authorization.md" templateTitle="Authorization" defaultJSON="\"amd64\"" %}}
Defines the architecture the resulting container should use. There are only support values supported where also a [distribution of Bifröst](../../setup/index.md#downloads) in combination with the matching value of the [os](#property-os) property exists.

{{% property name="serviceAccountName" typeJSON="{\"title\":\"string\"}" templateContext="../context/authorization.md" templateTitle="Authorization" defaultJSON="\"\"" %}}
Is the name of the [Kubernetes Service Account](https://kubernetes.io/docs/concepts/security/service-accounts/) which should be used by the Pod will be created.

It is used to grant/restrict the direct access to the Kubernetes internal APIs, by creating [role-base access control (RBAC)](https://kubernetes.io/docs/reference/access-authn-authz/rbac/) matching the service account. For more details see [Grant ServiceAccount permissions](https://kubernetes.io/docs/reference/access-authn-authz/rbac/#service-account-permissions) of the Kubernetes documentation.

If this is configured, a [kubectl](https://kubernetes.io/docs/reference/kubectl/) installed inside the Pod's image, can access the clusters resources (following the permissions granted via RBAC).

{{% property name="automountServiceAccountToken" typeJSON="{\"title\":\"bool\"}" templateContext="../context/authorization.md" templateTitle="Authorization" defaultJSON="true" %}}
Controls whether Kubernetes mounts the selected ServiceAccount's API token into the session Pod. Bifröst defaults this to `true` and explicitly sets the Pod field, overriding a ServiceAccount-level automount setting. Set this to `false` to disable the token mount. This controls credentials available to commands running in the session Pod; it does not change the credentials Bifröst uses to create and manage Pods.

{{% property name="image" typeJSON="{\"title\":\"string\"}" templateContext="../context/authorization.md" templateTitle="Authorization" defaultJSON="\"alpine\"" %}}
An OCI/Docker image which should be used for the container. Everything inside this image will be available to the user who is executed via SSH into this Pod's container.

There can be any public available image be used or also private images. If you're using private images, you need to provide [imagePullSecretName](#property-imagePullSecretName) and/or [imagePullCredentials](#property-imagePullCredentials). Always ensure that the image can be accessed from the Kubernetes cluster itself; Bifröst itself will not interact with this image.

{{% property name="imagePullPolicy" typeJSON="{\"title\":\"Pull Policy\",\"ref\":\"../data-type.md#pull-policy\"}" templateContext="../context/authorization.md" templateTitle="Authorization" defaultJSON="\"ifAbsent\"" %}}
Controls when the [image](#property-image) of the resulting Pod should be pulled.

{{% property name="imagePullSecretName" typeJSON="{\"title\":\"string\"}" templateContext="../context/authorization.md" templateTitle="Authorization" %}}
If defined, this secret will be used to pull the defined [image](#property-image) from the image registry. This is usually necessary if private images are used. See [Kubernetes documentation how to pull images from private registries](https://kubernetes.io/docs/tasks/configure-pod-container/pull-image-private-registry/) for more information and to find out how to create such a secret.

This secret has to exist, otherwise the creation of the Pod will fail.

If [imagePullCredentials](#property-imagePullCredentials) is defined, this secret does not have to exist, it will be created, based on this property's content. If `imagePullSecretName` is empty in this case, the resulting name will be `pull-secret.<pod-name>`.

{{% property name="imagePullCredentials" typeJSON="{\"title\":\"string\"}" templateContext="../context/authorization.md" templateTitle="Authorization" %}}
If defined, these credentials are used to pull the defined [image](#property-image) from the image registry. It will result in a [pull secret](https://kubernetes.io/docs/tasks/configure-pod-container/pull-image-private-registry/) which will be created with the name of [imagePullSecretName](#property-imagePullSecretName) and the content of this property.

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

{{% property name="readyTimeout" typeJSON="{\"title\":\"Duration\",\"ref\":\"../data-type.md#duration\"}" templateContext="../context/authorization.md" templateTitle="Authorization" defaultJSON="\"5m\"" %}}
Defines the maximum time the Pod is allowed to be successfully started within. If this time is passed and the Pod is not ready, it will be marked as failed and will be reported back to the user who tries to connect via SSH.

{{% property name="removeTimeout" typeJSON="{\"title\":\"Duration\",\"ref\":\"../data-type.md#duration\"}" defaultJSON="\"1m\"" %}}
Defines the maximum time the Pod is allowed to gracefully shutdown within. Longer will result in an error.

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
Defines the user which will run inside the container.

If not defined the value [`USER`](https://docs.docker.com/reference/dockerfile/#user) will be used. If this is absent it defaults to: `root`.

{{% property name="group" typeJSON="{\"title\":\"string\"}" templateContext="../context/authorization.md" templateTitle="Authorization" %}}
Defines the group of the user which will run inside the container.

If this is absent it defaults to the group of the [user](#property-user).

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
If `true`, users are allowed to use SSH's port forwarding mechanism, subject to the applicable authorized-key policy. For `ssh -R`, the listener binds in the session Pod's network namespace, not on the Bifröst host. An empty bind host uses loopback inside the Pod; an explicit `*` requests a wildcard bind that may be reachable over the Pod network, subject to policy and network configuration. The forwarded destination is reached from the SSH client. Reverse forwarding does not automatically create a Kubernetes Service or external exposure.

Each Pod accepts at most 64 simultaneous reverse-forwarded TCP connections across all its reverse listeners. Additional connections are closed. This limit is independent of the SSH channel limits.

On Linux, reverse TCP ports 1-1023 require a target user with UID 0 (for example `user: root` or `user: "0"`). An empty `user` setting is also permitted when the container runs with UID 0. An unresolvable user cannot authorize these ports. Port `0` and ports 1024 and above are unchanged. Windows Pods do not have this restriction.

{{% property name="cleanOrphan" typeJSON="{\"title\":\"bool\"}" templateContext="../context/container.md" templateTitle="Container" defaultJSON="true" %}}
Unscoped automatic orphan scans are currently disabled by the service: flow/session labels and terminal Pod state alone do not prove runtime ownership, particularly after configuration changes or a restart. `cleanOrphan` does not authorize removing another instance's or an unassigned session's Pod. Cleanup through a known session owner remains active. Verify and reconcile truly orphaned Pods manually.

## Pod cleanup after restart {#pod-cleanup-after-restart}

When Kubernetes creates a Pod, Bifröst stores a fingerprint of the API server address, namespace UID, Pod namespace, name, UID, flow and session ID. No kubeconfig or credentials are copied. The gateway uses the flow's Kubernetes client for both local and remote clusters.

After a gateway restart, access requires a new session. Once the old session expires, housekeeping can still delete its recorded Pod if the flow has not been removed and recreated, the backend matches, and the Pod UID and labels still match. An image update alone does not prevent cleanup. The delete request checks both UID and resource version. A failed request retains the receipt for retry.

If the target changed or a Pod was created without a receipt, verify ownership and reconcile it manually. Labels alone are insufficient.

## Execution lifecycle and upgrades {#execution-lifecycle-and-upgrades}

Pods created by the current version carry the annotations `org.engity.bifroest/execution-lifecycle=execution-id-v1` and `org.engity.bifroest/imp-protocol-revision=2`. These declare the execution-lifecycle and IMP protocol revisions assigned when the Pod was created; they do not verify the actual IMP binary, whether it is running or whether an execution is reachable. Bifröst uses a unique execution ID to route signals and exit statuses to the correct command and supervises the command's process tree inside the Pod.

On Windows, the command is resumed only after it has been assigned to Bifröst's kill-on-close Job Object. If restrictions on an inherited Job Object reject nested assignment, the command fails while still suspended rather than running without descendant-cleanup guarantees.

On Linux, execution-scoped signaling requires Linux kernel 5.3 or later for `pidfd_open` and `pidfd_send_signal` support. The container's seccomp policy must allow both system calls; Bifröst rejects the signal request rather than falling back to an unsafe numeric PID when they are unavailable.

Pods without matching declared lifecycle and IMP protocol revisions cannot be reused. A missing IMP protocol revision is treated as revision 1. A normal login rejects reuse without deleting the Pod, even when automatic cleanup is allowed. For sessions with a known, retained runtime owner, housekeeping proactively disposes known incompatible sessions as a whole, even if still active and not expired, including their environments. Unassigned or unproven sessions are not cleaned through a newly configured provider. This includes Kubernetes sessions after a process restart without a supported ownership proof. Preserve them for operator review and follow the [upgrade contract](../../setup/upgrade.md#existing-sessions-no-import). Invalid metadata or failed inspections also require operator review. Session storage is deleted only after the required cleanup succeeds and its retention period has elapsed.

> [!WARNING]
> Removing the Pod can destroy Pod-local ephemeral data. Back up anything you need before upgrading or allowing disposal; persistent volumes retain their own lifecycle rules. Metadata alone is not a guarantee that the Pod or its data will be preserved.
>

## Preparation Processes { #preparationProcesses }

If events about preparation processes are emitted by this environment, they are picked up by connections (like [SSH](../connection/ssh.md#preparationMessages)) and handled.

The kubernetes environment can emit the following processes:

### `create-pod` { #preparationProcess-create-pod }

As the creation of a pod creation can take up-to some minutes, this process will be emitted. As this process does not really expose progress of downloading a required image or similar, there is currently no progress reporting supported (only a fake 0% .. 30% .. 100%).

#### Properties {#properties}

{{% property name="name" typeJSON="{\"title\":\"string\"}" idPrefix="preparationProcess-create-pod-" heading="5" %}}
Target name of the Pod. See [property name](#property-name) for more details.

{{% property name="namespace" typeJSON="{\"title\":\"string\"}" idPrefix="preparationProcess-create-pod-" heading="5" %}}
Target namespace of the Pod. See [property namespace](#property-namespace) for more details.

{{% property name="image" typeJSON="{\"title\":\"string\"}" idPrefix="preparationProcess-create-pod-" heading="5" %}}
Target image of the Pod. See [property image](#property-image) for more details.

### `remove-pod` { #preparationProcess-remove-pod }

If it is required to remove an existing pod before a new will be created, this process can be made visible to the user. There is currently no progress reporting supported.

#### Properties {#properties_1}

{{% property name="name" typeJSON="{\"title\":\"string\"}" idPrefix="preparationProcess-remove-pod-" heading="5" %}}
Name of the existing Pod. See [property name](#property-name) for more details.

{{% property name="namespace" typeJSON="{\"title\":\"string\"}" idPrefix="preparationProcess-remove-pod-" heading="5" %}}
Namespace of the existing Pod. See [property namespace](#property-namespace) for more details.

## Examples { #examples}

1. Basic
    ```yaml
    type: kubernetes
    ## This will create a Kubernetes environment based on the
    ## default context, defined inside `~/.kube/config`
    ## OR the content of the environment variable KUBE_CONFIG
    ## with alpine image.
    ```

2. Explicit context
    ```yaml
    type: kubernetes
    context: "my-context"
    ## This will create a Kubernetes environment based on the
    ## context "my-context", defined inside `~/.kube/config`,
    ## with alpine image.
    ```

3. Custom kube-config
    ```yaml
    type: kubernetes
    config: "/etc/kube/my-kube-config"
    ## This will create a Kubernetes environment based on the
    ## default context of the kube config stored inside
    ## /etc/kube/my-kube-config.
    ```

4. With ubuntu image, custom shell and login restriction
    ```yaml
    type: kubernetes
    ## This will create a Kubernetes environment based on the
    ## default context, defined inside `~/.kube/config`.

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

5. Using my own registry with secret from file:
   ```yaml
   type: kubernetes
   image: my.own.registry.com/foo/bar
   ## Using the pull credentials, which are stored inside:
   ## /etc/engity/bifroest/secrets/my.own.registry.com
   imagePullCredentials: "{{ file `/etc/engity/bifroest/secrets/my.own.registry.com` }}"
   ```

6. Using my own registry with secret from environment variable:
   ```yaml
   type: kubernetes
   image: my.own.registry.com/foo/bar
   ## Using the pull credentials, which are stored inside
   ## MY_GREAT_SECRET environment variable
   imagePullCredentials: "{{ env `MY_GREAT_SECRET` }}"
   ```

## Compatibility {#compatibility}

| {{% dist os="linux" %}} | {{% dist os="darwin" %}} | {{% dist os="windows" %}} |
| - | - | - |
| {{< compatibility-editions generic="true" extended="true" os="linux" >}} | {{< compatibility-editions generic="true" extended="none" os="darwin" >}} | {{< compatibility-editions generic="true" extended="none" os="windows" >}} |
