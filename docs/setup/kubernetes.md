---
description: Install Bifröst with Helm in Kubernetes and connect to an existing SSH
  target.
toc_depth: 3
title: Kubernetes/Helm
heading_title: Installing Bifröst in Kubernetes with Helm
heading_id: installing-in-kubernetes-with-helm
linkTitle: Kubernetes/Helm
---

Run Bifröst as a gateway in an existing cluster. This example accepts your SSH key and opens a separately authenticated shell on an existing SSH server. It does not create Kubernetes session Pods or grant Kubernetes API permissions.

## Download the chart {#download-the-chart}

The chart version matches the application version, including alpha/beta suffixes. Use the full version **without the leading `v`**:

```sh
helm pull oci://ghcr.io/engity-com/bifroest --version {{< release-name stripV=true placeholder="<version>" >}}
```

{{< helm-chart-download >}}

## Prerequisites {#prerequisites}

| Component | Requirement |
| --- | --- |
| Kubernetes | 1.32 or newer, with Linux or compatible Windows workers |
| Helm | {{< minimum-version version="4.3.2" tested="Helm 4.3.2. Helm 3 is not supported for this chart." id="minimum-version-note-3" >}} |
| Storage | By default, a persistent-volume provisioner supporting the worker OS and a suitable default StorageClass, or an explicitly selected `persistence.storageClass`. Alternatively, use [ephemeral](#ephemeral-gateway-data) or [external](#external-gateway-data) storage. |
| Networking | A network plugin that enforces NetworkPolicy on the selected worker OS, and outbound access to your SSH target |
| Workstation | An OpenSSH client, plus `kubectl` and Helm configured for the intended cluster |

### Worker nodes and container images {#worker-nodes-and-container-images}

Kubernetes clusters can include **Linux and Windows worker nodes**, and Bifröst publishes images for both. Choose the image for the **worker node**, not the workstation:

{{< compatibility-matrix packaging="image" >}}

Cells show Generic/Extended **image availability**. Your Kubernetes distribution must also support the node's operating system and architecture. Set `os: linux` (the default) or `os: windows` to select the Pod OS, matching worker selector, filesystem paths and security defaults. Each Helm release targets one OS; macOS is not a native container-image platform.

Windows defaults select `amd64` workers with `node.kubernetes.io/windows-build: "10.0.20348"`, matching the published Nano Server LTSC 2022 image. If you supply a different Windows image, select a compatible worker build and architecture through `nodeSelector`. See [Windows installation](#windows-workers) below for a complete example.

The chart selects the Generic image by default. See [Docker/OCI images](docker.md) for edition-specific pull commands, immutable image references and platform-image SBOMs; these inventories describe the images, not the chart package.

## Installation { #installation}

The steps below use Linux workers. For Windows, prepare the same credentials and namespace, then use [the Windows values and host-key command](#windows-workers) instead of the Linux examples.

1. <span id="1-prepare-the-gateway-credentials"></span>**Prepare the gateway credentials.** The target needs an existing `target-user` account. Create a separate key for Bifröst on your workstation:

    ```sh
    ssh-keygen -t ed25519 -N '' -f id_target
    ```

    Have the target administrator add `id_target.pub` to that account's `authorized_keys` and provide a verified `known_hosts` entry for `target.example.org` through a trusted channel:

    | File on your workstation | Purpose |
    | --- | --- |
    | `gateway-clients.pub` | A copy of your client's public key, such as `~/.ssh/id_ed25519.pub`; its private key stays on the client |
    | `id_target` | A separate private key for Bifröst, whose public key is authorized for `target-user` on the target |
    | `target_known_hosts` | The target's host key, verified through a trusted channel |

2. **Create the namespace and credential Secret:**

    ```sh
    kubectl create namespace bifroest
    kubectl --namespace bifroest create secret generic bifroest-gateway --from-file=gateway-clients.pub --from-file=id_target --from-file=target_known_hosts
    ```

    Protect access to this Secret and the local private-key file. Do not use the client's private key as `id_target`.

3. <span id="2-configure-the-access-flow"></span>**Configure the access flow.** Save this as `values.yaml`, replacing the target address and account. The target must be reachable from Bifröst's Pod:

    ```yaml {title="values.yaml"}
    persistence:
      size: 10Gi

    configuration:
      flows:
        - name: gateway
          discoverAsSlug: Gateway
          requirement:
            http:
              includedSlug: '^Gateway$'
          authorization:
            type: simple
            entries:
              - name: gateway
                authorizedKeysFile: /run/bifroest/gateway/gateway-clients.pub
          environment:
            type: ssh
            address: target.example.org:22
            user: target-user
            knownHostsFile: /run/bifroest/gateway/target_known_hosts
            identityFiles:
              - /run/bifroest/gateway/id_target
            portForwardingAllowed: false

    extraVolumes:
      - name: gateway
        secret:
          secretName: bifroest-gateway
          defaultMode: 0440
    extraVolumeMounts:
      - name: gateway
        mountPath: /run/bifroest/gateway
        readOnly: true
    ```

    `configuration` is the regular [Bifröst configuration](../reference/configuration.md). An object merges with the chart's defaults; `flows` replaces the default flow list. Bifröst templates such as `{{ .session.id }}` are kept literally, not evaluated by Helm. Without your own flow, the chart denies every login.

    `Gateway` names this flow's optional browser access link. HTTP remains disabled until you explicitly enable it.

4. <span id="3-install-and-test"></span>**Install the chart.** Replace `<version>` with the full [release version]({{< release-url >}}), **without** its leading `v`, including any alpha/beta suffix. Chart and application versions match; leaving `image.tag` empty selects that application version:

    ```sh
    helm upgrade --install bifroest oci://ghcr.io/engity-com/bifroest --version <version> --namespace bifroest -f values.yaml --wait --timeout 5m
    kubectl --namespace bifroest get pods,pvc
    ```

    Expect `bifroest-bifroest-0` to be ready and its PVC to be bound.

5. **Forward the SSH Service** to a local port for the first test. The Service is private by default:

    ```sh
    kubectl --namespace bifroest port-forward service/bifroest-bifroest-ssh 2222:22
    ```

6. **Verify the host key and log in.** In another terminal, export Bifröst's host key through your trusted Kubernetes connection, then connect with the client's private key:

    ```sh
    kubectl --namespace bifroest exec bifroest-bifroest-0 -- /usr/bin/bifroest key export host --configuration=/etc/engity/bifroest/configuration.yaml --address=localhost:2222 > bifroest_known_hosts
    ssh -p 2222 -i PATH_TO_YOUR_CLIENT_PRIVATE_KEY -o IdentitiesOnly=yes -o UserKnownHostsFile=bifroest_known_hosts -o StrictHostKeyChecking=yes gateway@localhost 'id -un'
    ```

    The result should be `target-user`. The exported key belongs to Bifröst, not the target; both SSH connections are verified separately.

7. **Check the deployment and expose it deliberately.** If startup or login fails, inspect `kubectl --namespace bifroest logs bifroest-bifroest-0`; a `Pending` PVC usually needs attention to the StorageClass or provisioner.

    To provide direct SSH access beyond this test, choose `service.ssh.type: LoadBalancer` or `NodePort` to suit your cluster, and restrict `networkPolicy.sshPeers` to the intended sources. An HTTP Ingress does not expose native SSH.

## Windows worker nodes { #windows-workers}

1. **Check the Windows prerequisites.** Use compatible workers, a Windows-capable CSI provisioner and NetworkPolicy enforcement on those workers. The data volume must allow `ContainerUser` to write; mounted credentials must be readable by that identity. Add your node pool's taint tolerations through `tolerations` if required.

2. **Prepare the credentials and namespace** as in steps 1–2 above. Save the following as `windows-values.yaml`, replacing the target address and account. The same gateway flow runs in a Windows Pod; the separate SSH target can still be Linux:

    ```yaml {title="windows-values.yaml"}
    os: windows
    persistence:
      size: 10Gi
    configuration:
      flows:
        - name: gateway
          discoverAsSlug: Gateway
          requirement:
            http:
              includedSlug: '^Gateway$'
          authorization:
            type: simple
            entries:
              - name: gateway
                authorizedKeysFile: 'C:\run\bifroest\gateway\gateway-clients.pub'
          environment:
            type: ssh
            address: target.example.org:22
            user: target-user
            knownHostsFile: 'C:\run\bifroest\gateway\target_known_hosts'
            identityFiles:
              - 'C:\run\bifroest\gateway\id_target'
            portForwardingAllowed: false
    extraVolumes:
      - name: gateway
        secret:
          secretName: bifroest-gateway
    extraVolumeMounts:
      - name: gateway
        mountPath: 'C:\run\bifroest\gateway'
        readOnly: true
    ```

    POSIX `defaultMode` does not provide Windows ACL protection. Protect Secrets on Windows nodes with suitable ACLs and volume encryption; see [Kubernetes Windows security guidance](https://kubernetes.io/docs/concepts/security/windows-security/).

3. **Install a new Windows deployment** with that file. Keep using it on later upgrades, including when adding ingress or monitoring values:

    Do not switch an existing Linux release to Windows in place or reuse its PVCs blindly. Use a separate release/namespace and plan state migration and backups first.

    ```sh
    helm upgrade --install bifroest oci://ghcr.io/engity-com/bifroest --version <version> --namespace bifroest -f windows-values.yaml --wait --timeout 5m
    kubectl --namespace bifroest get pods,pvc
    ```

4. **Forward the SSH Service** as in step 5 above. From another terminal, export the Windows Pod's host key using its executable and configuration paths:

    ```sh
    kubectl --namespace bifroest exec bifroest-bifroest-0 -- 'C:\Program Files\Engity\Bifroest\bifroest.exe' key export host '--configuration=C:\bifroest\config\configuration.yaml' --address=localhost:2222 > bifroest_known_hosts
    ssh -p 2222 -i PATH_TO_YOUR_CLIENT_PRIVATE_KEY -o IdentitiesOnly=yes -o UserKnownHostsFile=bifroest_known_hosts -o StrictHostKeyChecking=yes gateway@localhost 'id -un'
    ```

5. **Verify the running deployment.** Expect `target-user` from the target, inspect the Pod logs, and test that unrelated Pods cannot reach private HTTP or monitoring ports. Rendering tests cover both OS variants; acceptance testing on your actual Windows runtime, CSI driver and CNI remains necessary.

## Configuration sources {#configuration-sources}

For a complete local configuration file instead of an object, add `--set-file configuration=configuration.yaml` to the Helm command. A YAML string in `configuration` is also supported. Both replace the complete application configuration rather than merging its fields with defaults.

To mount an existing object in the same namespace, set one of these values:

| Source | Helm value |
| --- | --- |
| Secret containing `configuration.yaml` | `configuration: "secret:bifroest-config"` |
| ConfigMap containing `configuration.yaml` | `configuration: "configMap:bifroest-config"` |

Use a Secret for configuration containing credentials. Inline configuration is also stored in a Secret. A complete external configuration must supply its flows and keep listeners and storage aligned with the chart:

| Setting in the Bifröst configuration | With default chart settings |
| --- | --- |
| `flows` | Your authorization and session-environment definitions |
| `ssh.addresses` | `[":2222"]` while the SSH Service is enabled |
| `ssh.keys.hostKeys` | Linux: `["/var/lib/engity/bifroest/ssh/host"]`; Windows: `['C:\ProgramData\Engity\Bifroest\ssh\host']`, or mounted existing keys |
| `session.storage` | Linux: `/var/lib/engity/bifroest/sessions`; Windows: `C:\ProgramData\Engity\Bifroest\sessions` |
| `monitoring.enabled` | `true` |
| `monitoring.addresses` | `[":9090"]`, matching the chart's `monitoring.port` |
| `monitoring.allowedRemoteHosts` | Permit the actual node/probe sources; `[]` relies on cluster network restrictions |

Object configurations inherit the selected OS's host-key and session-storage defaults; explicit paths override them. Complete YAML strings and external configurations are never rewritten, so their paths must match the selected Pod OS.

| Mount | Linux | Windows |
| --- | --- | --- |
| Read-only configuration directory | `/etc/engity/bifroest` | `C:\bifroest\config` |
| Data directory (persistent by default) | `/var/lib/engity/bifroest` | `C:\ProgramData\Engity\Bifroest` |
| Temporary `emptyDir` | `/tmp` | `C:\bifroest\tmp` (also `TEMP` and `TMP`) |

Enable monitoring TLS only together with `monitoring.scheme: HTTPS` and the necessary certificate mounts. Keep writable repositories and generated keys in the data directory unless you mount separate writable storage. Linux also uses a read-only root filesystem; Windows does not support that Kubernetes setting.

The chart defaults to [live reload](operations.md#reload-configuration-without-restarting) with `watch: preserve`. Unsupported changes require a deliberate [Pod rollout](operations.md#helm-releases-and-persistent-state). If you select `watch: off`, external configuration changes also require an explicit rollout.

## Ephemeral gateway data {#ephemeral-gateway-data}

For deployments that do not need to retain data on the gateway, use a Pod-local `emptyDir` instead of a PVC:

```yaml
persistence:
  enabled: false
```

The `data` mount keeps the same path on Linux and Windows and stays separate from the `tmp` mount. PVC settings (`size`, `storageClass`, `accessModes`, and `annotations`) have no effect in this mode. An `emptyDir` survives container restarts within the same Pod, but not Pod replacement or removal. Anything kept there is lost at that point, including generated SSH host keys, local session state, and any audit, recording or ACME state stored on that mount. Use separate durable storage for state you need to keep.

Choose the storage mode before installing. Switching between a chart-managed PVC and either `emptyDir` or an external volume changes the StatefulSet's immutable `volumeClaimTemplates`. Use a separate release or plan an explicit migration rather than an in-place Helm upgrade. Do not delete existing PVCs to change modes.

## External gateway data {#external-gateway-data}

Set `persistence.enabled: false` to disable the chart-managed claim, and set `persistence.volumeSource` to mount a data volume you manage instead of using `emptyDir`. The existing `data` mount path stays the same, and the chart requires one replica.

For an existing writable PVC in the release namespace:

```yaml
persistence:
  enabled: false
  volumeSource:
    persistentVolumeClaim:
      claimName: gateway-data
```

Provision the claim before installing. The chart neither creates nor deletes it, so manage backups and access separately. Do not let another StatefulSet or release write to the same data directory.

For a directory on a specific Node:

```yaml
nodeSelector:
  kubernetes.io/hostname: gateway-node
persistence:
  enabled: false
  volumeSource:
    hostPath:
      path: /srv/bifroest
```

On Windows, use an absolute drive path such as `'D:\BifroestData'`. The directory must already exist and be writable by the gateway user. Use a dedicated directory, not a system directory. The chart uses `hostPath.type: Directory`, does not create the directory or change its permissions, and requires a hostname selector. Data stays on that Node; it does not follow the Pod to another Node. If your Pod Security policy disallows `hostPath`, use a PVC instead.

## HTTP ingress { #http-ingress }

With the Helm installation above, use an existing Traefik controller to serve Bifröst at `https://gateway.example.org/`. Point that hostname at the controller and provide a valid TLS Secret named `bifroest-public-tls` in Bifröst's namespace. The chart does not install an ingress controller or a certificate manager.

Configure the controller to satisfy the [forwarded-header contract](../reference/connection/http/index.md#upstream-forwarded-headers) before exposing the backend. Replace the trusted source range and both selectors below with those of your actual controller. Keep namespace and Pod selectors in the **same** peer entry so both must match. Review existing flows: enabling HTTP makes them HTTP-eligible by default; set `http.enabled: false` on flows that must stay SSH-only.

Save these additional values as `ingress-values.yaml`:

```yaml {title="ingress-values.yaml"}
configuration:
  http:
    enabled: true
    addresses: [":8080"]
    domains: [gateway.example.org]
    tls: null
    upstream:
      mode: reverseProxy
      trustedPeers: [10.42.0.0/16]
service:
  http:
    enabled: true
    port: 80
    targetPort: 8080
ingress:
  enabled: true
  className: traefik
  host: gateway.example.org
  tlsSecretName: bifroest-public-tls
networkPolicy:
  httpPeers:
    - namespaceSelector:
        matchLabels:
          kubernetes.io/metadata.name: traefik
      podSelector:
        matchLabels:
          app.kubernetes.io/name: traefik
```

Apply this file with the same full release version and the `values.yaml` from your installation (`windows-values.yaml` for Windows). Retain any other values files, such as your monitoring settings:

```sh
helm upgrade bifroest oci://ghcr.io/engity-com/bifroest --version <version> --namespace bifroest -f values.yaml -f ingress-values.yaml --wait --timeout 5m
```

Check the public certificate and a permitted login: with the gateway flow above, open `https://gateway.example.org/#gateway@Gateway` and sign in using the client's SSH key, or use [SSH over HTTPS](../guides/ssh-over-https.md). Also test rejection of access to the backend from unrelated Pods. `tls: null` explicitly disables backend TLS; the ingress-to-Pod traffic is unencrypted. Keep the HTTP Service private and NetworkPolicy enforced.

For a subpath, also set `ingress.path` and `configuration.http.upstream.defaultPrefix` to the same path, for example `/bifroest`. Configure prefix stripping and `X-Forwarded-Prefix` in your controller's middleware and reference it through `ingress.annotations`; the Ingress resource alone does not configure these behaviors. Update OIDC [callback URLs](../reference/authorization/oidc/authorization-code.md#property-pathPrefix) to include the public path. Before adding replicas, plan [routing across SSH and HTTPS](../reference/connection/http/index.md#load-balancers-and-instance-routing).

## Direct ACME { #direct-acme }

Use this alternative to HTTP Ingress when Bifröst terminates TLS itself. Point your DNS name at a TCP LoadBalancer that forwards public port 443 to the Pod's port 8443, including before readiness. Keep one replica and persistent ACME storage.

Add these values to your existing access-flow configuration:

```yaml {title="acme-values.yaml"}
replicaCount: 1
configuration:
  tls:
    public:
      acme:
        acceptTerms: true
        email: operator@example.org
  http:
    enabled: true
    addresses: [":8443"]
    domains: [bifroest.example.org]
    tls: public
service:
  http:
    enabled: true
    type: LoadBalancer
    port: 443
    targetPort: 8443
    publishNotReadyAddresses: true
networkPolicy:
  httpPeers:
    - ipBlock: {cidr: 0.0.0.0/0}
    - ipBlock: {cidr: "::/0"}
```

Review the CA's terms before accepting them. Install with your existing values plus `-f acme-values.yaml`. The HTTP Service forwards TCP 443 for both HTTPS and ACME validation. Monitoring stays on its private probe port.

Check `kubectl get endpointslices,pods` and the startup logs: the CA must reach the challenge entrance while the Pod is unready; application handshakes remain blocked until certificates are ready. Test this behavior with your actual LoadBalancer/controller. `publishNotReadyAddresses` alone does not guarantee every cloud LB's health-check behavior. A conventional HTTP Ingress is not a TLS-ALPN proxy; use external certificate Secrets if your routing cannot support this bootstrap.

The default startup-probe budget allows about five minutes; increase it deliberately if certificate preparation needs longer. ACME needs outbound DNS/HTTPS, not DNS API credentials or additional Kubernetes permissions. Set `configuration.http.enabled: acmeTlsAlpnOnly` to serve only validation, without HTTP application endpoints. Keep `service.http.enabled: true`; the Kubernetes Service exposes the same TCP port in either mode.

For multiple Pods, mount externally renewed certificate Secrets as read-only directories without `subPath` and select file-based [TLS](../reference/transports/tls/index.md). On Linux, use `defaultMode: 0440` with UID/GID `10001`; no extra capabilities are needed. On Windows, use Windows paths and ACLs that allow `ContainerUser` to read the certificates; POSIX modes do not secure these files.

## Shared LoadBalancer for SSH and HTTPS {#shared-load-balancer}

Set `service.sharedLoadBalancer.enabled: true` to replace the separate SSH and HTTP Services with one TCP `LoadBalancer`. Keep both `service.ssh.enabled` and `service.http.enabled` set to `true`. Each port keeps its own `port` and `targetPort` (defaults: `22 → 2222` and `443 → 8443`). Bifröst must terminate TLS itself; do not enable HTTP Ingress or use a `reverseProxy` backend.

For example, layer these values after the [direct ACME values](#direct-acme):

```yaml {title="shared-load-balancer-values.yaml"}
service:
  ssh:
    enabled: true
  http:
    enabled: true
    type: ClusterIP
    publishNotReadyAddresses: false
  sharedLoadBalancer:
    enabled: true
    name: bifroest-public
    annotations: {} # Add annotations supported by your LoadBalancer controller here.
    publishNotReadyAddresses: true
```

An empty `name` uses `<fullname>-public`. Move `annotations`, `sessionAffinity`, `loadBalancerSourceRanges`, and `publishNotReadyAddresses` to the shared block and reset the separate Service settings, including `type`, to their defaults. These settings apply to **both** ports; the chart rejects leftover per-Service settings rather than discarding them. `networkPolicy.sshPeers` and `networkPolicy.httpPeers` still control access separately, and monitoring remains private. If you use an external configuration Secret or ConfigMap, ensure it enables both listeners and terminates TLS in Bifröst; Helm does not read it.

For ACME, keep public port `443` and `service.sharedLoadBalancer.publishNotReadyAddresses: true`. Check that your controller makes TCP `443` reachable before Pod readiness. Verify support for multiple TCP ports on one Service. When switching an existing release to the shared Service, plan for replacement of the separate Services and a possible LoadBalancer IP or DNS change.

## Gateway Pod logs {#gateway-pod-logs}

Select `logging.format: text` or `json` for the diagnostic output read by `kubectl logs`. Set the minimum level with `logging.level`: `TRACE`, `DEBUG`, `INFO`, `WARN`, `ERROR` or `FATAL`. For text logs, set `logging.color` to `"on"` or `"off"`. JSON output is always colorless; it accepts `"off"` but rejects `"on"`.

```yaml
logging:
  level: INFO
  format: json
  color: "off"
```

Omit any setting or use `""` to leave the corresponding Bifröst default unchanged (`INFO`, `text` and automatic color detection). These settings change the gateway container arguments, so changing them on upgrade rolls out the Pod. They do not change audit events or session recordings. Errors reported before logging initializes, such as a missing configuration file, can still appear as text.

## Deployment settings {#deployment-settings}

Use `helm show values oci://ghcr.io/engity-com/bifroest --version <version>` for all settings. Common choices are:

| Helm value | Default | When to change it |
| --- | --- | --- |
| `os` | `linux` | Select `windows` for Windows workers, paths and security defaults; use separate releases for different operating systems |
| `replicaCount` | `1` | After planning [instance routing and separate state](operations.md#helm-releases-and-persistent-state) |
| `watch` | `preserve` | Select [live-reload behavior](operations.md#reload-configuration-without-restarting): `off`, `preserve`, `reconnect` or `reuse`; `false`, `no` and `0` mean `off` |
| `persistence.enabled` | `true` | Set to `false` to disable the chart-managed PVC |
| `persistence.volumeSource` | `{}` | When `persistence.enabled` is `false`, leave empty for [Pod-local data](#ephemeral-gateway-data) or select an [external PVC or host directory](#external-gateway-data) |
| `persistence.size` | `10Gi` per Pod | Choose the initial capacity for sessions and configured evidence repositories; [resize storage separately](operations.md#update-configuration-or-upgrade) |
| `persistence.storageClass` | `""` (cluster default) | Select your provisioner; `"-"` requests no StorageClass |
| `persistence.accessModes` | `[ReadWriteOnce]` | Use `ReadWriteOncePod` if supported by your storage |
| `image.tag` | `""` (chart's application version) | Select an [edition tag](docker.md#pull-this-release) from the same release |
| `image.digest` | `""` | Pin the image by digest; takes precedence over `image.tag` |
| `nodeSelector` | OS-specific | Add node-pool labels; for a custom Windows image, select a compatible architecture and Windows build |
| `podSecurityContext`, `securityContext` | OS-specific | Override the generated defaults; Linux-only security fields are rejected for Windows |
| `service.ssh.type` | `ClusterIP` | Expose native SSH through your cluster's chosen service type |
| `service.http.enabled` | `false` | Publish the TCP port for HTTP or ACME-only validation |
| `service.sharedLoadBalancer.enabled` | `false` | Replace both Services with a [shared TCP LoadBalancer](#shared-load-balancer) |
| `networkPolicy.sshPeers` | All IPv4/IPv6 sources | Restrict which sources can reach the SSH port |
| `networkPolicy.httpPeers`, `networkPolicy.monitoringPeers` | `[]` (deny) | Explicitly admit the ingress controller or Prometheus |
| `resources` | `{}` | Set CPU/memory requests and limits for your workload |

Linux Pods run as UID/GID `10001`, with `RuntimeDefault` seccomp, no added capabilities and no privilege escalation. Windows Pods use `runAsNonRoot: true` and `ContainerUser`, without Linux-only security fields; HostProcess Pods are not supported. Mounted credentials must be readable by the selected identity, and the data volume must support its writes. Review any flow that needs additional privileges rather than granting them to every deployment.

## Next steps {#next-steps}

* [HTTP ingress](#http-ingress) enables browser access and SSH over HTTPS through an existing controller.
* [Prometheus with Helm](../guides/monitoring.md#scrape-the-helm-deployment) adds Pod discovery without exposing monitoring publicly.
* [Helm releases and persistent state](operations.md#helm-releases-and-persistent-state) covers upgrades, replicas and removal.
* The [Kubernetes session environment](../reference/environment/kubernetes.md) is a separate choice that requires its own credentials and permissions; installing this chart does not enable it.
