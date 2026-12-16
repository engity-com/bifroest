# Bifröst Helm chart

Run Bifröst in an existing Kubernetes cluster. The [installation guide](https://bifroest.engity.org/setup/kubernetes/) walks through credentials, configuration, installation and a first SSH login.

Requires Kubernetes 1.32 or newer with Linux or compatible Windows nodes, enforced NetworkPolicy and Helm 4.3.2. Helm 3 is not supported. The default storage mode requires OS-compatible persistent volumes.

## Install

Prepare `values.yaml` with your access flow using the guide. The default flow denies every login. Replace `<version>` with the full release version without its leading `v`:

```shell
helm upgrade --install bifroest oci://ghcr.io/engity-com/bifroest --version <version> --namespace bifroest --create-namespace -f values.yaml --wait --timeout 5m
```

The default image matches the chart's application version. SSH uses a private ClusterIP Service; HTTP ingress is disabled. By default, each Pod has its own persistent volume, retained on scale-down and uninstall. Set `persistence.enabled: false` for [disposable Pod-local data](https://bifroest.engity.org/setup/kubernetes/#ephemeral-gateway-data) or to mount an [existing PVC or host directory](https://bifroest.engity.org/setup/kubernetes/#external-gateway-data).

Configuration watching defaults to `watch: preserve`: supported changes reload without configuration-checksum rollouts. The modes match `--watch`: `off`, `preserve`, `reconnect`, `reuse`. `false`, `no` and `0` mean `off`; `true` means `preserve`. Unsupported changes still require a deliberate rollout. See the [live-reload contract and acceptance checks](https://bifroest.engity.org/setup/operations/#reload-configuration-without-restarting).

## Use as a dependency

Put Bifröst values under the dependency name or alias in the parent chart (for example, `gateway.serviceAccount`). The chart accepts Helm's shared `global` object without using it. Other unknown Bifröst values still fail schema validation.

## Gateway ServiceAccount

By default, the gateway Pod does not specify a ServiceAccount name and does not mount a Kubernetes API token. For a Kubernetes flow using `environment.config: incluster`, select an existing ServiceAccount in the release namespace and enable Kubernetes to mount its rotating Pod token:

```yaml
serviceAccount:
  name: bifroest-gateway
  automountServiceAccountToken: true
```

This configures the gateway Pod, not the session Pods created by a flow. Provision the ServiceAccount and the necessary RBAC separately; the chart does not create ServiceAccounts, RBAC bindings or token Secrets.

## Linux and Windows workers

Set `os: linux` (default) or `os: windows`. Each release targets one OS. This selects `spec.os.name`, a matching node selector, mount paths and security defaults:

| Setting | Linux | Windows |
| --- | --- | --- |
| Configuration directory | `/etc/engity/bifroest` | `C:\bifroest\config` |
| Data (persistent by default) | `/var/lib/engity/bifroest` | `C:\ProgramData\Engity\Bifroest` |
| Temporary storage | `/tmp` | `C:\bifroest\tmp`, also used for `TEMP` and `TMP` |
| Identity | UID/GID `10001`, `runAsNonRoot` | `ContainerUser`, `runAsNonRoot`, not HostProcess |
| Hardening | RuntimeDefault seccomp, read-only root, no capabilities or privilege escalation | No Linux-only security fields; read-only configuration mount |

`podSecurityContext` and `securityContext` override the generated defaults. Windows rejects Linux-only settings rather than silently dropping them.

The published Windows image uses Nano Server LTSC 2022. Windows scheduling defaults to `amd64` and build `10.0.20348`; `nodeSelector` can select another compatible architecture/build for a custom image. Extended is Linux-only. Ensure your CSI driver and CNI support Windows, and that `ContainerUser` can write the data volume and read mounted Secrets. POSIX modes do not replace Windows ACLs; protect node-local Secret data with ACLs and volume encryption.

Object configurations inherit OS-specific persistent host-key/session paths. Complete YAML strings and external Secrets/ConfigMaps remain unchanged and must contain matching paths. See the [Windows gateway example and acceptance checks](https://bifroest.engity.org/setup/kubernetes/#windows-workers). Do not switch an existing release between operating systems in place; use a separate release and plan state migration.

## Configuration and operation

* [Configuration sources and deployment settings](https://bifroest.engity.org/setup/kubernetes/#configuration-sources)
* [HTTP ingress with an existing controller](https://bifroest.engity.org/setup/kubernetes/#http-ingress)
* [Direct TLS-ALPN-01 ACME through the HTTP Service](https://bifroest.engity.org/setup/kubernetes/#direct-acme)
* [Shared TCP LoadBalancer for SSH and HTTPS](https://bifroest.engity.org/setup/kubernetes/#shared-load-balancer)
* [Gateway Pod log level, format and colors](https://bifroest.engity.org/setup/kubernetes/#gateway-pod-logs)
* [TLS and rotating certificate Secrets](https://bifroest.engity.org/reference/transports/tls/)
* [Prometheus Pod scraping](https://bifroest.engity.org/guides/monitoring/#scrape-the-helm-deployment)
* [Upgrades, replicas and retained state](https://bifroest.engity.org/setup/operations/#helm-releases-and-persistent-state)

The chart does not install an ingress controller, certificate manager or permissions for Kubernetes session Pods. These are separate operator choices.
