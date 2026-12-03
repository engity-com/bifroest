# Bifröst Helm chart

Run Bifröst in an existing Kubernetes cluster. The [installation guide](https://bifroest.engity.org/setup/kubernetes/) walks through credentials, configuration, installation and a first SSH login.

Requires Kubernetes 1.32 or newer with Linux or compatible Windows nodes, OS-compatible persistent volumes, enforced NetworkPolicy and Helm 4.3.2. Helm 3 is not supported.

## Install

Prepare `values.yaml` with your access flow using the guide. The default flow denies every login. Replace `<version>` with the full release version without its leading `v`:

```shell
helm upgrade --install bifroest oci://ghcr.io/engity-com/bifroest --version <version> --namespace bifroest --create-namespace -f values.yaml --wait --timeout 5m
```

The default image matches the chart's application version. SSH uses a private ClusterIP Service; HTTP ingress is disabled. Each Pod has its own persistent volume, retained on scale-down and uninstall.

Configuration watching defaults to `watch: preserve`: supported changes reload without configuration-checksum rollouts. The modes match `--watch`: `off`, `preserve`, `reconnect`, `reuse`. `false`, `no` and `0` mean `off`; `true` means `preserve`. Unsupported changes still require a deliberate rollout. See the [live-reload contract and acceptance checks](https://bifroest.engity.org/setup/operations/#reload-configuration-without-restarting).

## Linux and Windows workers

Set `os: linux` (default) or `os: windows`. Each release targets one OS. This selects `spec.os.name`, a matching node selector, mount paths and security defaults:

| Setting | Linux | Windows |
| --- | --- | --- |
| Configuration directory | `/etc/engity/bifroest` | `C:\bifroest\config` |
| Persistent data | `/var/lib/engity/bifroest` | `C:\ProgramData\Engity\Bifroest` |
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
* [TLS and rotating certificate Secrets](https://bifroest.engity.org/reference/transports/tls/)
* [Prometheus Pod scraping](https://bifroest.engity.org/guides/monitoring/#scrape-the-helm-deployment)
* [Upgrades, replicas and retained state](https://bifroest.engity.org/setup/operations/#helm-releases-and-persistent-state)

The chart does not install an ingress controller, certificate manager or permissions for Kubernetes session Pods. These are separate operator choices.
