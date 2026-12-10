---
title: SSH SSO with Keycloak and OIDC
description: Set up SSH single sign-on with Keycloak and Bifröst using OpenID Connect
  (OIDC). Local Docker/Podman demo with group-based access control.
heading_title: SSH SSO with Keycloak and OIDC
heading_id: ssh-sso-with-keycloak-and-oidc
linkTitle: Keycloak
---

This local example shows how Keycloak and Bifröst work together for SSH login.
Alice's group membership allows access; Bob is denied. A dummy environment
prints a success message and exits.

## What you need {#what-you-need}

* [Docker](https://docs.docker.com/engine/install/) or
  [Docker Desktop](https://www.docker.com/products/docker-desktop/);
  alternatively [Podman](https://podman.io/docs/installation) or
  [Podman Desktop](https://podman-desktop.io/downloads).
* A [Bifröst executable](../../setup/index.md#downloads).
* Free ports `8080`, `8081` and `2222`.

## 1. Prepare the example { #example-files }

Run one of these blocks in your first terminal.

### Bash {#bash}

```bash
mkdir -p bifroest-keycloak-demo/import
cd bifroest-keycloak-demo

curl -fsSL -o configuration.yaml "{{< repository-url file="" raw=true >}}contrib/examples/keycloak/configuration.yaml"
curl -fsSL -o import/company-realm.json "{{< repository-url file="" raw=true >}}contrib/examples/keycloak/import/company-realm.json"
```

### PowerShell {#powershell}

```powershell
mkdir bifroest-keycloak-demo\import
cd bifroest-keycloak-demo

Invoke-WebRequest -OutFile configuration.yaml "{{< repository-url file="" raw=true >}}contrib/examples/keycloak/configuration.yaml"
Invoke-WebRequest -OutFile import/company-realm.json "{{< repository-url file="" raw=true >}}contrib/examples/keycloak/import/company-realm.json"
```

## 2. Start Keycloak { #start-keycloak }

Continue in the same terminal. For Podman, replace `docker` with `podman`
(`:ro,Z` instead of `:ro` on SELinux).

### Bash {#bash_1}

```bash
docker run -it --rm \
  --name bifroest-keycloak-demo \
  --publish 127.0.0.1:8080:8080 \
  --memory 1g \
  --env KC_BOOTSTRAP_ADMIN_USERNAME=admin \
  --env KC_BOOTSTRAP_ADMIN_PASSWORD=local-demo-admin-only \
  --volume "$PWD/import:/opt/keycloak/data/import:ro" \
  quay.io/keycloak/keycloak:26.8.2 \
  start-dev --import-realm \
  --hostname=http://localhost:8080
```

### PowerShell {#powershell_1}

```powershell
docker run -it --rm `
  --name bifroest-keycloak-demo `
  --publish 127.0.0.1:8080:8080 `
  --memory 1g `
  --env KC_BOOTSTRAP_ADMIN_USERNAME=admin `
  --env KC_BOOTSTRAP_ADMIN_PASSWORD=local-demo-admin-only `
  --volume "$PWD/import:/opt/keycloak/data/import:ro" `
  quay.io/keycloak/keycloak:26.8.2 `
  start-dev --import-realm `
  --hostname=http://localhost:8080
```

Wait until Keycloak reports that it has started. Leave this terminal open.

## 3. Start Bifröst { #configuration }

Open a second terminal in `bifroest-keycloak-demo`:

```shell
bifroest serve --configuration configuration.yaml
```

## 4. Log in with { #login }

### SSH { #ssh-login }

Open a third terminal:

```shell
ssh -p 2222 demo@127.0.0.1
```

1. Accept SSH's host-key prompt with `yes`.
2. Open the login URL printed by SSH.
3. Sign in as `alice` with password `alice-demo-only`.
4. Select the two-character code shown in your SSH terminal.

SSH prints **`OIDC login successful.`** and disconnects.

Repeat with `bob` / `bob-demo-only` in a private browser window:
Keycloak accepts the password, but Bifröst denies access because Bob is
not in `/bifroest-ssh`.

### Browser { #browser-login }

1. Open [localhost:8081/#Keycloak](http://localhost:8081/#Keycloak).
2. Choose **OIDC**.
3. Sign in as `alice` with password `alice-demo-only`.

Repeat with `bob` / `bob-demo-only` in a private browser window to test
denied access.

## 5. Stop {#5-stop}

Press **Ctrl+C** in the Bifröst and Keycloak terminals.
Keycloak's container and database are removed automatically;
the downloaded configuration files remain.

## Troubleshooting {#troubleshooting}

| Problem | Check |
| --- | --- |
| Bifröst cannot reach the issuer | Keep Keycloak running with the imported `company` realm. Use `http://localhost:8080/realms/company` exactly, not a container hostname. |
| Keycloak rejects the client or callback | Check client ID `bifroest-ssh`, the matching client secret and callback `http://localhost:8081/login/callback` against the imported realm. |
| Keycloak login succeeds, access denied | Bob is denied intentionally. For Alice, check membership in `/bifroest-ssh` and the `groups` mapper in the ID token. |
| Login times out or does not finish | Start a new login. If popups are blocked, use the displayed login link; keep WebUI login in the original browser profile. |

## Next steps {#next-steps}

* Replace `dummy` with a [workload environment](../../reference/environment/index.md), keeping the group access rule.
* Replace demo credentials and loopback HTTP before deployment. Configure [trusted HTTPS for Bifröst](../../reference/transports/tls/index.md) and HTTPS at Keycloak.
* Review [OIDC refresh checks and access-loss behavior](../../reference/authorization/oidc/authorization-code.md#refresh-token).
