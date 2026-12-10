---
description: Configure separate workload and management flows, connect an administrator's
  workstation and inspect live state.
title: Remote administration
heading_title: Manage a Bifröst host remotely
heading_id: manage-a-bifrost-host-remotely
linkTitle: Remote administration
---

This Linux example adds a dedicated management flow alongside a local-account workload flow. Workload and administration events go to different audit logs. The management connection can inspect metadata without downloading signed evidence.

Start with an installed [Bifröst host](../setup/index.md), a local account allowed to use the workload flow, and a separate SSH key for administrator login. The paths below assume the host configuration uses `/etc/engity/bifroest` and `/var/lib/engity/bifroest`. Other platforms have [different defaults](../reference/cli/usage.md#configuration).

## Examples {#examples}

### Configure remote administration {#configure-remote-administration}

1. Provision the administrator's **public login key** in `/etc/engity/bifroest/management_authorized_keys`. Keep the corresponding private key on the workstation as `~/.ssh/bifroest-management`. Make the server file readable by the Bifröst service user and writable only by the administrator responsible for configuration.

2. Configure two audit logs and two flows:

    ```yaml {title="Bifröst host: /etc/engity/bifroest/configuration.yaml"}
    auditlogs:
      workload:
        identityFile: /etc/engity/bifroest/workload-signing-key
        directory: /var/lib/engity/bifroest/workload-audit
        recording:
          enabled: true
          directory: /var/lib/engity/bifroest/workload-recordings

      administration:
        identityFile: /etc/engity/bifroest/administration-signing-key
        directory: /var/lib/engity/bifroest/administration-audit
        recording:
          directory: /var/lib/engity/bifroest/administration-recordings

    flows:
      - name: administration
        auditlog: administration
        requirement:
          includedRequestingName: ^management$
        authorization:
          type: simple
          rememberMe: allowedAndEnabledByDefault
          entries:
            - name: management
              authorizedKeysFile: /etc/engity/bifroest/management_authorized_keys
        environment:
          type: management

      - name: local
        auditlog: workload
        requirement:
          excludedRequestingName: ^management$
        authorization:
          type: local
          rememberMe: allowedAndEnabledByDefault
        environment:
          type: local
          name: "{{.authorization.user.name}}"
          portForwardingAllowed: false
    ```

    `management` selects only the administration flow. Other requesting names can use local-account authorization. Journal and Recording paths are separate, and each auditlog has its own signing identity. The default strict failure policy applies.

3. Restart Bifröst using the host's service manager. On first start with empty repositories, Bifröst creates the configured signing keys and storage. Retain existing identity and repository files on subsequent starts.

4. Obtain the host's SSH public key through a trusted provisioning channel and install its matching `known_hosts` entry on the workstation. Add a login alias:

    ```sshconfig {title="Administrator workstation: ~/.ssh/config"}
    Host bifroest-admin
        HostName bifroest.example.org
        User management
        IdentityFile ~/.ssh/bifroest-management
        UserKnownHostsFile ~/.ssh/known_hosts
    ```

    Replace the hostname with the actual host. The integrated client requires an already trusted host key; it does not accept an unknown key automatically.

5. Inspect the server from the workstation:

    ```shell {title="Administrator workstation"}
    bifroest @bifroest-admin flow ls
    bifroest @bifroest-admin flow show administration --format=yaml
    bifroest @bifroest-admin audit ls
    bifroest @bifroest-admin audit events administration --limit=20
    ```

    Settings are redacted and original downloads are disabled. The default management permissions also allow session control; use an explicit [`access` object](../reference/environment/management.md#property-access) to restrict operations.

### Find a workload session and its Recording {#find-a-workload-session-and-its-recording}

1. Using a standard SSH client and an allowed host account, open a workload shell:

    ```shell {title="Workload terminal"}
    ssh alice@bifroest.example.org
    ```

    Replace `alice` with the actual requesting username. Leave this shell open for the next step.

2. Inspect that session from the administration workstation:

    ```shell {title="Administrator workstation"}
    bifroest @bifroest-admin session ls --flow=local --user=alice --format=json
    bifroest @bifroest-admin session show SESSION_UUID
    ```

    Replace `SESSION_UUID` with an ID from the listing. The flow filter excludes the administration session itself.

3. In the workload shell, print a marker and exit:

    ```shell {title="Workload terminal"}
    printf 'recording-check\n'
    exit
    ```

4. Find the sealed Recording and inspect its metadata:

    ```shell {title="Administrator workstation"}
    bifroest @bifroest-admin recording ls workload --limit=20
    bifroest @bifroest-admin recording show workload RECORDING_UUID --format=json
    ```

    Use the returned Recording UUID, which is distinct from the session UUID. Listing order is by Recording ID, not start time; use the reported timestamps when choosing a Recording.

5. The same metadata query is available through a standard SSH client:

    ```shell {title="Administrator workstation"}
    ssh management@bifroest.example.org 'recording ls workload --limit=20'
    ```

    Supply the appropriate OpenSSH identity or agent for this separate connection. Direct SSH executes a management command and does not open a host shell.

### Disconnect or dispose of a workload session {#disconnect-or-dispose-of-a-workload-session}

Find the workload session with `session ls`, then choose **one** action:

* Close its current SSH and browser connections but keep the session reusable:

    ```shell
    bifroest @bifroest-admin session disconnect SESSION_UUID
    ```

* Revoke it, disconnect it and run its configured cleanup:

    ```shell
    bifroest @bifroest-admin session dispose SESSION_UUID
    ```

Disposal can remove containers, Pods or managed accounts and home directories, depending on the environment. This example grants `sessions.disconnect` and `sessions.dispose` through the default access object. A command cannot target its own executing management session. See [`disconnect`](../reference/cli/session/disconnect.md) and [`dispose`](../reference/cli/session/dispose.md) for details and failure behavior.

## Browser alternative {#browser-alternative}

Enable HTTPS as in [Browser access](browser-access.md). Publish the administration flow with `discoverAsSlug: Admin` and `requirement.http.includedSlug: '^Admin$'`, keeping its existing requesting-name requirement.

1. Open `https://bifroest.example.org/#Admin`, choose **SSH key** and sign in as `management` with the workstation's login key.
2. Choose **Sessions**, filter for the workload flow and open the desired session.
3. Choose **Disconnect connections** or **End session** and confirm the exact target. These perform the same operations as the CLI commands above.

This example permits public browser event queries and Recording metadata, but not original downloads or playback. For controlled downloads and local decryption, follow [encrypted evidence](evidence.md).

## Next steps {#next-steps}

* [Verify encrypted evidence on a workstation](evidence.md) enables controlled artifact transfer and keeps decryption local.
* [Remote-access reference](../reference/cli/management.md) documents SSH agents, custom settings and permissions.
* [Management environment properties](../reference/environment/management.md) describe the server-side access controls.
