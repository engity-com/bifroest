---
description: Practical guides for configuration testing, SSH gateways, OIDC and SAML
  login, browser access, remote administration and verifiable audit and Recording
  evidence.
title: Guides
heading_title: Guides
heading_id: guides
linkTitle: Guides
---

Choose the task you want to accomplish:

* [SSH gateway to an OpenSSH server](ssh-gateway.md): authenticate at Bifröst, then connect to a private SSH target.
* [SSH over HTTPS with OpenSSH and curl](ssh-over-https.md): connect through HTTPS or WSS without a separate tunnel client.
* [OIDC login](oidc/index.md): sign in through your IdP and open a container session via SSH or the WebUI.
    * [SSH SSO with Keycloak and OIDC](oidc/keycloak-oidc-ssh.md): start Keycloak locally from configuration files and restrict access to a realm group.
    * [SSH SSO with Microsoft Entra ID and OIDC](oidc/entra-id-oidc-ssh.md): configure a confidential web app and restrict access to an app role.
* [SAML login](saml/index.md): sign in through your IdP and open a group-restricted container session via SSH or the WebUI.
    * [SSH SSO with Google Workspace and SAML](saml/google-saml-ssh.md): try a local HTTPS setup with a custom SAML app.
    * [SSH SSO with Microsoft Entra ID and SAML](saml/entra-id-saml-ssh.md): configure a custom SAML app with the same app-role access rule.
* [Test a configuration](testing.md): write Lua expectations for offline flow selection and target mapping, then run them locally or in [GitHub Actions](../setup/github-actions.md#configuration-tests).
* [Browser access](browser-access.md): enable HTTPS and open a browser shell as an existing local account.
* [Manage a Bifröst host remotely](management.md): configure workload and administration flows, then inspect live state from a workstation.
* [Export server public keys remotely](keys.md): retrieve configured public SSH identities, certificate authorities and active host keys through management access.
* [Record, find and replay a session](recording.md): capture terminal output, find the sealed original and verify, play or export it.
* [Verify encrypted evidence on a workstation](evidence.md): configure encrypted audit and Recording data, pin producer trust and keep decryption local.
* [Monitor a Bifröst instance](monitoring.md): scrape Prometheus metrics and configure Kubernetes startup, readiness and liveness probes.

For guides that start a service, choose a [host, Docker or Kubernetes installation](../setup/index.md) first. Offline configuration tests need only the binary; the [GitHub Action](../setup/github-actions.md) can install it in your workflow.

Use documentation from the **same release** as your installation. Each guide states its deployment prerequisites. Supply your own identities and permissions for service examples, and synthetic facts for offline tests. Use the [configuration reference](../reference/configuration.md) to adapt the examples to your needs.

Not sure which setup fits? See [Choosing Bifröst](../choosing-bifroest.md) and [Security and trust](../security.md).
