---
title: Bifröst SSH server and gateway
description: Use SSH clients or optional HTTPS browser access with configurable authorization
  and session environments. Verify optional audit and recordings.
heading_title: Engity's Bifröst
heading_id: engitys-bifrost
type: landing
layout: landing
landing: home
cascade:
  type: docs
linkTitle: Welcome
---

{{< home-section id="more-topics" eyebrow="Start here" title="Find your starting point." columns="4" >}}
{{< home-card id="start-usecases" title="Use cases" icon="fa-solid fa-compass" page="/usecases" label="Explore use cases" >}}
Find an access workflow for your infrastructure, from private SSH servers to time-bound off-boarding.
{{< /home-card >}}
{{< home-card id="start-guides" title="Guides" icon="fa-solid fa-route" page="/guides" label="Follow a guide" >}}
Build an SSH gateway, integrate your identity provider or enable optional browser access.
{{< /home-card >}}
{{< home-card id="start-installation" title="Installation" icon="fa-solid fa-rocket" page="/setup" label="Choose your platform" >}}
Install on Windows, Linux or macOS, run [Docker/OCI](setup/docker.md), or deploy with [Helm](setup/kubernetes.md).
{{< /home-card >}}
{{< home-card id="start-reference" title="Reference" icon="fa-solid fa-book" page="/reference" label="Open the reference" >}}
Find [configuration](reference/configuration.md), CLI commands, authorization settings and session environments.
{{< /home-card >}}
{{< /home-section >}}

{{< home-section id="features" eyebrow="What Bifröst does" title="Your identities. Your environments." >}}
{{< home-card id="ssh-access-with-your-identity" title="SSH access with your identity" icon="fa-solid fa-key" page="/reference/authorization" label="Choose an authorization method" >}}
Connect using OpenSSH, PuTTY or another standard SSH client, with credentials configured for your [flow](reference/flow.md). Use an IdP with [OIDC](reference/authorization/oidc/index.md) or [SAML 2.0](reference/authorization/saml.md), [local accounts](reference/authorization/local.md) or [accounts defined in YAML](reference/authorization/simple.md).
{{< /home-card >}}
{{< home-card id="choose-where-sessions-run" title="Choose where sessions run" icon="fa-solid fa-server" page="/reference/environment" label="Explore session environments" >}}
Open a shell on the [host](reference/environment/local.md), in a [Docker container](reference/environment/docker.md) or in a [Kubernetes Pod](reference/environment/kubernetes.md). [Flows](reference/flow.md) combine authorization and session environments; container isolation depends on the permissions you grant.
{{< /home-card >}}
{{< home-card id="ssh-gateway-to-private-servers" title="SSH gateway to private servers" icon="fa-solid fa-network-wired" page="/guides/ssh-gateway" label="Build an SSH gateway" >}}
Connect through Bifröst to an existing SSH server. The gateway verifies the target host key and authenticates to it separately; it does not transparently proxy every SSH request.
{{< /home-card >}}
{{< home-card id="verifiable-audit-and-recording" title="Verifiable audit and recording" icon="fa-solid fa-clipboard-check" page="/guides/recording" label="Inspect and verify recordings" >}}
Optionally sign [audit events](reference/auditlog/index.md) and terminal recordings for later verification in the CLI or browser. Recording captures terminal output, not raw keyboard input or SFTP and forwarding payloads.
{{< /home-card >}}
{{< home-card id="bound-access-over-time" title="Bound access over time" icon="fa-solid fa-clock" page="/usecases" label="Review time-bound off-boarding" >}}
Set maximum [SSH connection](reference/connection/ssh.md#property-maxTimeout) and [session](reference/session/fs.md#property-maxTimeout) lifetimes, and optionally provision or clean up [local accounts](reference/environment/local.md#account-management).

OIDC's default policy checks [refresh grants](reference/authorization/oidc/authorization-code.md#refresh-token), including sessions reused with a [remembered public key](reference/data-type.md#rememberme), and closes Bifröst connections after permanent rejection. [Time-bound off-boarding](usecases.md#offboard) still needs an end-to-end check.
{{< /home-card >}}
{{< /home-section >}}

{{< home-section id="choose-your-task" eyebrow="Practical workflows" title="Go straight to a working guide." >}}
{{< home-card id="workflow-gateway" title="Connect private SSH servers" icon="fa-solid fa-network-wired" page="/guides/ssh-gateway" label="SSH gateway guide" >}}
Reach a private OpenSSH server through Bifröst.
{{< /home-card >}}
{{< home-card id="workflow-oidc" title="Log in with OIDC" icon="fa-solid fa-id-card" page="/guides/oidc" label="OIDC guides" >}}
Use an SSH client with browser verification through your identity provider.
{{< /home-card >}}
{{< home-card id="workflow-saml" title="Log in with SAML" icon="fa-solid fa-address-card" page="/guides/saml" label="SAML guides" >}}
Use your IdP and browser approval for SSH or the WebUI.
{{< /home-card >}}
{{< home-card id="workflow-browser" title="Open a browser terminal" icon="fa-solid fa-window-maximize" page="/guides/browser-access" label="Browser access guide" >}}
Open an optional terminal in the browser with an existing local account.
{{< /home-card >}}
{{< home-card id="workflow-recordings" title="Verify a recording" icon="fa-solid fa-film" page="/guides/recording" label="Recording guide" >}}
Inspect signed terminal output and export a recorded session.
{{< /home-card >}}
{{< home-card id="workflow-testing" title="Test a configuration" icon="fa-solid fa-vial" page="/guides/testing" label="Configuration testing guide" >}}
Test offline before deployment, locally or in [GitHub Actions](setup/github-actions.md#configuration-tests).
{{< /home-card >}}
{{< /home-section >}}

<nav class="td-site-container bifroest-home-more" aria-label="Planning and operations">

[Concept](concept.md) · [Choosing Bifröst](choosing-bifroest.md) · [Security and trust](security.md) · [Operations and availability](setup/operations.md)

</nav>
