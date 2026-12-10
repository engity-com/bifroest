---
toc_depth: 2
description: Use Bifröst for time-bound off-boarding, OIDC login, remembered access,
  SSH over HTTPS, private targets, isolated sessions and browser access.
title: Use cases
heading_title: Use cases
heading_id: use-cases
linkTitle: Use cases
---

Bifröst can combine authorization with different session environments through direct SSH, SSH over HTTPS/WSS or browser access. Optional RememberMe reduces repeated login prompts. The following examples address specific access problems; their security properties depend on the identity provider, session settings, target permissions and deployment.

1. [Meet a defined off-boarding deadline](#offboard)
2. [On-board users with an identity provider](#onboard)
3. [Reconnect without repeating the full login](#remembered-access)
4. [Bastion Host / Jump Host](#bastion)
5. [Access Kubernetes clusters without publicly exposing their APIs](#kubernetes-firewall)
6. [Isolated Demo/Training environments](#demos)
7. [Different rules for different user groups per host](#multi-environment)
8. [Migrating from sshd](#drop-in-replacement)
9. [Open a shell without installing an SSH client](#browser-access)
10. [Use SSH where only HTTPS is reachable](#ssh-over-https)

> [!TIP]
>
> [Session recording](guides/recording.md) can preserve signed terminal output, but not raw keyboard input or SFTP/forwarding payloads. An [SSH gateway](guides/ssh-gateway.md) can connect to a target server with a separate authentication step; it does not transparently forward arbitrary SSH requests.
>

## Meet a defined off-boarding deadline { #offboard}

Customer contracts or certification requirements can set an off-boarding deadline, for example **15 or 60 minutes**. A requirement to *be able to disable remote access* is different from proving that a departing person *can no longer access any resource* within that time after the off-boarding decision. Define which requirement applies and when its clock starts. Bifröst was created in part for this problem: OIDC can centralize new access decisions instead of changing keys on every host.

### Put the control in place {#put-the-control-in-place}

1. Use [OIDC Device Authorization](reference/authorization/oidc/device-authorization.md) so that your IdP can reject new logins after access is withdrawn. By default Bifröst requires a refresh token and checks it while the session is active, including sessions reused with a remembered SSH key. A permanently rejected refresh grant closes the associated Bifröst SSH connections and disposes the session. Check whether disabling a user actually invalidates their refresh grant at your IdP, and when the next verification will run.
2. Set **both** [`ssh.maxTimeout`](reference/connection/ssh.md#property-maxTimeout) and [`session.maxTimeout`](reference/session/fs.md#property-maxTimeout) to fit your deadline. Both default to unlimited. For OIDC, also review [`refreshToken.maxUnverifiedFor`](reference/authorization/oidc/device-authorization.md#refresh-token-property-maxUnverifiedFor): it defaults to 30 minutes before disposal during an IdP outage. The `5m` values below illustrate a short time budget; neither idle timeout nor SSH certificate expiry alone ends every active connection.
3. If the requirement is actual off-boarding, measure from the recorded decision to the last possible access: test new logins **and existing** shells, SFTP, forwards and downstream access. An IdP change is not necessarily reflected in an existing refresh grant or independent processes on a target. If the deadline cannot be met, add an explicit termination step and test it.

```yaml
ssh:
  maxTimeout: 5m
session:
  maxTimeout: 5m
```

These are **example values**, not a claim that adding this snippet guarantees the deadline. Account and process cleanup depends on the selected [environment](reference/environment/index.md). Validate the complete path, including other login methods and targets, against your organization's actual control. See the [OIDC guide](guides/oidc/index.md) for a first login.

If your requirement is only the capability to disable remote access within a deadline, measure that operation separately; it is not proof that every session or credential of a departing person has been revoked.

## On-board users via an identity provider { #onboard}

This is the counterpart to [off-boarding users](#offboard), but the IdP, environment and target permissions must all allow the new access.

### Problem {#problem}

1. Assume you're part of an organization.
2. Assume this organization has more than _just_ 10 people who might be able to access SSH resources.
3. Assume you need to on-board an employee immediately.
4. Assume you have to ensure that this employee can access all services with no delay.

In case of SSH servers, this often results in going through all servers and either:

* Share the server shared-user passwords,
* Add user's public key to a shared user,
* Add a dedicated user (with password or authorized key),
* or changing the [Ansible](https://www.ansible.com/) or [Puppet](https://www.puppet.com/) configuration and apply it at every machine.

How can this be done quickly AND NOT in days or weeks?<br>
Often admins have to ask themselves: "Did I really give them access everywhere?"

### Solution {#solution}

Use [OIDC authorization](reference/authorization/oidc/index.md) with a configured [IdP](https://openid.net/developers/how-connect-works/) to authenticate the user. A Docker or Kubernetes session does not require a matching local host account; a [local environment](reference/environment/local.md) needs an existing account or explicit provisioning settings.

Check the permissions of the selected environment and any downstream services separately.

Resource creation depends on the [environment](reference/environment/index.md) and its configuration; it is not a universal default.

## Reconnect without repeating the full login { #remembered-access}

### Problem {#problem_1}

Users open several SSH connections or return to a browser workspace during the workday. Repeating password/MFA or IdP authentication for every new connection interrupts routine work.

### Solution {#solution_1}

Enable [RememberMe](reference/data-type.md#rememberme) on a supported authorization. After a successful first login, users can remember their SSH key or choose **Remember this browser**. Later connections can use that saved access without repeating the original authentication.

Current access checks, revocation and [session limits](reference/session/fs.md) still apply. A compatible session and its workspace may be reused, but a new connection does not restore the previous shell. Keep the [off-boarding controls](#offboard) appropriate to your deployment.

RememberMe skips repeated password/MFA authentication. Leave it disabled when your policy requires those checks on every connection.

## Bastion Host / Jump Host { #bastion}

### Problem {#problem_2}

1. Assume you have to manage resources.
2. These resources are not directly accessible to you. They are protected within other networks to which you have no direct access, for example a service inside an [AWS private VPC](https://docs.aws.amazon.com/vpc/latest/userguide/what-is-amazon-vpc.html).
3. You have to manage that service.

The following cases are usually used:

* You need to start a VPN connection with a VPN server to get a direct connection to this network. Either you have to deal with quirky VPN desktop client software or the SSO isn't working (which might only make sense for small organizations).
* There is a [bastion host](https://en.wikipedia.org/wiki/Bastion_host) in-place, based on [OpenSSH sshd](https://man.openbsd.org/sshd.8) which will run into [on-boarding](#onboard) and [off-boarding](#offboard) issues.

### Solution {#solution_2}

1. Set up a bastion host, either:
    1. Inside the private network itself (in case of [AWS a dedicated EC2 instance](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/concepts.html) for example of [instance-type `t2.micro`](https://aws.amazon.com/ec2/instance-types/))
    2. or outside the network with a fixed VPN connection to get inside the private network.
2. Configure an appropriate [authorization](reference/authorization/index.md), for example [OpenID Connect](reference/authorization/oidc/index.md), and review session reuse and revocation behavior.
3. For an existing private OpenSSH server, follow the [SSH gateway guide](guides/ssh-gateway.md). For a separate workspace, choose the [Docker environment](reference/environment/docker.md); its isolation depends on privileges, mounts and runtime access.

The incoming client connection can also use [SSH over HTTPS](#ssh-over-https); Bifröst still authenticates separately to a private SSH target.

## Access Kubernetes clusters without publicly exposing their APIs { #kubernetes-firewall}

### Problem {#problem_3}

1. Assume you have one or more Kubernetes clusters.
2. There kubernetes clusters should be accessed by your developers and/or support agents to do development and debugging work.
3. The people who should access this can be located inside the office (with protected networks) but also in untrusted environments like working from home.

Usually, you either make the Kubernetes cluster's API directly accessible over the internet and secure them with (hopefully) secure secrets or shield them behind firewalls. In these cases every person who wants to access the cluster API then has to use a VPN software to access the cluster's API which also introduce other issues in usability, costs and complexity.

### Solution {#solution_3}

1. Place Bifröst inside the protected network and expose its client endpoint through [direct SSH](reference/connection/ssh.md) or [SSH over HTTPS](#ssh-over-https), keeping the Kubernetes API private.
2. Protect the access with every mechanism you like [OpenID Connect](reference/authorization/oidc/index.md).
3. Pick an OCI/Docker image which holds [kubectl](https://kubernetes.io/docs/reference/kubectl/).
4. Configure the [kubernetes environment](reference/environment/kubernetes.md) with a [kubeconfig](reference/environment/kubernetes.md#property-config) which is able to access the Kubernetes cluster inside your network.

As a result your people can use a standard SSH client with [OpenID Connect](reference/authorization/oidc/index.md) (including a browser verification step) to access a kubectl instance without exposing the cluster API directly to the public internet. The kubeconfig and Pod permissions still determine what they can do.

As a plus, the users accessing this instance have easier access to the resources like databases and rest APIs inside Kubernetes, because they can directly use the cluster internal domain names, instance `kubectl port-forward`.

## Isolated Demo/Training environments { #demos }

### Problem {#problem_4}

1. Assume you want to show how your software can be used (demonstration) or you want to create training sessions for users.
2. You need an environment where your users can easily have command interaction with.
3. Each user needs a dedicated and isolated environment.
4. You want to provide your own set of tools within these environments.

### Solution {#solution_4}

1. Choose your favorite [authorization mechanism](reference/authorization/index.md), such as:
    1. [OpenID Connect](reference/authorization/oidc/index.md) to ensure, that only users are already registered at your application are able to connect to your service or even using public social accounts like [GitHub](https://docs.github.com/v3/oauth) or [Google](https://developers.google.com/identity/openid-connect/openid-connect) to freely connect to your service.
    2. Maybe you want to use [fixed passwords](reference/authorization/simple.md).
    3. {{< icon name="material-alert-octagon" >}} Disable any kind of password request, which is only recommended for these kinds of purposes, nothing else. In this case, you can use the [none authorization](reference/authorization/none.md).
2. Create an OCI/Docker image with the applications you want to show.
3. Configure the [kubernetes environment](reference/environment/kubernetes.md) or the [docker environment](reference/environment/docker.md) with [a reference to your own image](reference/environment/docker.md#property-image).

## Different rules for different user groups per host { #multi-environment}

### Problem {#problem_5}

1. Assume you have an SSH server.
2. Different users should be authorized differently.
3. Different users should run in different [environments](reference/environment/index.md) (one in a local environment with permission A, another with permission B, and a third user in a remote environment).

Different rules can also be implemented with other SSH configurations or access platforms; Bifröst expresses the authorization and environment choice through [flows](reference/flow.md).

### Solution {#solution_5}

Use Bifröst with multiple configured [flows](reference/flow.md). Each flow can handle different authorizations and environments.

## Migrating from sshd { #drop-in-replacement}

For local-account SSH access, use the [host configuration]({{< repository-url file="contrib/configurations/on-host.yaml" raw=false >}}) and [installation guide](setup/index.md). Bifröst uses port 22 by default; stop the previous SSH server only if Bifröst will bind the same address and port. To keep that server running, choose a different listen address or port, or use [SSH over HTTPS without a direct SSH listener](#ssh-over-https).

Test your particular `sshd` configuration: Bifröst does not implement every OpenSSH extension or [`authorized_keys` option](reference/data-type.md#authorized-keys), such as `no-touch-required`.

## Open a shell without installing an SSH client { #browser-access}

### Problem {#problem_6}

You need shell access from a machine with a browser but no SSH client.

### Solution {#solution_6}

Follow the [browser access guide](guides/browser-access.md) to enable HTTPS, publish a terminal flow and sign in with an existing local account. Browser access uses the configured authorization and session environment; it does not require an SSH tunnel.

Authenticated SSH and browser connections can reuse a compatible session and its workspace, but they do not share a running terminal. Reloading requires a new sign-in or an explicit [saved-access action](#remembered-access) and opens a new shell. Browser logout does not dispose of the session or its workspace.

## Use SSH where only HTTPS is reachable { #ssh-over-https}

### Problem {#problem_7}

You need SSH commands, SFTP or port forwarding from a workstation with an SSH client, but direct SSH is not reachable. The network permits access to Bifröst over HTTPS.

### Solution {#solution_7}

Follow [SSH over HTTPS with OpenSSH and curl](guides/ssh-over-https.md) to configure the tunnel and your SSH client. Connect with the same SSH credentials and verify Bifröst's SSH host key as usual. SFTP and forwarding remain subject to the selected flow's policies.

No Bifröst-specific tunnel client, direct SSH listener or WebUI login is required. HTTPS/1.1 and WSS are alternatives; choose a suitable curl build and test the transport your network permits.

## More topics {#more-topics}
* [Configuration](reference/configuration.md)
* [Features](index.md#features)
