---
description: How to access context information about a local user within Bifröst.
title: Local User
heading_title: Context Local User
heading_id: context-local-user
linkTitle: Local User
---

Represents a local account on Linux, macOS or Windows. [Local authorization](../authorization/local.md) supports existing local accounts on all three platforms, including local SAM accounts on Windows. A local account candidate is also available in the [Local Environment context](local-environment.md).

## Properties {#properties}

{{% property name="name" typeJSON="{\"title\":\"string\"}" %}}

(User)name of the user.

{{% property name="displayName" typeJSON="{\"title\":\"string\"}" %}}

The display name of the user: GECOS on Linux, the Directory Services real name on macOS, or the local SAM full name on Windows.

{{% property name="uid" typeJSON="{\"title\":\"UID\",\"ref\":\"../data-type.md#uid\"}" %}}

The local account's [UID](../data-type.md#uid).

{{% property name="gid" typeJSON="{\"title\":\"GID\",\"ref\":\"../data-type.md#gid\"}" %}}

**Unix only.** Shortcut for [`group.gid`](#property-group).

{{% property name="group" typeJSON="{\"title\":\"Local Group\",\"ref\":\"local-group.md\"}" %}}

**Unix only.** The primary group of the user.

{{% property name="groups" typeJSON="{\"title\":\"Array\",\"args\":[{\"title\":\"Local Group\",\"ref\":\"local-group.md\"}]}" %}}

The user's supplementary groups on Linux and macOS. On Windows, these are direct local alias memberships; there is no primary group.

{{% property name="gids" typeJSON="{\"title\":\"Array\",\"args\":[{\"title\":\"GID\",\"ref\":\"../data-type.md#gid\"}]}" %}}

Shortcut for [`groups.*.gid`](#property-groups): numeric IDs on Unix, local group SIDs on Windows.

{{% property name="managed" typeJSON="{\"title\":\"bool or null\"}" %}}

`true` or `false` when the current flow has a [Local Environment](local-environment.md), including `.authorization.user` in that flow. Otherwise `null`.

{{% property name="shell" typeJSON="{\"title\":\"string\"}" %}}

Unix: the account's configured [shell](https://en.wikipedia.org/wiki/Shell_(computing)). Windows: `COMSPEC`, falling back to `cmd.exe`.

{{% property name="homeDir" typeJSON="{\"title\":\"string\"}" %}}

Unix: the account home directory. Windows: its actual profile directory; reading this field loads the profile if it does not yet exist and requires Bifröst to run as LocalSystem.
