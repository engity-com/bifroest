---
description: How to access context information about a user that wants to authorize
  with Bifröst.
title: Authorization Request
heading_title: Context Authorization Request
heading_id: context-authorization-request
linkTitle: Authorization Request
---

Represents a request for authorization of a remote user/connection.

There are more specialized variants of the authorization request available, based on their actual usage:

* [Public Key](#public-key)
* [Password](#password)
* [Interactive](#interactive)

## Properties {#properties}

{{% property name="connection" typeJSON="{\"title\":\"Connection\",\"ref\":\"connection.md\"}" %}}

The incoming connection.

{{% property name="remote" typeJSON="{\"title\":\"Remote\",\"ref\":\"remote.md\"}" %}}

The requesting peer and original username.

{{% property name="authentication" typeJSON="{\"title\":\"Authentication\",\"ref\":\"authentication.md\"}" %}}

The current authentication candidate; anonymous before a candidate is resolved.

## Public Key {#public-key}

Is used at the attempt to use the authentication method `publickey` where the user's client presents one of the user's [SSH Public Keys](../data-type.md#ssh-public-key).

### Properties {#properties_1}

All inherited of [Context Authorization Request](#properties) plus:

{{% property name="publicKey" typeJSON="{\"title\":\"SSH Public Key\",\"ref\":\"../data-type.md#ssh-public-key\"}" idPrefix="publicKey-" heading="4" %}}

The provided [SSH Public Key](../data-type.md#ssh-public-key) of the requesting remote user.

## Password {#password}

Is used at the attempt to use the authentication method `password` where the user's client presents the password the user either handed over directly to the SSH client software via command line, stdin or when the client asks for it.

### Properties {#properties_2}

All inherited of [Context Authorization Request](#properties) plus:

{{% property name="password" typeJSON="{\"title\":\"string\"}" idPrefix="password-" heading="4" %}}

The provided password.

## Interactive {#interactive}

Is used at the attempt to use the authentication method `keyboard-interactive` where the user's client give the control to the server to interactively request more information from the user. Usually, this is another way to request either the password or multi-factor-information.

### Properties {#properties_3}

All inherited of [Context Authorization Request](#properties), but no other.
