---
description: Query verified Bifröst audit events with name, flow, time and result-limit
  filters.
title: events
heading_title: bifroest audit events
heading_id: bifroest-audit-events
linkTitle: events
---

Shows the newest matching audit events after verifying the journal's captured signed committed state.

```shell
bifroest audit events default --limit=20
```

## Syntax {#syntax}

{{% cli-syntax command="audit events" arguments="[flags] <name>" %}}

{{% cli-syntax command="audit events" arguments="[flags] <name>" remote=true %}}

## Arguments {#arguments}

### `name` { #argument-name }

`name` is the required configured auditlog name. This command queries repositories; it does not accept an offline `--source` directory. Use [`audit export`](export.md) for a copied journal.

## Flags { #audit-events-flags }

Includes [all general flags](../index.md#general-flags).

{{% flag name="configuration" typeJSON="{\"title\":\"File Path\",\"ref\":\"../../data-type.md#file-path\"}" idPrefix="audit-events-" heading="3" aliases="c" %}}
Local configuration file; defaults to the [platform path](../usage.md#configuration). Unavailable with `@target` or direct SSH.

{{% flag name="format" typeJSON="{\"title\":\"string\"}" idPrefix="audit-events-" heading="3" defaultJSON="\"table\"" %}}
Result format: `table`, `json`, `yaml` or `cbor`.

{{% flag name="name" typeJSON="{\"title\":\"string\"}" idPrefix="audit-events-" heading="3" %}}
Exact event-name filter. See the [event reference](../../auditlog/events.md).

{{% flag name="flow" typeJSON="{\"title\":\"string\"}" idPrefix="audit-events-" heading="3" %}}
Exact flow-name filter; requires `--with-sensitive` because the flow is confidential event data.

{{% flag name="since" typeJSON="{\"title\":\"Timestamp\",\"ref\":\"../../data-type.md\"}" idPrefix="audit-events-" heading="3" %}}
Inclusive start time in RFC 3339 format, for example `2026-01-02T12:00:00Z`.

{{% flag name="until" typeJSON="{\"title\":\"Timestamp\",\"ref\":\"../../data-type.md\"}" idPrefix="audit-events-" heading="3" %}}
Inclusive end time in RFC 3339 format.

{{% flag name="limit" typeJSON="{\"title\":\"uint\"}" idPrefix="audit-events-" heading="3" defaultJSON="100" %}}
Number of newest matches to return. `0` selects all matches, subject to the result limits below. Name, flow and time filters are applied before this selection.

{{% flag name="with-sensitive" typeJSON="{\"title\":\"bool\"}" idPrefix="audit-events-" heading="3" defaultJSON="false" %}}
Include confidential fields. Encrypted journals need a matching local decryption key for this view.

{{% flag name="decryptionIdentityFile" typeJSON="{\"title\":\"File Path\",\"ref\":\"../../data-type.md#file-path\"}" idPrefix="audit-events-" heading="3" %}}
Local private-key file for encrypted private fields; repeatable. Available locally and through `@target`, not direct SSH. Remote keys are only accepted with `--with-sensitive`; `X-AuditPrivateKey` supplies the client default.

{{% flag name="expectedProducerId" typeJSON="{\"title\":\"string\"}" idPrefix="audit-events-" heading="3" %}}
Independently trusted producer ID for sensitive `@target` queries. Requires `--with-sensitive`; alternatively provision `X-ExpectedProducerId` in the SSH configuration. Local queries use the configured signing identity.

## Output {#output}

The default table shows time, event name, domain, outcome and record ID, plus flow when sensitive output is requested. Structured output contains events with their timestamps and origin metadata. Results preserve journal order within the selected newest matches.

Journal verification includes events excluded by the filters. A selection is limited to **250,000 events** and **64 MiB** of event data. Exceeding a limit fails the command; narrow the filters or lower `--limit` in that case. `--limit=0` does not disable these bounds.

## Examples {#examples}

### Query events after enabling an audit log {#query-events-after-enabling-an-audit-log}

1. Configure and use [basic audit logging](../../auditlog/index.md#basic-audit-logs).
2. Query public events from that configured journal:

    ```shell
    bifroest audit events default --limit=20 --format=json
    ```

3. Narrow the query to a recorded event name and time window:

    ```shell
    bifroest audit events default \
      --name=connection.closed \
      --since=2026-01-02T12:00:00Z \
      --until=2026-01-02T13:00:00Z \
      --limit=50
    ```

    Choose times that cover the generated events. For encrypted, sensitive remote queries, follow [the workstation verification guide](../../../guides/evidence.md).

## Availability {#availability}

{{% cli-availability remote=true direct_ssh=true %}}

Public remote queries require `auditlogs.events`. Sensitive queries require `auditlogs.download`; the integrated client downloads and verifies the journal locally. Direct-SSH sensitive queries require both rights. Direct SSH can read clear private fields but cannot use a workstation's decryption key.
