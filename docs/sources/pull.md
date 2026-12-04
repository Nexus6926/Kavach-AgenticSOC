---
title: Pull sources
description: Configure read-only Elasticsearch, OpenSearch, and Wazuh sources in Agentic SOC 0.2.
---

# Pull sources

This guide applies to **Agentic SOC 0.2** and is for operators connecting Elasticsearch,
OpenSearch, or a Wazuh indexer. Agentic SOC polls each enabled source and feed on its own
cursor and also uses a primary pull source for ad-hoc read-only investigation queries.

## Supported connectors

| Connector | Typical scope | Notes |
| --- | --- | --- |
| Elasticsearch | One or more log or alert index patterns | First-class PIT plus `search_after` path |
| OpenSearch | OpenSearch-compatible patterns | Can fall back to bounded offset paging when PIT is unavailable |
| Wazuh | `wazuh-alerts-*` or a narrower pattern | Connect to the indexer, not the Wazuh dashboard |

Use the [support matrix](support-matrix.md) for exact current limits.

## Least-privilege credential

The source credential should have only read and index-metadata access on the exact
patterns Agentic SOC needs. Never supply an Elastic superuser, `kibana_system`, an
OpenSearch administrator, or a Wazuh administrator.

When the Agentic SOC state backend is Elasticsearch, its application-state management
credential is separate from the source read credential. Do not combine them.

## Configure the source

1. In **Sources**, choose Elasticsearch, OpenSearch, or Wazuh.
2. Enter the cluster/indexer URL and CA verification settings. The CA certificate
   field takes a **path inside the backend container** (mount the file, for example
   `./certs/ca.crt:/certs/ca.crt:ro`, and enter `/certs/ca.crt`), not a path on your
   own machine. The URL's host must be a name the server certificate covers: a
   self-signed Elastic certificate often covers only its container name (such as
   `ecp-elasticsearch`) and `localhost`, so an IP address fails verification with
   "IP address mismatch". Use the covered name, resolved to the server's address
   (Compose `extra_hosts`), or turn off **Verify TLS certificates** only on a
   throwaway lab.
3. Add the narrowest initial pattern or feed.
4. Set source-level field paths when the records are not ECS-shaped.
5. Store the read-only credential through the source secret control. It is sealed
   into the state store and survives a restart when `TLSOC_AUTH_JWT_SECRET` or
   `TLSOC_MFA_OBFUSCATION_KEY` is set; otherwise it is kept in memory only, the form
   says so, and after a restart the key shows as missing.
6. Select **Test connection**.

The draft connection test uses the supplied configuration and secrets only for that
request. It performs a cheap scoped read as the pass/fail gate. Optional cluster
monitoring information may be reported, but cluster-wide monitor permission is not
required for a valid read-only connection.

## Polling and cursors

Each source/feed pair has an independent cursor. The first-class Elasticsearch path
uses a point-in-time view, `search_after`, a stable tie-breaker, and a bounded
late-arrival overlap. When a tick reaches its page bound, the next tick continues the
frontier rather than skipping ahead.

Overlapping feeds use deterministic ownership so a narrower pattern can own a record
without causing the broader feed to stall. Delivery retries and inclusive timestamp
boundaries are deduplicated with stable source-scoped identities.

### Clock skew

A record stamped more than ten minutes in the future (a sender with a wrong clock or
time zone) is held back by the poller: it can never move the cursor ahead of the
present, which would skip every correctly dated record after it. It is processed once
its time arrives, a warning names the time field, and the Logs view marks such a row
as clock ahead. Fix the sender's clock or time zone; Agentic SOC does not rewrite the
stored timestamp.

## Elastic Security alerts

Detection alerts live in the hidden `.internal.alerts-security.alerts-*` indices. A
pattern of `*` does not read hidden indices, so add a dedicated feed for that pattern
with the `alerts` role, and give the API key `read` and `view_index_metadata` on
`.alerts-security.alerts-*` and `.internal.alerts-security.alerts-*`.

An alert keeps its meaning under `kibana.alert.*`. When a mapped field is empty,
Agentic SOC reads:

| Field | From |
| --- | --- |
| Rule identity and name | `kibana.alert.rule.uuid`, `kibana.alert.rule.name` |
| Severity | the `kibana.alert.severity` word (low 25, medium 50, high 75, critical 95), else `kibana.alert.risk_score` |
| Message | `kibana.alert.reason` |
| IP, user, host (threshold rules) | `kibana.alert.threshold_result.terms` for the mapped field |

A mapped field always wins, so ordinary ECS logs read exactly as before. Query-rule
alerts carry the source document's ECS fields (`source.ip`, `host.name`, `user.name`)
at the top level and need no extra mapping.

## Validate

After saving:

- confirm the source reports a successful poll;
- browse recent rows and verify the selected pattern;
- confirm the timestamp, rule, severity, entity, and source ID;
- wait for a second tick and verify the cursor advances; and
- confirm repeated polling attaches new evidence rather than creating a duplicate
  open case for the same active signature.

## Agentic SOC 0.2 boundaries

The OpenSearch-compatible offset fallback is not claimed exactly-once while a live
index refreshes. Late-arrival acceptance is bounded by time, page count, and recent-ID
memory. Monitor catch-up lag and keep the source's retention long enough to replay
outside that overlap.

## Related pages

- [Feeds and field mapping](feeds-mapping.md)
- [Create your first case](../getting-started/first-case.md)
- [State, audit, and cost](../concepts/state-audit-cost.md)

