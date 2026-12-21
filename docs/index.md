---
title: Agentic SOC Help Center
description: Version-matched guidance for using, administering, deploying, integrating, and upgrading Agentic SOC.
---

# Agentic SOC Help Center

<p class="tlsoc-page-lede">Use the product, administer the platform, and operate the release that is actually installed.</p>

This is the **product documentation**—also called the **Help Center**—for Agentic SOC.
The first section is the user and analyst guide; administration, deployment,
reference, and release material live in the same searchable portal.

!!! info "Matched to this app"

    **Documentation 0.2** describes **Agentic SOC 0.2.1**. The application bundles this
    Help Center from the same accepted source and serves it on the application
    origin under `/docs/0.2/`. Use it as the authority for the behavior and controls
    available in the running build. The channel badge identifies whether that build
    is a Testing candidate or a supported Stable release.

## Use the product

Most readers should begin here.

| Goal | Read this |
| --- | --- |
| Understand the console and start a shift | [User and analyst overview](analyst/overview.md) |
| Trace one alert through triage | [Work your first case](getting-started/first-case.md) |
| Work the split-pane queue or select cases in bulk | [Case Manager](analyst/case-manager.md) |
| Understand a case assessment and decision | [Investigation](analyst/investigation.md) |
| See how a risk score, decision, SLA or dashboard figure was calculated | [Explainable numbers](analyst/explainable-numbers.md) |
| Ask a read-only question, resume a saved conversation, or build a report from answers | [Workspace Chat](analyst/chat.md) |
| Find source evidence | [Logs and search](analyst/logs-search.md) |
| Coordinate analyst work | [Collaboration](analyst/collaboration.md) |
| Write, review or publish a response runbook | [Runbooks](intelligence/runbooks.md) |
| Review what waits for a person's approval | [Approvals](automation/approvals.md) |
| Read posture and performance | [Analytics](analyst/analytics.md) |
| Monitor long-running work, cancellation, and downloads | [Background jobs](operations/background-jobs.md) |
| See what changed in each release, with screenshots | [What's new](releases/whats-new.md) |

If this is your first session, [choose a getting-started path](getting-started/index.md).
The deterministic Demo Mode is the shortest way to explore the workflow without
external infrastructure or model cost.

## Find the right guide

The Help Center is one portal with five stable entry points:

| Section | Use it for |
| --- | --- |
| **Use the product** | Daily analyst work, cases, investigations, collaboration, automation, and intelligence |
| **Administer** | Sources, settings, identities, permissions, models, notifications, and organization policy |
| **Deploy and operate** | Installation, runtime configuration, hardening, health, backup, upgrades, and troubleshooting |
| **Reference** | Architecture, terminology, API and configuration contracts, permissions, compatibility, and extension development |
| **Releases and versions** | Installed-versus-Stable guidance, release notes, channel rules, limitations, and upgrade planning |

## What Agentic SOC does

Agentic SOC is a vendor-neutral, self-hosted security operations console. It pulls or
receives security records from supported sources, normalizes each record to
**OCSF 1.4.0**, correlates related activity, computes deterministic risk, and
creates human-reviewable cases.

When a case merits model investigation, Agentic SOC sends compact, explicitly fenced
evidence through a single model gateway. The model supplies a verdict and
confidence; deterministic operator policy alone decides whether the case closes,
escalates, or requires a human.

```mermaid
flowchart LR
  S["SIEM / EDR / queue / object store"] --> C["Connector"]
  C --> O["OCSF normalization"]
  O --> R["Rules, correlation, risk"]
  R --> I["Bounded investigation"]
  I --> P["Deterministic policy"]
  P --> K["Case, audit, usage, notification"]
```

## Product guarantees

- **Source systems stay read-only.** Pull credentials are scoped to the selected
  data and Agentic SOC never writes back to an upstream SIEM.
- **Models do not own the final action.** The close/escalate function is pure code
  over verdict, confidence, risk, and operator policy. `NEEDS_HUMAN` can never
  auto-close.
- **Every model call is accounted for.** One gateway records usage and cost and
  enforces the configured daily budget before work begins.
- **Untrusted telemetry is fenced.** Source-controlled values remain labelled as
  untrusted in chat, investigation, retrieval, and tool results.
- **Actions are reviewable.** Cases retain evidence provenance, investigation
  traces, status history, collaboration, and append-only audit records.
- **Storage is selectable.** Agentic SOC bookkeeping can use PostgreSQL, SQLite, or
  Elasticsearch independently of the upstream log source.

## Documentation by role

### Users and analysts

Start with the [analyst workflow](analyst/overview.md), then continue to
[cases](analyst/cases.md), [Case Manager](analyst/case-manager.md),
[investigation](analyst/investigation.md), [Workspace Chat](analyst/chat.md),
[logs and search](analyst/logs-search.md),
[campaigns](analyst/campaigns.md), and [analytics](analyst/analytics.md).

### Detection engineers

Read [automation](automation/index.md), [rules](automation/rules.md),
[tuning and baselines](automation/tuning-baselines.md), and
[approvals](automation/approvals.md). Write, review and publish response procedures under
[Runbooks](intelligence/runbooks.md). Source mapping and
custom connector guidance is grouped under [data sources](sources/index.md).

### Administrators

Use the [settings map](administration/settings.md),
[users and RBAC](administration/users-rbac.md),
[authentication](administration/authentication.md), and
[source administration](sources/index.md). Administrators who also own the runtime
should review [background jobs](operations/background-jobs.md),
[security hardening](operations/security.md), and
[health and backup](operations/health-backup.md).

### Deployment operators, developers, and integrators

Use [deployment](operations/deployment.md), [upgrades](operations/upgrades.md), and
[troubleshooting](operations/troubleshooting.md) for the runtime. The
[architecture](concepts/architecture.md), [API](reference/api.md),
[configuration](reference/configuration.md), [permissions](reference/permissions.md),
and [development guide](development/index.md) cover technical contracts.

## Which copy to follow

The Help Center inside the running Console matches that build. Check the release
badge at the top right, or `GET /api/health/build-info`, then read
[Documentation versions](releases/documentation-versions.md) if you need to
compare lines.

| Copy | Follow it when |
| --- | --- |
| Installed | You are operating the app in front of you |
| Latest Stable | You are planning an upgrade to a supported release |
| Development | You are reading the current work on `Testing` |

The repository keeps a working log, environment notes, a long operator companion,
and a design-round archive beside this manual. The Console serves this Help Center.
For the build you are running, follow this Help Center. A design round describes
the day it was written.

## Where the release stands

Feature work merges into **Testing**. Accepted work promotes to **`main`**, the
Stable branch. This manual is documentation line **0.2** and describes
**Agentic SOC 0.2.1** on the Testing channel. The repository is
`ARYDESTROYER/Kavach-AgenticSOC`. The license is Apache-2.0.

[Agentic SOC 0.2.1](releases/0.2.1.md) records the candidate.
[Agentic SOC 0.2.0](releases/0.2.0.md) is the previous record on this line.
Earlier tags are listed on [Agentic SOC 0.1](releases/0.1.md).

A Stable release carries its immutable tag, the signed release artifacts, and a
passed acceptance run on the accepted `main` commit. Before you deploy, read
[release channels](releases/channels.md) and
[known limitations](releases/known-limitations.md). The repository owners set the
branch protections and the Pages site; confirm those before you treat a branch,
a workflow run, or a public URL as an accepted release.
