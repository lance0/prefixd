# prefixd documentation

Find the guide, reference or evidence for the task at hand.

Pages keep their own scope. Local controller tests and dated profile receipts
cover prefixd and its speaker; they don't establish router enforcement. prefixd's
preferred speaker is [rustbgpd](https://github.com/lance0/rustbgpd); its own
[documentation](https://github.com/lance0/rustbgpd/blob/main/docs/README.md)
covers the daemon.

## Contents

[Start by task](#start-by-task) · [Tutorials](#tutorials) · [Cookbook](#cookbook) ·
[How-to](#how-to) · [Reference](#reference) · [Explanation](#explanation) ·
[Evidence](#evidence) · [Project](#project)

## Start by task

| I want to… | Read this |
|------------|-----------|
| Run prefixd and rustbgpd on my machine | [Quickstart](tutorials/quickstart.md) |
| Mitigate a target by hand and withdraw it | [Manual mitigation and withdrawal](cookbook/manual-mitigation.md) |
| Undo a rule, pause automation, recover or remove prefixd | [The way back](how-to/way-back.md) |
| Follow one attack from detector report to review | [Attack walkthrough](cookbook/attack-to-review.md) |
| Manually divert a host through a configured scrubber | [Scrubber diversion](how-to/scrubber-diversion.md) |
| Configure scoped IPv4/IPv6 mitigation, automatic defaults and source-only authorization | [VPN FlowSpec](how-to/vpn-flowspec.md) |
| Keep an existing FlowSpec rule for longer | [Extend a mitigation](how-to/extending-mitigations.md) |
| See what policy would do before it announces | [Dry-run rollout](cookbook/dry-run-rollout.md) |
| Set up a Juniper MX router and block a first test address | [Juniper](how-to/juniper.md) |
| Try prefixd with FastNetMon Community, with no router | [FastNetMon starter kit](tutorials/fastnetmon-starter.md) |
| Connect Grafana Alerting | [Grafana Alerting webhook](how-to/detectors/grafana.md) |
| Connect FastNetMon | [FastNetMon](how-to/detectors/fastnetmon.md) |
| Connect a detector without a native adapter | [Generic webhooks](how-to/detectors/generic-webhook.md) · [Wanguard 9](how-to/detectors/wanguard.md) |
| Connect Kentik with a Custom Webhook | [Kentik](how-to/detectors/kentik.md) |
| Add supporting telemetry to correlation | [Corroborating signals](how-to/detectors/corroborating-signals.md) |
| Find your own addresses that sent attacks, and tell the customer | [Outgoing attacks](how-to/outgoing-attacks.md) |
| Post mitigations to Slack, Discord, Teams, Telegram, PagerDuty or Opsgenie | [Alerting](how-to/alerting.md) |
| Deploy beyond the local stack | [Deployment](how-to/deployment.md) |
| Optionally sign dashboard users in with Entra, Keycloak or another OIDC issuer, alongside local passwords | [Directory sign-in](how-to/oidc.md) |
| Change speaker, POP or version safely | [Upgrading and rollback](how-to/upgrading.md) |
| Verify a downloaded release before installing it | [Release manifest](reference/release-manifest.md) |
| Find why a mitigation didn't reach the router | [Troubleshooting](how-to/troubleshooting.md) |
| Watch a FlowSpec rule reach an FRR router on the local Compose stack | [FRR lab overlay](how-to/frr-lab.md) |
| Script against prefixd | [HTTP API](reference/api.md) · [CLI](reference/cli.md) |
| Choose between rustbgpd and GoBGP | [Speaker backends](reference/speaker-backends.md) |

## Tutorials

Learn by running the local stack.

| Page | Scope |
|------|-------|
| [Quickstart](tutorials/quickstart.md) | Start the rustbgpd profile, or select GoBGP, sign in and verify the API. |
| [FastNetMon starter kit](tutorials/fastnetmon-starter.md) | Send FastNetMon Community a synthetic flood and follow the dry-run rule to its withdrawal. |

## Cookbook

Follow a complete procedure for a flow with recorded evidence.

| Page | Scope |
|------|-------|
| [Cookbook index](cookbook/README.md) | Recipes, the evidence behind each, and flows without a recipe yet. |
| [Manual mitigation and withdrawal](cookbook/manual-mitigation.md) | Guardrail rejection, creation, speaker read-back, withdrawal and audit. |
| [Dry-run rollout](cookbook/dry-run-rollout.md) | Rehearse policy without speaker calls, clear the rehearsal and enforce. |
| [Attack walkthrough](cookbook/attack-to-review.md) | Detector report to rule, export evidence, extension, withdrawal, history, incident report and stuck cases. |

## How-to

Follow a procedure for a specific task.

| Page | Scope |
|------|-------|
| [Deployment](how-to/deployment.md) | Configure authentication, peers, TLS, databases and deployment. |
| [NetBox import](how-to/netbox.md) | Preview tagged inventory, schedule additions and review removals. |
| [Directory sign-in](how-to/oidc.md) | Optional. Set up an OIDC issuer and role mappings, remove access, and match audit IDs to people. |
| [Scrubber diversion](how-to/scrubber-diversion.md) | Configure disabled-by-default profiles, symmetric return legs, readiness, re-arm and guarded withdrawal. |
| [Blackhole at transit providers](how-to/transit-blackhole.md) | Set up providers behind your edge router, run a practice test, read each line, and remove a route by hand. |
| [VPN FlowSpec](how-to/vpn-flowspec.md) | Configure scopes, automatic defaults and guarded VPN diversion. |
| [Extending mitigations](how-to/extending-mitigations.md) | Keep an existing FlowSpec rule for longer. |
| [Failover, backup and restore](how-to/failover-and-backup.md) | Run a standby, test database recovery and compare restored intent with the speaker. |
| [Upgrading and rollback](how-to/upgrading.md) | Back up state and apply version-specific upgrade procedures. |
| [Troubleshooting](how-to/troubleshooting.md) | Diagnose API, mitigation and BGP problems. |
| [The way back](how-to/way-back.md) | Undo one rule, pause automation, withdraw everything, recover when prefixd is down and remove prefixd. |
| [Grafana and monitoring](how-to/grafana.md) | Set up dashboards and investigate operational metrics. |
| [Alerting](how-to/alerting.md) | Send mitigation alerts to chat, paging or a webhook, and test delivery. |
| [Outgoing attacks](how-to/outgoing-attacks.md) | See which of your own addresses sent attacks, what the list leaves out, and what to pass on to the customer. |
| [Juniper](how-to/juniper.md) | Set up a Juniper router and prefixd, block one test address, and take it out again. |
| [Is my rule working?](how-to/is-my-rule-working.md) | Check a live rule on Junos or IOS XR and in customer traffic, and read what each result means. |
| Router test sheets: [Junos](how-to/router-test-junos.md), [IOS XR](how-to/router-test-ios-xr.md), [FRR](how-to/router-test-frr.md) | Test one discard, withdrawal and refusal. [Packet pair and blank result form](how-to/router-test.md). |
| [FRR lab overlay](how-to/frr-lab.md) | Add one FRR peer to the Compose stack and watch a FlowSpec rule arrive and leave. |
| [FastNetMon](how-to/detectors/fastnetmon.md) | Connect the notify script and monitor Community with a [heartbeat timer](how-to/detectors/fastnetmon.md#community-heartbeats). |
| [Alertmanager Watchdog](how-to/detectors/alertmanager.md) | Check the notification path independently of attack alerts. |
| [Grafana Alerting webhook](how-to/detectors/grafana.md) | Connect Grafana Alerting's webhook contact point to `/v1/signals/alertmanager`. |
| [Generic webhooks](how-to/detectors/generic-webhook.md) | Map detector payloads into attack events. |
| [Kentik](how-to/detectors/kentik.md) | Connect one incoming host alarm through a custom webhook, starting in dry-run. |
| [Wanguard 9](how-to/detectors/wanguard.md) | Connect one incoming host anomaly through a signed webhook, starting in dry-run. |
| [Corroborating signals](how-to/detectors/corroborating-signals.md) | Add supporting telemetry to signal correlation. |

## Reference

Look up settings, interfaces and support boundaries.

| Page | Scope |
|------|-------|
| [Configuration](reference/configuration.md) | Settings, inventory, playbooks and correlation fields. |
| [HTTP API](reference/api.md) | Endpoints, payloads and responses. |
| [API versioning](reference/api-versioning.md) | Compatibility and deprecation policy. |
| [CLI](reference/cli.md) | prefixdctl commands and options. |
| [Release manifest](reference/release-manifest.md) | Signed per-release identity, trust root, verification and qualified upgrade paths. |
| [Speaker backends](reference/speaker-backends.md) | Supported choices, pins, controller tests and operational limits. |
| [Vendor compatibility](reference/vendors.md) | Router support and explicitly scoped lab receipts. |

## Explanation

Understand the design.

| Page | Scope |
|------|-------|
| [Architecture](explanation/architecture.md) | Daemon boundaries and the event/reconciliation flow. |
| [Architecture decisions](adr/README.md) | Numbered decisions and their historical context. |
| [rustbgpd over gRPC](adr/023-rustbgpd-over-grpc.md) | Why prefixd drives rustbgpd as a separate daemon. |

## Evidence

Inspect the receipts behind a claim, with their dates and limits.

| Page | Scope |
|------|-------|
| [Speaker profile qualification](reference/qualification/speaker-profiles-2026-10-18.md) | Dated shared-image rustbgpd/GoBGP runtime, security, persistence and local-rule evidence. |
| [FastNetMon Community 1.2.10](reference/qualification/fastnetmon-community-2026-12-25.md) | Dated run of the notify path to FRR, the starter kit and the heartbeat counters, with the differences from 1.2.9; no router enforcement. |
| [FastNetMon Community 1.2.9](reference/qualification/fastnetmon-community-2026-11-16.md) | Dated FastNetMon Community notify path through prefixd and rustbgpd to FRR, the Community lab checks, and what is unqualified for Advanced. |
| [FastNetMon starter kit](reference/qualification/fastnetmon-starter-2026-12-22.md) | Dated dry-run of the starter tutorial from a clean machine, its timing and its failure controls; no router. |
| [Attack walkthrough](reference/qualification/attack-to-review-2026-12-23.md) | Dated report-to-review run on the rustbgpd profile with an FRR lab peer: export evidence, extension, withdrawal, audit and speaker-down recovery; no router enforcement. |
| [Cold start](reference/qualification/cold-start-2026-12-23.md) | Dated clean-machine quickstart on both speaker profiles: literal commands, timing to the first rule accepted at the speaker, the failures found and fixed, and what the run does not prove; no router. |
| [FRR test sheet run](reference/qualification/router-test-frr-2026-12-22.md) | Receipt and withdrawal with `pbrd` off and no `ipset` or `iptables`. Route selection alone did not drop packets. `pbrd` enabled was not tested in that run. |
| [FRR redirect actions](reference/qualification/redirect-frr-2026-12-23.md) | Dated FRR 10.7.1 run: received redirect communities, zebra PBR and kernel state, documented PBR settings, and no installed filter or redirected packets. |
| [Junos installation evidence](reference/qualification/junos-router-evidence-2026-12-22.md) | Read-only access, route and filter checks, and packet observations during programming. |
| [Junos named reads](reference/qualification/junos-named-reads-2026-12-26.md) | Dated lab run of NETCONF reads that name one neighbor, instance, table and filter: reply content, cost at 500 rules per family, session life and router log lines, with a second build whose filter stays empty; prefixd was not run. |
| [Junos router reports](reference/qualification/junos-router-reports-2026-12-27.md) | Dated lab run of the router reader with the rule page on vJunos and cJunosEvolved: each page text, unusable report files, a router reboot, and ban times with a dead reader; no packets. |
| [Junos SNMP rule count](reference/qualification/junos-snmp-rule-count-2026-12-25.md) | Dated virtual-router Junos 25.4R1.12 measurement showing why `jnxFWCounterTable` SNMP counts mislead during churn, bursts and `mib2d` general errors, and why no SNMP alert is shipped. |
| [Junos end to end](reference/qualification/junos-end-to-end-2026-12-20.md) | Dated path from event to dropped packets on a virtual Junos router with rustbgpd, part of it with GoBGP, and what prefixd cannot see. |
| [Junos import recipe](reference/qualification/junos-import-recipe-2026-12-20.md) | Dated router-side test of the guarded Junos configuration, with rustbgpd driven directly. |
| [FRR upstream blackhole recipe](reference/qualification/upstream-blackhole-frr-2026-12-25.md) | Dated FRR 10.7.1 edge and border recipe test with routes injected directly at rustbgpd 0.90.0 to 0.90.3: operator own-prefix export maps without permit-all, non-speaker import marker guard, provider marker isolation, iBGP guard, withdrawal, simulated expiry and IPv6 over IPv4; no controller in this run. |
| [Upstream blackholes from prefixd to FRR](reference/qualification/upstream-blackhole-controller-frr-2026-12-25.md) | Provider selection, withdrawal, expiry, repair and lease lapse through the API. Silent session loss with Graceful Restart on and off, measured at the edge and two lab providers. |
| [Junos upstream blackhole recipe](reference/qualification/upstream-blackhole-junos-2026-12-25.md) | Dated Junos 25.4R1.12 virtual-router recipe test with routes injected directly at rustbgpd 0.90.1: chained export policies without accept-all, non-speaker import marker guards, speaker prefix/length refusals, provider marker isolation, local discard, iBGP guard, withdrawal, speaker session loss, rollback and IPv6 over IPv4; control plane and router tables only; no controller in this run. |
| [Compose onboarding](reference/qualification/compose-onboarding-2026-11-16.md) | Dated fresh-stack quickstart for both profiles: bootstrap, scoped tokens, a dry-run event and its withdrawal, secret file modes, and missing-token failures. |
| [Benchmark snapshot](perf/benchmarks.md) | Historical v0.15.0 measurements and instructions; not a current performance qualification. |
| [Router lab](../lab/README.md) | Lab setup and topology-specific checks. |
| [Pinned controller images](../tests/fixtures/rustbgpd/releases.json) | Immutable released images used by the controller test suite. |

## Project

Follow development plans, contribution guidance and release history.

| Page | Scope |
|------|-------|
| [Roadmap](../ROADMAP.md) | Remaining work and qualification gates. |
| [Features](../FEATURES.md) | Feature inventory and limitations. |
| [Changelog](../CHANGELOG.md) | Release history and unreleased changes. |
| [Contributing](../CONTRIBUTING.md) | Development workflow and checks. |
| [Release checklist](project/release-checklist.md) | Release preconditions, version bump and publication steps. |
| [v1.0 release gates](project/v1-gates.md) | The five gates for prefixd 1.0, with each gate's owner, required evidence and status. |
| [Redirect-to-IP contract plan](project/scrubber-diversion-contract.md) | Speaker contract, action vectors and failure qualification for guarded scrubber diversion and its return leg. |
| [Security](../SECURITY.md) | Reporting and security guidance. |

Flat guide and reference paths moved into these categories. ADR identifiers and
the image directory are unchanged.
