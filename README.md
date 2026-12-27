<p align="center">
  <img src="docs/images/prefixd-logo.svg#gh-light-mode-only" alt="prefixd" width="300">
  <img src="docs/images/prefixd-logo-dark.svg#gh-dark-mode-only" alt="prefixd" width="300">
</p>

# prefixd

[![Build](https://github.com/lance0/prefixd/actions/workflows/ci.yml/badge.svg)](https://github.com/lance0/prefixd/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Sponsor](https://img.shields.io/badge/Sponsor-lance0-ea4aaa?logo=githubsponsors&logoColor=white)](https://github.com/sponsors/lance0)

**Turn DDoS detector signals into guarded BGP FlowSpec mitigations.**

<picture>
  <source media="(prefers-reduced-motion: reduce) and (prefers-color-scheme: dark)" srcset="docs/images/dashboard-still-dark.webp">
  <source media="(prefers-reduced-motion: reduce)" srcset="docs/images/dashboard-still.webp">
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/dashboard-dark.webp">
  <img src="docs/images/dashboard.webp" width="100%" alt="The prefixd dashboard during a simulated attack. Reported traffic rises on the Live page, prefixd adds a rule that limits it, the rule's details open, and the Overview lists the attack with the time the rule has left.">
</picture>

<p align="center"><em>A simulated attack in a lab, shown faster than it ran.</em></p>

Detectors post attack events over HTTP. prefixd maps the target to your
inventory, picks a playbook, checks guardrails, and asks a separate BGP speaker
to announce a FlowSpec rule with a mandatory TTL. No detector speaks BGP.

[Documentation](docs/README.md) · [Quickstart](docs/tutorials/quickstart.md) ·
[Cookbook](docs/cookbook/README.md) · [Releases](https://github.com/lance0/prefixd/releases)

> **Preferred speaker: [rustbgpd](https://github.com/lance0/rustbgpd)**, "an
> API-first BGP daemon in Rust for route servers, route reflectors, and network
> automation." prefixd drives it over gRPC, and the `rustbgpd` Compose profile
> is the default path. GoBGP stays maintained and selectable.
> [Why rustbgpd](#pairs-with-rustbgpd)

**Status:** pre-1.0. The `/v1/` API is stable within 0.x: a breaking change is
called out in its release's upgrade notes
([API versioning](docs/reference/api-versioning.md)). The latest release,
[v0.32.0](https://github.com/lance0/prefixd/releases/tag/v0.32.0), adds
blackholes at transit providers, a record of attacks sent by customers, Grafana
Alerting webhooks and pause buttons in the dashboard. It needs PostgreSQL 16 or
later. The upgrade from 0.31.1 is one-way and needs a short stop of every
controller that shares a database: follow the
[0.31.1 → 0.32.0 upgrade guide](docs/how-to/upgrading.md#v0311--0320). From an
older release, upgrade to 0.31.1 first.
rustbgpd v0.88.0 is the minimum; Compose pins v0.90.4.

## Choose your path

### NOC with a detector

FastNetMon, Prometheus Alertmanager or any JSON webhook sends attack events.
prefixd groups signals per target, weighs corroborating sources and applies the
matching playbook. The [FastNetMon Community lane](docs/how-to/detectors/fastnetmon.md#interop-lane)
exercises the real notify path through FRR. Other adapters have controller
integration coverage. These checks do not establish router forwarding enforcement.
prefixd can post each new, withdrawn or expired mitigation to Slack, Discord,
Teams, Telegram, PagerDuty, Opsgenie or a webhook.

[FastNetMon starter kit](docs/tutorials/fastnetmon-starter.md) ·
[FastNetMon](docs/how-to/detectors/fastnetmon.md) · [Generic webhook](docs/how-to/detectors/generic-webhook.md) ·
[Corroborating signals](docs/how-to/detectors/corroborating-signals.md) · [Alerting](docs/how-to/alerting.md)

### Operator during an attack

Mitigate a target by hand from the dashboard or API inside the same guardrails,
then withdraw it with a reason that the audit log keeps. Rehearse policy in
dry-run before you let it announce.

For active rules on rustbgpd, [export evidence](docs/reference/speaker-backends.md#export-evidence)
separates Established-peer dispositions from configured peers without a session.
Missing session state is reported as unobserved.

[Manual mitigation](docs/cookbook/manual-mitigation.md) · [Dry-run rollout](docs/cookbook/dry-run-rollout.md) ·
[The way back](docs/how-to/way-back.md) · [Troubleshooting](docs/how-to/troubleshooting.md)

### Automation and integration

Drive events, mitigations, the safelist and configuration through the HTTP API
or `prefixdctl`. The controller serves its OpenAPI document at `/openapi.json`.

[HTTP API](docs/reference/api.md) · [CLI](docs/reference/cli.md) ·
[Authentication](docs/how-to/deployment.md#authentication-setup)

prefixd stops at the speaker. Router receipt and enforcement depend on your
router software, address family and import policy. Dated [FRR receipts](docs/reference/vendors.md#frr--verified-control-plane)
cover FlowSpec BGP receipt through rustbgpd and GoBGP. The separate
[rustbgpd blackhole receipt](docs/reference/qualification/blackhole-frr-2026-10-19.md)
covers discard state in zebra and the container kernel. These do not prove packet
forwarding. One dated [Junos receipt](docs/reference/qualification/junos-end-to-end-2026-12-20.md)
shows a virtual router dropping packets at a low rate. See
[vendor compatibility](docs/reference/vendors.md) for their scope.

## Try it locally

With Git and Docker Compose installed, start the controller, dashboard,
PostgreSQL and rustbgpd from published images. Nothing compiles locally. For a
production install, [verify the signed release manifest](docs/how-to/upgrading.md#verify-a-signed-release)
and pin its image digests before starting. The
first command writes a random database password into `.env` (mode 0600);
Compose refuses to start without one. It also records the `rustbgpd` profile
there, so plain `docker compose` commands, `down` included, cover the
controller and speaker.

```bash
git clone https://github.com/lance0/prefixd.git
cd prefixd
scripts/compose-bootstrap.sh env rustbgpd
docker compose --profile rustbgpd up -d --pull always --no-build
```

Check liveness, then bootstrap credentials. The script creates the first
administrator at a hidden password prompt and mints two API tokens into
`.prefixd/` (mode 0600): an ingest token for FastNetMon and an operator token
for `prefixdctl`, which reads it on stdin:

```bash
scripts/compose-bootstrap.sh rustbgpd
docker compose exec -T -e PREFIXD_TOKEN_FILE=/dev/stdin prefixd-rustbgpd prefixdctl status < .prefixd/cli.token
```

Open `http://localhost` and sign in. nginx serves the dashboard and API on port
80, and rustbgpd publishes BGP on 179. Prometheus (9091) and Grafana (3001) bind
host loopback only. The shipped speaker config has no active neighbor: its
example neighbor is commented out, so the speaker starts without a router.
Uncomment the example in `configs/rustbgpd.toml`, replace its documentation
address and AS with your edge router, and recreate the speaker to connect one.
See [configure the edge](docs/tutorials/quickstart.md#configure-the-edge).

The dashboard shows **Live** through nginx and **Polling** when the realtime
feed is unavailable, including direct Next.js servers. It shows **Stale** or
**Offline** when no API response has arrived for 15 seconds. See
[realtime and polling](docs/how-to/deployment.md#realtime-and-polling) for refresh
intervals and ingress requirements. Event history uses 20-row server pages,
IP/UUID search and exact source/vector filters. CSV export walks all matching
pages; see [event listing](docs/reference/api.md#list-events) for live-export
and browser-memory limits.

For GoBGP, start a fresh deployment with
`scripts/compose-bootstrap.sh env gobgp` and
`docker compose --profile gobgp up -d --pull always --no-build`, run
`scripts/compose-bootstrap.sh gobgp`, and run controller commands in
`prefixd-gobgp`. Run one profile at a time: switching doesn't move active
rules or the database's speaker binding. The
[quickstart](docs/tutorials/quickstart.md) covers configuration storage,
stopping the stack, building from source and troubleshooting.

## The dashboard

<p>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/dashboard-overview-dark.webp">
    <img src="docs/images/dashboard-overview.webp" width="100%" alt="The Overview during five simulated attacks: total reported traffic, attacks, active rules and connected routers above a chart of each attack, then a table of the active rules with their address, limit, reported rate and time left.">
  </picture>
</p>

**Overview** shows what detectors report now, which rule answers each attack and when that rule ends.

<p>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/wall-attacks-dark.webp">
    <img src="docs/images/wall-attacks.webp" width="416" alt="Wall mode during five simulated attacks, in large letters: the total reported traffic with its chart, cards with the rate and rule of four attacks, and all five rules with their time left.">
  </picture>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/wall-quiet-dark.webp">
    <img src="docs/images/wall-quiet.webp" width="416" alt="Wall mode without attacks: a green shield and the words All quiet, above the state of automation, mode, speaker and routers.">
  </picture>
</p>

**Wall mode** puts attacks and rules on a shared screen, the most urgent first.
When nothing is reported, it says so and shows whether prefixd is ready for the next attack.

*Simulated attacks in a lab. The dashboard does not show whether a router applies a rule.*

## Guardrails run before the speaker sees a rule

Detector events and manual requests pass the same checks before prefixd saves
intent or calls the speaker. A rejection returns `422` with its reason and sends
nothing to BGP. With the shipped [`configs/prefixd.yaml`](configs/prefixd.yaml),
sign in and request a mitigation for a safelisted address:

```bash
curl -sS -c cookies.txt -X POST http://localhost/v1/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"username":"admin","password":"your_password_here"}'
curl -sS -b cookies.txt -X POST http://localhost/v1/mitigations \
  -H 'Content-Type: application/json' \
  -d '{"reason":"guardrail check","victim_ip":"10.0.0.5","protocol":"udp",
       "dst_ports":[53],"action":"discard","ttl_seconds":120}'
```

```json
{"error":"guardrail violation: IP 10.0.0.5/32 is safelisted"}
```

The other limits in the shipped configuration reject requests the same way:

| Guardrail | Shipped setting | Example rejection |
|-----------|-----------------|-------------------|
| Safelist | `10.0.0.0/8`, `192.168.0.0/16`, plus API entries | `IP 10.0.0.5/32 is safelisted` |
| TTL | Required, 30 to 1800 seconds | `TTL 7200s out of bounds (min=30, max=1800)` |
| Ports | At most 5 destination ports | `too many ports: 9 (max=5)` |
| Active quotas | 20 per customer, 200 per POP, 500 global | `quota exceeded: customer (20/20)` |
| New mitigation rate | 30 per POP in any 60 seconds; TTL extensions don't count | `new mitigation rate exceeded: 30 created at this POP in the last 60s (max_new_per_minute=30)` |
| Destination | IPv4 `/32` and IPv6 `/128` by default | Manual subnets require [explicit prefix bounds and whole-prefix ownership](docs/reference/api.md#destination-cidrs) |

Two more rules protect routing state:

- **Dry-run:** `mode: dry-run` runs the full pipeline and records mitigations,
  metrics and audit entries, but never calls the speaker. Those mitigations stay
  simulations after a switch to enforced. The shipped config sets
  `mode: enforced`; a config that omits `mode` runs in dry-run.
- **Immutable withdrawal intent:** an operator withdrawal, detector unban or
  TTL expiry saves its rule, actor and reason before the speaker call. A failed
  or uncertain delete stays pending and retries against the same speaker; it
  can't turn back into an announcement.

A `201` means prefixd saved intent and the speaker accepted the local request.
It doesn't prove that a router installed the rule. The running controller
enforces TTLs. What a controller stop leaves at the speaker depends on the rule
kind, speaker and lease settings; see
[controller stop and failure behavior](docs/reference/speaker-backends.md#controller-stop-and-failure-behavior).

[Guardrail settings](docs/reference/configuration.md#guardrails) ·
[Withdrawal recovery](docs/reference/speaker-backends.md#withdrawal-recovery) ·
[Dry-run rollout](docs/cookbook/dry-run-rollout.md)

## Install

CI publishes the controller and dashboard images to `ghcr.io/lance0/prefixd`
and `ghcr.io/lance0/prefixd-dashboard`, for linux/amd64 and linux/arm64. Pin a
controller and dashboard built from the same revision. Releases through v0.29.1
are amd64 only. New releases include both images and
`prefixd-linux-arm64.tar.gz` for arm64.

- **Run the containers:** follow [image selection](docs/how-to/deployment.md#image-publication-and-selection)
  and the [deployment guide](docs/how-to/deployment.md).
- **Build from source:** Rust 1.94 or later and PostgreSQL 16 or later, tested
  on 16 and 18.
  `cargo build --release` builds `prefixd` and `prefixdctl` with both speaker
  adapters; see [bare-metal deployment](docs/how-to/deployment.md#bare-metal-deployment)
  and [contributing](CONTRIBUTING.md#setup).
- **Before production:** set up [authentication](docs/how-to/deployment.md#authentication-setup),
  [TLS](docs/how-to/deployment.md#tls-configuration) and
  [router import policy](docs/how-to/deployment.md#router-configuration). Run one
  controller per POP and speaker target, and read the
  [upgrade guide](docs/how-to/upgrading.md) before changing either.

## Pairs with rustbgpd

prefixd decides what to mitigate; [rustbgpd](https://github.com/lance0/rustbgpd)
owns the BGP sessions. The two meet at a narrow, tested boundary:

- **Typed gRPC calls:** prefixd adds, deletes and lists FlowSpec rules through
  rustbgpd's injection and RIB services, on an owner-only Unix socket locally
  or verified mTLS remotely. Every mutation returns an explicit outcome.
- **Reconciliation restores lost rules:** rustbgpd holds injected rules in its
  process. After a speaker restart, prefixd's database still holds the desired
  state, and the next reconciliation poll (every 30 seconds in the shipped
  config) re-adds missing rules.
- **Qualified versions:** prefixd needs rustbgpd v0.88.0 or later, including
  for VPN FlowSpec, and Compose pins v0.90.4. prefixd refuses to start against
  an older daemon. CI runs the lifecycle, TTL and restart suite against the
  immutable pins of all three qualified releases, v0.88.0, v0.90.3 and v0.90.4, and checks
  that startup refuses v0.87.0.

This qualifies the controller-to-speaker boundary on Linux amd64. It says
nothing about router enforcement.

[rustbgpd README](https://github.com/lance0/rustbgpd#readme) ·
[rustbgpd docs](https://github.com/lance0/rustbgpd/blob/main/docs/README.md) ·
[Speaker backends](docs/reference/speaker-backends.md) ·
[ADR 023](docs/adr/023-rustbgpd-over-grpc.md)

## Documentation

Start with the [documentation index](docs/README.md), or go to your task:

| Task | Guide |
|------|-------|
| Run it for the first time | [Quickstart](docs/tutorials/quickstart.md) · [Cookbook](docs/cookbook/README.md) |
| Try it with FastNetMon Community, no router | [FastNetMon starter kit](docs/tutorials/fastnetmon-starter.md) |
| Set up a Juniper router | [Juniper guide](docs/how-to/juniper.md) |
| Connect a detector | [FastNetMon](docs/how-to/detectors/fastnetmon.md) · [Generic webhook](docs/how-to/detectors/generic-webhook.md) · [Correlation](docs/reference/configuration.md#correlation) |
| Send alerts to chat or paging | [Alerting](docs/how-to/alerting.md) |
| Configure, deploy or upgrade | [Configuration](docs/reference/configuration.md) · [Deployment](docs/how-to/deployment.md) · [Upgrading](docs/how-to/upgrading.md) |
| Automate | [HTTP API](docs/reference/api.md) · [CLI](docs/reference/cli.md) · [API versioning](docs/reference/api-versioning.md) |
| Choose or operate a speaker | [Speaker backends](docs/reference/speaker-backends.md) · [Vendors](docs/reference/vendors.md) · [Troubleshooting](docs/how-to/troubleshooting.md) |
| Check the evidence | [Profile qualification](docs/reference/qualification/speaker-profiles-2026-10-18.md) · [Benchmarks (historical)](docs/perf/benchmarks.md) |
| Understand or contribute | [Architecture](docs/explanation/architecture.md) · [Decisions](docs/adr/README.md) · [Contributing](CONTRIBUTING.md) · [Roadmap](ROADMAP.md) |
| Report a problem | [Issues](https://github.com/lance0/prefixd/issues) · [Security](SECURITY.md) · [Changelog](CHANGELOG.md) |

## License

MIT. See [LICENSE](LICENSE).

The bat in the logo is Echo, because bats find things by listening for echoes.
