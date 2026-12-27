# Deployment Guide

## Overview

prefixd requires:

- **prefixd** daemon
- **rustbgpd** as the primary speaker, or the GoBGP profile
  described in [speaker backends](../reference/speaker-backends.md)
- **PostgreSQL 16+** (tested on 16 and 18)
- **Routers** with FlowSpec support

```
┌─────────────┐     ┌─────────────┐     ┌─────────────┐
│  Detector   │────▶│   prefixd   │────▶│   Speaker   │
│ (FastNetMon)│     │   :8080     │     │ UDS / RPC   │
└─────────────┘     └──────┬──────┘     └──────┬──────┘
                           │                   │
                           ▼                   ▼
                    ┌─────────────┐     ┌─────────────┐
                    │  PostgreSQL │     │   Routers   │
                    └─────────────┘     └─────────────┘
```

---

## Select a speaker deployment

The [quickstart](../tutorials/quickstart.md) uses
`docker compose --profile rustbgpd up -d --pull always --no-build`. The standard controller image
includes both adapters; use `--profile gobgp` for the GoBGP profile.
Exactly one profile may run. Both selected controller services have the same
container name so Compose rejects a conflicting model before startup.

The application has the stable internal DNS name `prefixd` in either profile.
rustbgpd management uses an owner-only Unix socket, with UID/GID 999 shared by
the two processes. GoBGP management binds only `127.0.0.1:50051` in the network
namespace that `gobgp-net` holds for GoBGP and the controller. Management RPC
and PostgreSQL are not published. The pinned speaker image references are in
`docker-compose.yml`; do not replace them with moving tags without
qualification.

A short-lived root initializer seeds only missing mutable YAML files into a
named config volume and assigns the named volumes to UID 999. The selected main
config is a separate read-only overlay. Administrator saves retain their
existing atomic rename and backup behavior. Do not replace these named volumes
with a host-checkout bind mount: the initializer owns their contents. See the
[configuration storage procedure](../tutorials/quickstart.md#configuration-and-persistence)
for edits and persistence.

Configure both FlowSpec families and your actual edge peers before expecting
session establishment. The rustbgpd example adapts its released DDoS config,
removes unicast/RTBH, rejects edge imports and explicitly permits mitigation
exports. [Verified remote mTLS](../reference/speaker-backends.md#remote-mtls)
is available when controller and speaker cannot share a private local socket.
It uses TLS 1.3 only, with ML-KEM or P-384 key exchange; a proxy in front of
rustbgpd that offers only TLS 1.2, or only X25519 and P-256, cannot connect. See
[outbound connections](../reference/configuration.md#outbound-connections).

The running controller enforces TTLs. Stopping prefixd alone does not terminate
the speaker's BGP sessions. What the speaker keeps while prefixd is down depends
on the rule kind, speaker and lease settings; the
[controller stop and failure behavior table](../reference/speaker-backends.md#controller-stop-and-failure-behavior)
compares them, including leased FlowSpec, unleased blackholes and the GoBGP
profile. Monitor controller availability independently from BGP session health.

For isolated released-container lifecycle, TTL and restart validation, run
`scripts/test-rustbgpd.sh`; the [backend runbook](../reference/speaker-backends.md#released-controller-qualification)
records the version floor, immutable pins, recovery behavior and alert queries.
With a locally built controller,
`PREFIXD_IMAGE=prefixd:local python3 scripts/test-compose.py` checks
profile isolation, duplicate-profile rejection, private management, missing-only
config seeding across initializer recreation and the optional host-inventory mount.
With `PREFIXD_TEST_ROUTER=1` it also peers the stack with a directly connected
FRR router, with and without `docker-compose.router.yml`, inside a privileged
Docker-in-Docker container. With `PREFIXD_TEST_SPEAKER_RESTART=1` it restarts
and crashes the speaker of each profile and checks that the controller stays
connected and restores its rules. With `PREFIXD_TEST_DASHBOARD_PROXY=1` it
recreates the GoBGP network service so the controller receives a new address and
checks that the dashboard proxy reaches it without restarting.

`python3 scripts/chaos-test.py` stops and restarts PostgreSQL, the selected
speaker, the controller and nginx in the Compose project selected by the
checkout and `PREFIXD_API`, and checks that rules survive and reconcile back.
It interrupts the stack and is not for production.

Controller RPC acceptance, peer receipt and vendor-router enforcement remain
different evidence. Follow the [upgrade guide](upgrading.md) before changing
backend or rolling back an existing database.

## Image publication and selection

CI publishes `ghcr.io/lance0/prefixd` and `ghcr.io/lance0/prefixd-dashboard`.
Main pushes publish `main`, `latest` and the short commit tag, after
`scripts/test-compose.py` passes against the controller image on each
architecture. The release workflow publishes the version and major.minor tags,
and the GitHub Release records each image's digest. Pull requests build the
amd64 images without publishing them. Select the controller/dashboard pair from
the same source revision.

New tags point to an index for linux/amd64 and linux/arm64. Docker pulls the
host's architecture. Releases through v0.29.1 are amd64 only.
Both architectures are built natively. CI runs the all-features Rust tests and
one Compose quickstart on the rustbgpd profile on arm64; the speaker, browser
and router interop suites run on amd64 only.

Releases that publish a signed
[release manifest](../reference/release-manifest.md) bind the version and
source commit to both image index digests and both platforms. Verify it before
installing, then pull `repository@index_digest` from the verified manifest.
`latest`, `main`, a short commit tag, a `staging-` tag and the moving `X.Y`
alias are not installation sources.

Compose defaults both application images to the release tag in
`docker-compose.yml`; `scripts/release-prepare.sh` moves that default with the
version, so a fresh install runs the release rather than a main build.
`PREFIXD_IMAGE` overrides both the controller and its initializer;
`PREFIXD_DASHBOARD_IMAGE` overrides the frontend. `PREFIXD_RUSTBGPD_IMAGE`
overrides the pinned speaker image; leave it unset to use the tested rustbgpd
0.90.4 digest. Supply already-published matching references when pinning a
deployment.

`main` and `latest` are the development channel: CI publishes them from main
pushes and they move. They are not stable aliases; the release workflow keeps
`latest` with the main images, and the GitHub Releases `latest` marker is
separate from the container tag. Use a version tag or digest for a deployment.
The nginx, PostgreSQL, Prometheus and Grafana services are pinned by version and
digest in `docker-compose.yml`; override them in a Compose override file when a
deployment needs another build.

No new release tag or immutable controller digest is implied by this guide.
The quickstart uses `--pull always --no-build`; the explicit
[local build option](../tutorials/quickstart.md#build-from-source) uses local tags
and a separate `compose build`, then `up -d --pull missing --no-build`, so
fresh runtime dependency images are fetched without replacing local builds.

## Dashboard dependency and development baseline

Bun 1.5.0 and `frontend/bun.lock` define the dashboard install used by CI and
the container builder. The runner copies standalone output and uses the same
Bun version. Use `bun install --frozen-lockfile` when validating a
checkout; do not create an npm lockfile. The current lock resolves Next.js
16.4.2, matching the manifest minimum. Native frontend tests use Node.js 26.12.0.

Application-level `NEXT_PUBLIC_MOCK_MODE` has been retired. Development uses the
normal API client; component tests keep their own controlled API fixtures.
The removed `next lint` command is no longer advertised. Run `bun run lint`,
`bun run typecheck`, `bun run test` and `bun run build` before deployment;
production builds enforce TypeScript checks. Automated browser CI remains
frontend tooling work.

## Quick Start

Start with the [local-stack walkthrough](../tutorials/quickstart.md), then use the
procedures below for authentication, peers, TLS and production deployment.

## Check FlowSpec bring-up

Use the [authentication setup](#authentication-setup) below, then run
`prefixdctl doctor --expect-peer 192.0.2.1=ipv4_flowspec` with your router's
address and family. Repeat the option for each required path. Check the
fence, lease, session and negotiation separately. An Established session can
lack FlowSpec. On rustbgpd, set `required_families` on FlowSpec neighbors to
refuse such sessions. Use `rbgp doctor` for daemon diagnostics.

[Doctor](../reference/cli.md#doctor) sends no test route. Without an eligible
rule, export stays unobserved. For an existing rule, check receipt, route-target
import and VRF resolution on the router. On Juniper MX inspect hidden routes
and RFC 9117 validation. On Cisco IOS XR check `local-install` and programmed
filters. Verify enforcement with traffic and counters.

## Authentication Setup

### Create Operators

Operators are users who can log into the dashboard. These CLI commands connect
directly to PostgreSQL and require `DATABASE_URL`; Compose already sets it in the
prefixd container. Omit `--password` for a hidden terminal prompt (use
`docker compose exec` with its default TTY allocation). Without a controlling
terminal, supply an explicit value; it can appear in shell history and process
arguments:

```bash
# Create admin (full access)
prefixdctl operators create --username admin --role admin

# Create operator (read + withdraw)
prefixdctl operators create --username oncall --role operator

# Create viewer (read-only)
prefixdctl operators create --username readonly --role viewer

# List operators
prefixdctl operators list
```

Usernames match `^[A-Za-z0-9_-]{1,64}$`.

An Admin signed in to the dashboard can also create and delete accounts and set
passwords under **Settings → Access**. The details of a person say what the role
may do and which tokens made with the account still work; those keep working when
the account is deleted. In `none` mode that page is read-only.
In `mtls` mode the dashboard is unavailable. Use `prefixdctl operators` to
manage accounts in either mode.

### Forgotten password

An Admin signed in to the dashboard can set another account's password under
**Settings → Access**: select the account, then **Change password**. That ends
every session of the account. When the only Admin has forgotten the password
and nobody can sign in, create a temporary Admin with `prefixdctl` and its
hidden password prompt. Do not pass `--password`: it would stay in shell
history and process arguments. On the Compose stack run:

```bash
docker compose exec prefixd-rustbgpd prefixdctl operators create --username recovery --role admin
```

Enter a password at each prompt. Sign in as `recovery`, open **Settings →
Access**, select the old account, and choose **Change password** to set its new
password. Sign out, sign in as the old account, then select `recovery` under
**Settings → Access** and delete it.

On a bare-metal installation, root reads `DATABASE_URL` from
`/etc/default/prefixd` and runs the same command as the service user:

```bash
sudo sh -c 'set -a; . /etc/default/prefixd; exec runuser -u rustbgpd -- /usr/local/bin/prefixdctl operators create --username recovery --role admin'
```

With directory sign-in (OIDC), the directory owns the password; reset it
there. `prefixdctl operators` manages local accounts only.

### Create API Tokens

Detectors and automation authenticate with named API tokens, created the same
way after the first start. Each secret is printed once; there is no shared or
default token:

```bash
# A detector: ingest only, bound to its source and POP
prefixdctl tokens create --name fnm-pop1 --scope ingest --source fastnetmon --pop iad1

# Automation that manages mitigations
prefixdctl tokens create --name ci-deploy --scope operator
```

See [API tokens](../reference/cli.md#api-tokens) for listing, revocation and
rotation.

An Admin signed in to the dashboard can manage tokens under
**Settings → Access → API tokens**. The list shows what each token may do, its
bound source and POP, its creator, its last use and its state. The details add
the exact times, in the display timezone, and the buttons to rotate and to
revoke it. The search finds a token by its name, source, POP or creator.
**Show** lists only who can change rules, or what has no use
recorded for 30 days. That does not prove that a token is unused. Each state has
its words:

| State | Meaning |
|-------|---------|
| **Active** | No expiry |
| **Expires in …** | Amber with at most 14 days left: replace it before then |
| **Expired … ago**, red | An ingest token with a use recorded in the last 14 days |
| **Expired … ago** | Amber for 14 days after the expiry, then gray |
| **Revoked by …** | Revoked, whatever its expiry; folded away below the others |

Expired ingest tokens that were recently used come first, then tokens that
expire soon, earliest first. An expired ingest token that was recently used is a
possible detector outage, not proof of lost events: check that the detector can
still deliver. A missing last use does not mean a token is unused.

A notice at the top of the page names the tokens that expire within 14 days or
expired at most 14 days ago; a recent use alone does not count. It ignores the
filters and says when they hide such a token. The list refreshes every minute
and when the window regains focus. If a refresh fails, the last list stays and
is marked stale; do not read it as all clear. These labels use the browser's
clock; the controller's clock decides when a token stops working.

**Create token** takes a name, a scope, a
source for an ingest token (it suggests `fastnetmon`, `fastnetmon-hostgroup`,
`alertmanager`, the enabled bearer webhook adapters and the configured
correlation sources), an optional POP and an optional expiry. The new token is
shown once, with a copy button and ready-to-paste client setup. The setup stores
the token in `/etc/prefixd/<name>.token`, owned by the client's account with
mode 0400, never overwrites an existing file, and reads the token from there: the FastNetMon script's
`/etc/default/prefixd` lines, a FastNetMon hostgroup shim, an Alertmanager
receiver with `credentials_file`, a webhook or Grafana header, or `prefixdctl`
with `PREFIXD_TOKEN_FILE`, plus a `curl -K -` test that keeps the token off the
command line. The snippets use the dialog's **Controller API URL**, prefilled with
the page origin: set it to an address that reaches the controller API, such as
the nginx ingress or the controller on port 8080, when the dashboard is served
without nginx. The dashboard keeps the secret only while that dialog is
open and asks before closing it uncopied. Revoking asks for confirmation naming
the token, its source and its last use. The list needs a signed-in Admin
session; it is not shown to other roles, mTLS clients or `none` mode, and the
controller refuses them.

**Rotate** issues a replacement with the same scope, source and POP. Check
the proposed name and choose the replacement expiry. If the original has an
expiry, switching to **Never** requires confirmation. You can recover an
expired token's bindings, but not restore service with the expired secret.
You cannot rotate a revoked token.

Copy the new secret before closing. Install it on every client, reload each
client and confirm delivery. Then **Revoke** the original separately. Until
then, its original expiry still applies. Last use cannot prove that every
client switched.

If the answer to **Create token** is lost, the token may exist and work, but
nobody has its secret. The dialog names it: look for it in the list, revoke it if
it is there and yours, and create the new one under another name.

If the outcome of a rotation is unknown, check the proposed name, creator and
`api_token.create` audit entry (`rotated_from`). A missing row might still
be in flight. **Retry same request** resends the same name and deadline.
A definite refusal — controller standby, lost fence, shutting down, rate
limiting, or another 4xx response — shows the controller's reason and leaves
the name and expiry editable; that request issued no token.
If a retry after an unknown outcome returns a name conflict, the earlier
request probably succeeded and its secret is lost: confirm the token's creator
and `api_token.create` audit entry, revoke it if it is yours, then issue under
a new name. Any other refused retry keeps a note that the earlier name's
outcome is still unknown until it is checked. If the secret was lost, revoke
only the confirmed replacement before issuing another. See
[rotation recovery](../reference/api.md#rotate-api-token).

### Auth Modes

Configure in `prefixd.yaml`:

```yaml
http:
  auth:
    mode: credentials      # credentials, mtls or none
```

| Mode | Dashboard | API/CLI |
|------|-----------|---------|
| `credentials` | Session login | API tokens or a session cookie |
| `mtls` | Unavailable | Client certificate |
| `none` | No login | No auth |

Use `credentials` for the dashboard. `mtls` is for direct API clients. The
dashboard server makes its own request to prefixd, so the browser's client
certificate never reaches the controller. When the login page can read the
mode, it explains this limitation instead of offering password or SSO sign-in.

> **Warning:** Never give the dashboard server its own client certificate.
> Every dashboard visitor would have Admin access to the API.

---

## Dashboard Setup

The Next.js dashboard communicates with the prefixd API through a server-side proxy. This allows the dashboard to work on any host without hardcoded URLs.
The proxy forwards only normalized `/v1/` API paths; it does not expose the
private metrics scrape endpoint. The OpenAPI spec remains available directly
through nginx at `/openapi.json`.

### Realtime and polling

The browser opens the feed at `/v1/ws/feed` on the dashboard's own origin,
using `wss:` for HTTPS and `ws:` for HTTP, with the same session cookies.
The supplied nginx configuration forwards WebSocket upgrades to the controller.
Access the Compose stack through nginx (port 80, or your HTTPS ingress) for
realtime updates. A custom ingress must forward `/v1/ws/feed` upgrades and
preserve authentication; see [the nginx example](../../configs/nginx.conf).

Next.js by itself cannot upgrade this connection: this includes `bun run dev`,
`bun run start` and the standalone dashboard container accessed without nginx.
`PREFIXD_API` configures the server-side HTTP API proxy, not a browser WebSocket
destination. Setting it does not add a feed upgrade route to Next.js.

The status at the right of the top bar combines the feed with the age of the last successful API
response, measured from browser receipt:

| Status | Meaning |
| --- | --- |
| **Connecting** | No API response yet, for up to 15 seconds after the page opens. |
| **Connected** | The feed is connected and an API response arrived within 15 seconds. |
| **Polling** | The feed is unavailable and an API response arrived within 15 seconds. |
| **Stale** | No API response for more than 15 seconds, for example while requests hang. |
| **No answer** | No API response for more than 15 seconds and the latest request failed. |

While the status is **Stale** or **No answer**, every dashboard page also shows
a notice with the time of the last update, because lists, counts and expiry
times on screen have not refreshed. A connected feed never shows **Connected** over
failing requests for more than 15 seconds: a failure after a recent success
keeps the current status until that success is 15 seconds old, so **Connected** and
**Polling** do not prove that the latest request succeeded. Select the status for the time of the last update, the
state of the speaker, routers, database and automation, and the feed
requirements. Failed handshakes, including ones pending
for 10 seconds, switch to polling while the feed keeps retrying, at most 30
seconds apart, for as long as the page is open. A hidden tab does not reconnect;
returning to it starts another attempt. Network and authentication
failures can also interrupt a correctly proxied feed; browsers do not expose
the failed handshake's HTTP status to the dashboard, so it retries a refused
upgrade too. An ended session stops the feed when the next API request is
refused and the dashboard returns to the login page; wall mode stays and says
**Signed out**. After an interruption, the dashboard refreshes the data the feed covers once.

HTTP polling remains active in both modes. While the tab is visible and the API
is reachable, mitigations (list and detail), events, stats, health and signal
groups (including loaded paginated groups) refresh every 5 seconds. POPs,
time series and signal sources refresh every 30 seconds; configuration and
operator pages refresh on focus or explicit actions. Hidden or offline tabs
pause periodic refresh, and failed API requests retain their page's error state.
A failed read retries for as long as its page is open, after 5 to 10 seconds at
first and at most 30 seconds later, so a page recovers without a reload when the
controller returns. Its error stays on screen until a read succeeds. A hidden
tab sends no retries and reads each failed item once when you return to it. A
documented refusal, such as `403 forbidden` or `404 not_found`, is not retried
until you return to the tab, retry or reload.
A fresh status reflects only the dashboard's API responses; it does not prove
router enforcement. Live event toasts are unavailable without the feed, and
polling does not replay missed notifications.

### A shared screen on the wall

Wall mode shows the Live view on a whole screen, in letters that can be read
from across a room: the traffic, the attacks and the rules, with the most urgent
first. It has no menu and nothing on it changes anything. Open it with **Wall
mode** at the top of **Live**, from Search, or directly:

```text
https://prefixd.example.net/?view=live&wall=1
```

It follows the theme of the browser, which is dark unless someone chose another.
Add `&theme=light` or `&theme=dark` to set it for this screen only. `Esc` or
**Leave wall mode**, which appears when the pointer moves, goes back to Live.

For a screen that runs for weeks:

- Sign in with an account that has only the **Viewer** role. Anyone at the
  keyboard can leave wall mode and then has the rights of that account.
- Start the browser in its kiosk mode with the address above, for example
  `chromium --kiosk <address>`. After a prefixd upgrade the page loads itself
  again, at most once an hour, and a browser that is in full screen only through
  the button leaves it then.
- A sign-in lasts at most 30 days, also while the page is in use. Then the screen
  says **Signed out**. After the next sign-in the browser returns to the wall.
- Turn off the screen saver and the sleep settings of the computer and of the
  display. Over HTTPS the page also asks the browser to keep the screen on; over
  plain HTTP browsers do not offer that. Also turn off the memory saver of the
  browser, or exclude the address from it.

If the controller does not answer, or an answer is more than 15 seconds old, a
message covers the middle of the screen with the time of the last good data. The
screen recovers without help.

### Docker Compose

The dashboard container uses the `PREFIXD_API` environment variable to locate the backend:

```yaml
dashboard:
  build: ./frontend
  environment:
    - PREFIXD_API=http://prefixd:8080  # Docker service name (internal)
```

The controller services set `PREFIXD_API=http://127.0.0.1:8080` too, so
`prefixdctl` run with `docker compose exec` reaches the controller's own
listener without `--api`.

### Remote Deployment

When deploying to a remote server, ensure:

1. The dashboard container can reach the prefixd container (same Docker network)
2. Users access the dashboard via the server's IP/hostname on port 80 (through nginx)
3. The browser never connects directly to the backend - all API calls are proxied through nginx

The shipped `configs/prefixd.yaml` and `configs/prefixd-gobgp.yaml` set
`http.secure_cookies: false` because this quickstart serves plain HTTP on port
80, and browsers do not send a Secure cookie over HTTP. Remove that line once
browsers use HTTPS; see [HTTPS via nginx](#https-via-nginx-recommended-for-production).

From your workstation, open `http://your-server` in a browser.

### Clipboard on Plain HTTP

Browsers only allow clipboard writes from a **secure context**. Chrome reports
`clipboard-write: denied` for plain-HTTP origins other than `localhost` and
ignores the copy request, so the dashboard's copy buttons (incident report,
FlowSpec rule, webhook endpoint) fail there — they show a "Copy failed —
clipboard unavailable" toast rather than pretending to succeed.

Serve the dashboard over HTTPS (see `configs/nginx.conf` and `docs/adr/005-*.md`)
to enable clipboard actions in production. `http://localhost` also works for
local development.

### Local Development (Outside Docker)

For frontend development without Docker:

```bash
cd frontend
export PREFIXD_API=http://localhost:8080
bun run dev
```

The dev server uses the **Polling** fallback described above because Next.js
cannot upgrade `/v1/ws/feed`. To test the live feed, open the Compose stack
through nginx at `http://localhost` (port 80).

---

## Signal Adapters (Detector Integration)

prefixd accepts signals five ways:

1. **Generic API** (`POST /v1/events`, or `POST /v1/events/batch`) — any detector that can POST JSON
2. **Alertmanager webhook** (`POST /v1/signals/alertmanager`) — native Alertmanager v4 payload
3. **FastNetMon webhook** (`POST /v1/signals/fastnetmon`) — native FastNetMon JSON payload
4. **Named webhook adapters** (`POST /v1/signals/webhook/{name}`) — arbitrary JSON mapped by a `webhook_adapters` entry in `correlation.yaml`; see [generic webhooks](detectors/generic-webhook.md)
5. **Corroborating signals** (`POST /v1/signals/corroborator`) — sources without a victim IP that only corroborate open signal groups; see [corroborating signals](detectors/corroborating-signals.md)

The detector adapters translate detector-native payloads into prefixd events and feed them through the full pipeline (correlation → policy → guardrails → announce). A ban whose signal group is below the effective source count or confidence threshold is recorded with `status: awaiting_corroboration` and a `reason`, and creates no rule. Corroborating signals create no event; they only add confidence to open signal groups.

### Alertmanager Setup

Add a webhook receiver to your Alertmanager config, and select attack alerts with
a label of your own rather than `severity`:

```yaml
# alertmanager.yml
receivers:
  - name: prefixd
    webhook_configs:
      - url: "http://prefixd.internal/v1/signals/alertmanager"
        send_resolved: true   # Withdraws on resolve; reports_end needs it too
        http_config:
          authorization:
            type: Bearer
            # An ingest token bound to `alertmanager`, mode 0400
            credentials_file: /etc/alertmanager/prefixd.token

# Merge into the existing route tree and put it before broader routes. An alert
# that matches goes only here; add `continue: true` to notify others as well.
route:
  routes:
    - matchers:
        - prefixd_attack="true"
      receiver: prefixd
      group_by: ['victim_ip', 'vector']
      group_wait: 1s
      group_interval: 15s
```

Attack alert rules set the `prefixd_attack: "true"`, `victim_ip` and `vector`
labels. Grouping by both attack labels with short `group_wait` and
`group_interval` stops Alertmanager's defaults (30 seconds and 5 minutes) from
holding back another victim's alert for up to five minutes.

The endpoint accepts Alertmanager's version `"4"` and Grafana's webhook contact
point version `"1"`, and refuses any other version with `400`. On both versions,
a resolved alert keeps its own ID and closes every open firing of the same
source, POP, address and `fingerprint` started at or before its end time, even
when its own firing is not stored (`startsAt` on version `"4"`; `endsAt`,
counted as now when in the future and never earlier than `startsAt`, on version
`"1"`). Grafana data-source health alerts with `rulename` and outage/edit state
reasons are ignored. See [Grafana Alerting webhook](detectors/grafana.md) for
the required Grafana setup.

The adapter maps Alertmanager fields to prefixd events:

| Alertmanager Field | Maps To | Notes |
|--------------------|---------|-------|
| `labels.victim_ip` | `victim_ip` | Required; `labels.instance` and annotations are not read |
| `labels.vector` | `vector` | Required; `labels.alertname` is not read |
| `labels.severity` | `confidence` | critical=0.9, warning=0.7, info=0.5 |
| `annotations.bps`, `annotations.pps` | Traffic metrics | Optional; plain integers only, such as `"5000000000"`. Any other value, such as `5G`, `1.5e9` or `100.0`, counts as missing and never reaches a playbook's [`min_bps` or `min_pps`](../reference/configuration.md#match-criteria) |
| `fingerprint` and `startsAt` | Dedup key | Both required; one key per firing, shared by firing and resolved notifications |

An alert without `labels.victim_ip` or `labels.vector` is not an attack report.
Its own result is `status: "error"` with `code: "validation_failed"` and a
message naming the missing label. It creates no event or rule, leaves other
alerts in the batch processed, and returns HTTP 200, so Alertmanager does not
resend it.

Resolved alerts (status=`resolved`) withdraw mitigations whose last creating or
extending event belongs to that firing, found by `fingerprint` and `startsAt`. A
resolve missing `labels.victim_ip` or `labels.vector` reads the missing values
from the stored firing, so a mitigation opened by an earlier release from
`labels.instance` or `labels.alertname` still ends. A delayed resolve leaves a
newer firing's mitigation intact. See the [API reference](../reference/api.md#alertmanager-webhook)
for validation and replay behavior.

### FastNetMon Setup

Install the bundled notify script, `scripts/prefixd-fastnetmon.sh`, with an
ingest token bound to `fastnetmon` in a 0400 token file; see
[FastNetMon](detectors/fastnetmon.md). The script posts each ban and unban to
`/v1/events` and passes the token to curl on stdin, so it never appears on a
command line. An unban names the victim, so the ingest token needs no read or
withdraw access. Never put a token in `notify_script_args`, where any local
user can read it from the process list. A sender that posts to
`/v1/signals/fastnetmon` directly needs an ingest token bound to `fastnetmon`
(`fastnetmon-hostgroup` for hostgroup alerts) in `Authorization: Bearer`.
FastNetMon Advanced's native web callback cannot send one, so it needs a
localhost relay that adds the token; see
[credential delivery per detector](../adr/034-source-bound-api-tokens.md#13-credential-delivery-per-detector).

The adapter classifies the attack vector from the traffic breakdown (UDP/SYN/ICMP/TCP) and maps `action` to confidence:

| FastNetMon Action | Confidence |
|-------------------|------------|
| `ban` | 0.9 |
| `partial_block` | 0.7 |
| `alert` | 0.5 |
| `unban` | Withdraws mitigation |

### Multi-Signal Correlation

When [correlation](../reference/configuration.md#correlation) is enabled, events from multiple adapters targeting the same (victim_ip, vector) within a time window are grouped into a signal group. Set `min_sources: 2` to require corroboration before triggering mitigation:

```yaml
# configs/correlation.yaml
enabled: true
min_sources: 2
window_seconds: 300
sources:
  fastnetmon:
    weight: 1.0
    reports_end: true
  alertmanager:
    weight: 0.8
    reports_end: true
```

[`reports_end`](../reference/configuration.md#open-attacks) shows an attack as
open until its detector ends it, renews a qualifying live FlowSpec rule up to
its limits, and alerts when the attack has no rule.

An event that leaves its group below the effective thresholds is still recorded, with status `awaiting_corroboration` and a `reason` naming the failed comparisons; a later event that meets them has its own outcome. See [ADR 018](../adr/018-multi-signal-correlation-engine.md) and [ADR 019](../adr/019-signal-adapter-architecture.md) for design rationale.

---

## GoBGP 4.10.0 Setup

The GoBGP controller contract is qualified against the pinned 4.10.0 image
below. Other versions require their own lifecycle, read-back and restart checks.

### Docker GoBGP profile

`docker compose --profile gobgp up -d --pull always --no-build` selects the pinned GoBGP image
in `docker-compose.yml`. Its binary reports 4.10.0; the third-party OCI image
revision identifies its image-build repository, not an upstream source
attestation. GoBGP and the controller share the network of a third container,
`gobgp-net`, and the controller uses only the loopback management listener. BGP
port 179 is published; management port 50051 is not. GoBGP can restart, crash or
be replaced by itself. The controller stays connected to PostgreSQL and the
dashboard, and announces its active rules again within one reconciliation
interval:

```bash
docker compose --profile gobgp restart gobgp
```

`gobgp-net` only holds the network. Set ports, addresses and extra networks for
GoBGP on that service. Restart it through Compose, which then restarts GoBGP and
the controller too; a plain `docker restart prefixd-gobgp-net` leaves both
without a network. Restart it only when needed. On a direct Linux TCP
connection, PostgreSQL normally detects a lost controller in about 25 seconds
on idle pool sessions (10 seconds idle, then three probes 5 seconds apart).
The controller also sets a 25-second TCP user timeout for unacknowledged
server data and a 25-second ceiling for idle transactions. Shorter limits
still apply. None of these cancels a running query after 25 seconds. A proxy
that keeps acknowledging traffic needs its own client disconnect policy.

The published port suits iBGP and IPv4 eBGP routers several hops away. For eBGP
across hops, set multihop on both sides. Add a neighbor to `configs/gobgp.conf`
and put this inside it:

```toml
  [neighbors.ebgp-multihop.config]
    enabled = true
    multihop-ttl = 10
```

rustbgpd has no such setting, because it never lowers its TTL; only the router
needs multihop there.

### GoBGP next to the router

An eBGP router on the host's own subnet sends TTL 1 and cannot use the
published port. For rustbgpd, use the
[router overlay](../tutorials/quickstart.md#peer-with-a-router). That overlay
does not cover GoBGP: the controller shares its network, and on the host's
network it could not resolve `postgres` and its HTTP port 8080 would be open on
the host. For an IPv4 session, set multihop on both sides as above. For IPv4
and IPv6 without multihop, give GoBGP its own address on the router's subnet:

```yaml
# docker-compose.override.yml
services:
  gobgp-net:
    ports: !reset []
    networks:
      default:
        aliases: [prefixd]
      router:
        ipv4_address: 198.51.100.11
        ipv6_address: "2001:db8:0:10::11"
networks:
  router:
    driver: macvlan
    driver_opts:
      parent: eth1   # host interface on the router's subnet
    enable_ipv6: true
    ipam:
      config:
        - subnet: 198.51.100.0/28
          gateway: 198.51.100.14
        - subnet: "2001:db8:0:10::/64"
          gateway: "2001:db8:0:10::e"
```

The address must be free, and the router peers with it instead of the host's
address. If `.env` sets `COMPOSE_FILE`, add this file to that list. The
controller's HTTP port 8080 also answers on that address, and the host's
firewall does not filter it; API authentication still applies. The host itself
cannot reach a macvlan address, and a virtual machine's hypervisor must allow a
second MAC address on the port.

### GoBGP Configuration

Add a neighbor to `configs/gobgp.conf`:

```toml
[global.config]
  as = 65010
  router-id = "10.11.0.10"
  port = 179

# Peer with edge router
[[neighbors]]
  [neighbors.config]
    neighbor-address = "10.0.0.1"
    peer-as = 65000
  
  # IPv4 FlowSpec
  [[neighbors.afi-safis]]
    [neighbors.afi-safis.config]
      afi-safi-name = "ipv4-flowspec"
  
  # IPv6 FlowSpec (optional)
  [[neighbors.afi-safis]]
    [neighbors.afi-safis.config]
      afi-safi-name = "ipv6-flowspec"
```

### Verify GoBGP

```bash
# Check peer status
docker compose exec gobgp gobgp neighbor

# Check FlowSpec RIB
docker compose exec gobgp gobgp global rib -a ipv4-flowspec
docker compose exec gobgp gobgp global rib -a ipv6-flowspec
```

### Bare Metal GoBGP

Install a verified upstream release and check its published checksums. The
container receipt does not qualify a separately installed binary.

```bash
# Verify the separately installed binary before qualification.
gobgpd --version  # This guide's pinned container reports 4.10.0.

# Keep unauthenticated management confined to the controller's local namespace.
sudo gobgpd -f /etc/gobgp/gobgp.conf --api-hosts=127.0.0.1:50051 \
  --pprof-disable --metrics-path=
```

---

## Router Configuration

Do not use accept-all FlowSpec import policies in production. Every receiving router session toward prefixd's speaker should:

- restrict imported FlowSpec destination prefixes to host routes (`/32` IPv4, `/128` IPv6) inside your own customer prefixes by default (widen only if you enable manual destination CIDRs, detector prefix rules, source-only rules or scrubber diversion return rules);
- set BGP prefix/route limits slightly above `quotas.max_active_per_pop` (default `200`, for example `250`) and know what your router does at the limit: closing the session withdraws every active rule at once, and dropping later rules leaves prefixd reporting rules the router does not have;
- exclude management and scrubber-return interfaces from FlowSpec enforcement;
- disable [RFC 8955](https://www.rfc-editor.org/info/rfc8955) unicast validation **only** on the dedicated session to your trusted prefixd speaker ([RFC 9117](https://www.rfc-editor.org/info/rfc9117));
- keep blackhole (RTBH) routes in separate import policies or terms, strictly host-only, matching `65535:666` ([RFC 7999](https://www.rfc-editor.org/info/rfc7999)).

We publish configuration to paste only for a router we have tested. See [Router Import Recipes](../reference/vendors.md#router-import-recipes):

- [Juniper Junos](../reference/vendors.md#juniper-junos--guarded-recipe) — step-by-step [Juniper guide](juniper.md), and a guarded recipe tested on a virtual router with prefixd 0.30.0 and rustbgpd 0.88.0 ([receipt](../reference/qualification/junos-end-to-end-2026-12-20.md); hardware unproven; historical GoBGP-only report in [Tested Environments](../reference/vendors.md#juniper--reported-gobgp-lab))
- [Cisco IOS XR](../reference/vendors.md#cisco-ios-xr--import-checklist-no-tested-recipe) — checklist only, not tested
- [Arista EOS](../reference/vendors.md#arista-eos--import-checklist-no-tested-recipe) — checklist only, not tested
- [Nokia SR OS](../reference/vendors.md#nokia-sr-os--no-recipe-provided-untestable) — no recipe provided (untestable without SR-SIM); SR Linux does not support FlowSpec
- [FRR (control-plane interop lab)](../reference/vendors.md#frr--verified-control-plane) — dated CI receipts for rustbgpd and GoBGP

> **Junos address-family matching note:** The address families configured on the router and on the speaker must match. Open Message Error subcode 7 was seen when a Junos neighbor configured only `family inet flow` peered with GoBGP advertising `inet-unicast`; with rustbgpd and all four families configured on the router (see the [guarded Junos recipe](../reference/vendors.md#juniper-junos--guarded-recipe)), this did not happen. When running GoBGP with a FlowSpec-only Junos neighbor, advertise only the configured FlowSpec families.

---

## PostgreSQL Setup

### Docker (Included)

`scripts/compose-bootstrap.sh env rustbgpd` (or `gobgp`) selects PostgreSQL
18 on a fresh project. For manual setup, put `PREFIXD_POSTGRES_MAJOR=18` in
`.env` before starting. Without that line Compose selects 16, including for
a password-only manual setup. Keep the line with the project, not in your shell.

| Major | Named volume | Data directory |
| --- | --- | --- |
| 16 | `postgres-data` | `/var/lib/postgresql/data` |
| 18 | `postgres18-data` | `/var/lib/postgresql/18/docker` |

18 mounts the parent `/var/lib/postgresql`. Both versions also inspect the
volumes read-only before startup. Keep `docker-compose.postgres.yml` and
`scripts/postgres-guard.sh` with `docker-compose.yml`. The templates pin
both images so checkout updates bring minor fixes without changing majors.
16 stays supported through its [last upstream release](https://www.postgresql.org/support/versioning/)
on November 9, 2028. [Move an existing 16 database](upgrading.md#postgresql-16-to-18)
before then. Changing the selector alone does not transfer data.

Existing clusters can keep their bind mounts and `PGDATA`. Only mounts at or
below `/var/lib/postgresql` or the configured `PGDATA` count as PostgreSQL
storage; an init script, certificate or configuration file does not. If an
override changes PostgreSQL storage, bootstrap requires the password in `.env`
and leaves an absent major selector unset (16). For a new installation with
custom storage, choose the major explicitly and mount the **same directory twice**: for
16, at `/var/lib/postgresql/data` and read-only at `/pg16`; for 18, at
`/var/lib/postgresql` and read-only at `/pg18`. Keep the opposite major's
read-only mount, too. Use the default `PGDATA` and no nested mounts during
initialization or restore. Keep both read-only views pointed at the real
storage before switching majors so the guard can see the other cluster.

There is no default password: Compose refuses to start until `.env` sets
`POSTGRES_PASSWORD`. `scripts/compose-bootstrap.sh env rustbgpd` (or `gobgp`)
writes a random one, mode 0600, on a fresh checkout, and records that profile
as `COMPOSE_PROFILES`. PostgreSQL keeps the password its data volume was
created with, so changing the variable later locks the controller out until
you also change it in the database.

### External PostgreSQL

```sql
-- Create user first, then database owned by it (required on PostgreSQL 15+
-- so migrations can create tables in the public schema)
CREATE USER prefixd WITH PASSWORD 'secure-password';
CREATE DATABASE prefixd OWNER prefixd;
```

Configure in `prefixd.yaml`:

```yaml
storage:
  connection_string: "postgres://prefixd:secure-password@postgres.internal:5432/prefixd"
```

Check the [PostgreSQL connection budget](../reference/configuration.md#postgresql-connection-budget)
for active and standby controllers before setting server or pooler limits.

### High Availability

For production:

1. Use PostgreSQL with streaming replication
2. If you pool connections (PgBouncer), use session mode; see below
3. Regular backups
4. Monitor replication lag

### Controller fence connection

Each active controller holds a PostgreSQL session advisory lock on one dedicated
connection, opened from the same connection string as its pool, so that a
second controller for the same POP and speaker target stays in standby. Session
locks belong to the server session. **Connect directly or through a session-mode
pooler.** PgBouncer transaction pooling hands the session to other clients and
breaks the lock. The fence session sets server-side TCP keepalives so
PostgreSQL releases a crashed host's lock within about 25 seconds; keep
keepalive probes open between the controller and the database. See
[controller fence and rolling deploys](upgrading.md#controller-fence-and-rolling-deploys).

Load balancers and detector routing must health-check `GET /v1/ready`, which
returns `200` only on the controller that holds the fence, and `503` in standby
or while draining after a shutdown signal. Set the readiness check interval
shorter than `shutdown.drain_timeout_seconds` so traffic moves off a draining
controller before it exits. `GET /v1/health` is liveness and stays `200` on a
standby or draining controller, so routing by it can deliver detector events to
a controller that refuses them with `503`. Both Compose controller services
probe `/v1/ready`, so `docker compose ps` reports a standby or draining
controller as unhealthy; Docker does not restart it from that check.

---

## Database Migrations

### How Migrations Work

prefixd applies database migrations automatically on startup. A start reads the
versions recorded in `schema_migrations` and applies only the ones the database
is missing, so startup cost does not grow with the migration history and a
restart never re-runs a recorded backfill.

- The check-and-apply sequence holds a PostgreSQL advisory lock. Two controllers
  starting at once migrate once; the second waits for the first and then finds
  nothing to do. A start that waits more than 5 minutes fails instead of
  hanging, and reports that another instance is migrating.
- Each missing version runs in its own transaction together with its tracking
  row, with `lock_timeout` set to 2 seconds per attempt, so queries queued
  behind its `ACCESS EXCLUSIVE` request wait a bounded time. A migration still
  blocked after 5 attempts with backoff, about 20 seconds, rolls back and fails
  the start with its version and name; see
  [database schema version and downgrade](upgrading.md#database-schema-version-and-downgrade)
  for finding the blocking session.
- A database recording a version newer than the binary knows refuses to start.
  An older binary can reannounce a requested deletion against a newer schema.
  Releases up to 0.27.0 have no such check; a release that adds a migration
  states in its upgrade notes whether a rolling replacement is safe.
- A database created before version tracking existed, whose
  `schema_migrations` is absent or empty, replays migrations 1-3, whose
  statements are all `IF NOT EXISTS`, and then applies the rest. Stored
  events, mitigations, pending withdrawals and audit history are not rewritten.

Migration files keep their `IF NOT EXISTS` guards so a retried or replayed
version stays safe, but a recorded version is not run again.

Applied migrations are tracked in the `schema_migrations` table:

```sql
SELECT * FROM schema_migrations ORDER BY version;
-- version | name                | applied_at
-- --------+---------------------+---------------------
--       1 | initial                  | 2026-01-15 10:00:00
--       2 | operators_sessions       | 2026-01-15 10:00:00
--       3 | raw_details              | 2026-01-28 12:00:00
--       4 | schema_migrations        | 2026-02-20 10:00:00
--       5 | acknowledge              | 2026-03-18 14:37:00
--       6 | notification_preferences | 2026-03-18 14:37:00
--       7 | signal_groups            | 2026-03-19 18:00:00
```

### Check Migration Status

```bash
# Via CLI
DATABASE_URL=postgres://prefixd:pass@localhost:5432/prefixd prefixdctl migrations

# Via SQL
docker compose exec postgres psql -U prefixd -c \
  "SELECT version, name, applied_at FROM schema_migrations ORDER BY version"
```

### Adding New Migrations

1. Create `migrations/NNN_description.sql` with `IF NOT EXISTS` guards
2. Add it, with its version and name, to the list in `src/db/migrate.rs`
3. The next prefixd startup will apply and record it

Keep the list append-only: a released entry keeps its version and SQL text,
because databases have already recorded it.

### Rollback

Migrations are forward-only. A database that recorded a newer version refuses
an older binary that carries the check, but releases up to 0.27.0 do not, so
after a release that added a migration, do not start the previous binary
against the migrated database. To roll back:

1. Stop prefixd
2. Restore from a database backup taken before the upgrade
3. Start the previous prefixd version

Always take a database backup before upgrading. See [Upgrade Guide](upgrading.md).

---

## Bare Metal Deployment

### Build from Source

```bash
# Install Rust
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh

# Build
cargo build --release

# Install
sudo cp target/release/prefixd /usr/local/bin/
sudo cp target/release/prefixdctl /usr/local/bin/
```

### Directory Structure

The shipped unit runs prefixd as the `rustbgpd` user, the account rustbgpd's
own `examples/systemd/rustbgpd.service` uses. Create that user as its unit
describes, then:

```bash
sudo mkdir -p /etc/prefixd
sudo cp configs/*.yaml /etc/prefixd/
sudo chown -R rustbgpd:rustbgpd /etc/prefixd
```

prefixd accepts rustbgpd's socket only in a directory that is mode 0700 and
owned by its UID. rustbgpd's unit creates `/var/lib/rustbgpd` with
`StateDirectory=`, and systemd resets it to `StateDirectoryMode=` (0755 by
default) on every start, so a `chmod` does not last. The release tarball for
your architecture carries the units under `systemd/`. Unpack it and install the
[`prefixd.conf`](../../dist/systemd/rustbgpd.service.d/prefixd.conf) drop-in for
rustbgpd, which sets `StateDirectoryMode=0700` (use
`prefixd-linux-arm64.tar.gz` on arm64):

```bash
tar -xzf prefixd-linux-amd64.tar.gz systemd
sudo install -D -m 0644 systemd/rustbgpd.service.d/prefixd.conf \
  /etc/systemd/system/rustbgpd.service.d/prefixd.conf
```

### Systemd Service

The release tarball ships the unit as
[`systemd/prefixd.service`](../../dist/systemd/prefixd.service). Unpack it and
install the unit (use `prefixd-linux-arm64.tar.gz` on arm64):

```bash
tar -xzf prefixd-linux-amd64.tar.gz systemd
sudo install -m 0644 systemd/prefixd.service /etc/systemd/system/prefixd.service
```

Releases through v0.30.0 have no units in the tarball; use `dist/systemd/` from
that release's source checkout.

Keep local changes in a drop-in (`sudo systemctl edit prefixd`) and leave the
installed unit as shipped, so an upgrade can replace it. See
[Systemd units in the release tarball](upgrading.md#systemd-units-in-the-release-tarball).

It starts after `network-online.target`, `postgresql.service` and
`rustbgpd.service`. The speaker is ordered, not pulled in, so enable
`rustbgpd.service` as well. The unit keeps `NoNewPrivileges`,
`ProtectSystem=strict`, `ProtectHome` and `PrivateTmp`. Only `/etc/prefixd` is
writable, because dashboard and API saves rewrite `playbooks.yaml`,
`alerting.yaml` and `correlation.yaml` there.

rustbgpd's shipped unit uses `--runtime-state-dir /var/lib/rustbgpd`, so its
implicit owner-only gRPC socket is `/var/lib/rustbgpd/grpc.sock`. Point prefixd
at it before the first start; changing the socket path later changes the
persistent speaker target (see the [upgrade guide](upgrading.md)):

```yaml
bgp:
  backend: rustbgpd
  rustbgpd:
    endpoint: "unix:///var/lib/rustbgpd/grpc.sock"
```

The [UDS client](../reference/speaker-backends.md#rustbgpd-configuration)
requires the socket and its directory to belong to the controller's own UID and
the server to run as that UID, so the unit sets `User=rustbgpd`. A shared group
does not pass these checks. Running as the same user means prefixd can read
rustbgpd's configuration, state and credentials; `ProtectSystem=strict` only
keeps them read-only. Operators who need the two isolated should use the
[remote mTLS](../reference/speaker-backends.md#remote-mtls) endpoint instead of
the socket. The implicit socket needs no bearer
token; a listener that declares `token_file` also needs `bearer_token_env` in
prefixd.

Secrets go in `/etc/default/prefixd`, outside the writable `/etc/prefixd`, so
the service user cannot replace them. systemd reads the file as root before it
drops privileges, so it can stay root-only. Create it empty; API tokens are
minted in the database after the first start, not passed through the
environment:

```bash
sudo sh -c 'umask 077; touch /etc/default/prefixd'
```

Alert destination variables named by `*_env` keys go in the same file; see
[alerting](alerting.md#pass-variables-with-systemd).

```bash
sudo chown root:root /etc/default/prefixd
sudo chmod 0600 /etc/default/prefixd
sudo systemctl daemon-reload
sudo systemctl enable --now rustbgpd prefixd
```

For [GoBGP](#bare-metal-gobgp) (`bgp.backend: gobgp`), add the shipped
[`gobgp.conf`](../../dist/systemd/prefixd.service.d/gobgp.conf) drop-in from
the unpacked tarball. It orders prefixd after `gobgpd.service` and runs it as a
separate `prefixd` user, which then owns `/etc/prefixd`:

```bash
sudo useradd --system --home-dir /nonexistent --shell /usr/sbin/nologin prefixd
sudo chown -R prefixd:prefixd /etc/prefixd
sudo install -D -m 0644 systemd/prefixd.service.d/gobgp.conf \
  /etc/systemd/system/prefixd.service.d/gobgp.conf
sudo systemctl daemon-reload
sudo systemctl enable prefixd
# restart, not start: a running prefixd keeps its old user until restarted.
sudo systemctl restart prefixd
```

#### Restart behavior

`Restart=on-failure` restarts prefixd five seconds after a crash or failed
start. A `systemctl stop` stays stopped. While prefixd is down, TTL expiry,
reconciliation and unleased cleanup need the running controller; a rustbgpd
lease can remove leased rules without it. What each rule kind, speaker and
setting leaves at the speaker is in the
[controller stop and failure behavior table](../reference/speaker-backends.md#controller-stop-and-failure-behavior).
Monitor controller availability separately from BGP session health.

---

## TLS Configuration

### Self-Signed Certificates

```bash
# Generate CA
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out ca.key
openssl req -x509 -new -key ca.key -sha384 -days 3650 \
  -out ca.crt -subj "/CN=prefixd-ca"

# Generate server cert
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out server.key
openssl req -new -key server.key -out server.csr -subj "/CN=prefixd"
openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key \
  -CAcreateserial -out server.crt -days 365 -sha384
```

Use P-384 ECDSA, as here, or RSA-3072 keys for the CA, the server and mTLS client
certificates. Avoid P-256; see
[native TLS policy](../reference/configuration.md#native-tls-policy).

### Configure TLS

```yaml
http:
  listen: "0.0.0.0:8443"
  tls:
    cert_path: "/etc/prefixd/server.crt"
    key_path: "/etc/prefixd/server.key"
    ca_path: "/etc/prefixd/ca.crt"  # Required for auth.mode: mtls
  auth:
    mode: mtls
```

The native listener accepts only TLS 1.3. It offers post-quantum key exchange
(X25519MLKEM768, SecP256r1MLKEM768 and MLKEM1024) and negotiates it with any
client that prefers it; other TLS 1.3 clients use P-384. Clients need TLS 1.3,
which OpenSSL 1.1.1 and later provide, and either ML-KEM or P-384. See
[native TLS policy](../reference/configuration.md#native-tls-policy).
The controller's own connections to rustbgpd, identity providers, alert
destinations and scrubbers have their own policy; see
[outbound connections](../reference/configuration.md#outbound-connections).

### HTTPS via nginx (Recommended for Production)

The most common production setup terminates TLS at nginx. This keeps certificate
management in one place and leaves the internal Docker network unencrypted.
[`configs/nginx-https.conf`](../../configs/nginx-https.conf) is the shipped
configuration for this stack. It serves TLS 1.3 with HTTP/2, sends HSTS,
redirects HTTP to HTTPS, proxies the dashboard, API and WebSocket feed, keeps
the callback query out of logs with `Referrer-Policy: no-referrer`, exposes
`/openapi.json`, and blocks `/metrics` on the public ingress. It answers as the
default server with `server_name _`; set a `server_name` when other sites share
the nginx instance.

Its locations match [`configs/nginx.conf`](../../configs/nginx.conf) apart from
HTTPS-only directives; `scripts/check-nginx-locations.py` checks that they stay
aligned. The dashboard ends API requests itself: 60 seconds by default, 60
seconds plus 3 seconds per target, up to 290 seconds, for a bulk withdrawal, and
70 seconds for an alert destination test. Its server-side `/api/prefixd/` proxy
handles upstream timeouts and recovery as follows:

- Response-header limits sit above the browser deadlines: 25 seconds per `GET`
  or `HEAD` attempt, 65 seconds for ordinary writes, 75 seconds for alert
  destination tests, and 300 seconds for bulk withdrawals.
- Once response headers arrive, the proxy clears its timer so slow response
  bodies can finish streaming; only the client's deadline or disconnect ends the
  transfer and closes the upstream connection.
- Idempotent `GET` and `HEAD` requests retry once on a new connection on
  transport or header-timeout failures. Writes and the single-use OIDC callback
  (`/v1/auth/oidc/callback`) are never retried; failed writes answer `504` or
  `502` with an unknown-outcome message.
- The shipped dashboard image sets `BUN_CONFIG_DNS_TIME_TO_LIVE_SECONDS=0` so a
  recreated controller container with a new address is re-resolved promptly.

The WebSocket route (`/v1/ws/feed`) goes directly to the controller through
nginx and keeps the long read timeout for the live event feed. The
`/api/prefixd/` and `/v1/` locations
use a 600-second read timeout so nginx does not cut those requests off first and
can still bound other clients. If you keep your own nginx configuration, add the
`/api/prefixd/` location with the same read timeout; otherwise large bulk
withdrawals are cut off after the proxy's 60-second default and shown as
unknown. Splitting the WebSocket route is optional for your own configuration.

[`docker-compose.https.yml`](../../docker-compose.https.yml) enables the
example. It replaces the nginx configuration, publishes HTTPS and HTTP on
`${PREFIXD_HTTPS_PORT:-443}` and `${PREFIXD_HTTP_PORT:-80}`, mounts
`.prefixd/tls/server.crt` and `.prefixd/tls/server.key` at `/etc/nginx/ssl/`,
and loads `.prefixd/oidc.env` when present. Enable it in `.env`:

```dotenv
COMPOSE_FILE=docker-compose.yml:docker-compose.https.yml
```

If `.env` already sets `COMPOSE_FILE`, append `:docker-compose.https.yml` to
that line instead, and list an existing `docker-compose.override.yml` last:
Compose reads only the files on that line. The overlay uses Compose's raw
`env_file` format, which requires Docker Compose 2.30.0 or later; older Compose
refuses the file. `.prefixd/oidc.env` is optional for HTTPS without directory
sign-in. When `http.auth.oidc` is configured and the file is missing, `prefixd
--check` and startup refuse the missing secret.

Replace `.prefixd/tls/server.crt` and `.prefixd/tls/server.key` with a CA-issued
certificate and key for the dashboard hostname, or change the paths in the
overlay. For a local trial, the [Compose sign-in
walkthrough](oidc.md#compose-install-step-by-step) generates a self-signed P-384
pair there. `.prefixd` is ignored by Git. The HTTP redirect assumes HTTPS on
port 443; update `configs/nginx-https.conf` if moving HTTPS to another port.
Once browsers reach prefixd over HTTPS, delete `secure_cookies: false` from
`configs/prefixd.yaml` (or `configs/prefixd-gobgp.yaml` for the GoBGP profile)
and restart the controller, so session cookies carry the `Secure` attribute.

With nginx built against OpenSSL 3.5 or later, `configs/nginx-https.conf`
matches the native listener: TLS 1.3 only, the same key exchange groups, and
OpenSSL's default TLS 1.3 cipher suites, which are the same three suites. Check
the OpenSSL version with `nginx -V`. An older OpenSSL does not know the ML-KEM
groups and nginx refuses to start with them; use `ssl_ecdh_curve secp384r1;`
until you can upgrade. That keeps P-384 but offers no post-quantum key exchange,
so it does not match the native listener. FIPS-mode clients can use
SecP256r1MLKEM768 or P-384. TLS 1.3 needs OpenSSL 1.1.1 or later. `ssl_ciphers`
applies only to TLS 1.2 and earlier, so the configuration omits it.

> **Let's Encrypt**: For automated certificate renewal, use certbot with the nginx plugin or mount certificates from an external certbot container.

### Keep the SSO callback out of proxy logs

With [directory sign-in](oidc.md), the callback URL's query contains a one-time
code and state. Keep it out of the logs of every proxy, load balancer and web
application firewall in front of prefixd:

- leave the query string out of access logs for both callback paths:
  `/api/prefixd/v1/auth/oidc/callback` and `/v1/auth/oidc/callback`;
- keep the full request line out of error logs for those paths;
- send `Referrer-Policy: no-referrer` with every response on those paths,
  including errors. Otherwise, an error page shown there can send the full URL
  with later requests, such as the one for `/favicon.ico`.

Both shipped files do all three: [`configs/nginx.conf`](../../configs/nginx.conf)
for plain HTTP and [`configs/nginx-https.conf`](../../configs/nginx-https.conf)
for HTTPS. To use the same rules in your own nginx configuration, copy
`log_format without_query` outside the `server` block and both
`location = …/callback` blocks inside it. Set `X-Forwarded-Proto` to `https` or
`$scheme` on a TLS server. nginx does not inherit the server's `add_header`
lines into a location that has its own, so repeat `Strict-Transport-Security` in
each callback block too, as the HTTPS file does. An nginx error entry always
includes the full request line, so these blocks discard error entries. The
controller still logs its own sign-in failures.

An HTTP-to-HTTPS redirect server also logs the URLs it receives. Register only the
`https://` callback with your issuer, so the code never goes to that server.

To check either shipped file, run `scripts/test-nginx-logs.sh configs/nginx.conf`
or `scripts/test-nginx-logs.sh configs/nginx-https.conf`; CI runs both.
`scripts/check-nginx-locations.py configs/nginx.conf configs/nginx-https.conf`
checks that their locations differ only in HTTPS-only directives. To check
another file, pass its path. The test needs Docker, the `dashboard:3000` and
`prefixd:8080` upstream names, and `openssl` for an HTTPS file. It uses port 80
for an HTTP file and port 443 for an HTTPS file. For an HTTPS file, the script
generates a throwaway self-signed certificate and mounts it at the paths named by
`ssl_certificate` and `ssl_certificate_key`, then sends requests over HTTPS
without verifying the certificate. If nginx fails to start, the script prints
its exit status and logs.

### Add a private CA with Compose

The controller checks certificates against the operating system's trust store.
To reach an OIDC issuer that uses a private CA:

1. On a Debian or Ubuntu host with the `ca-certificates` package, build a bundle
   with the public CAs and your own. Other systems keep their public CA bundle at
   a different path.

   ```bash
   cat /etc/ssl/certs/ca-certificates.crt your-ca.pem > configs/ca-bundle.pem
   chmod 644 configs/ca-bundle.pem
   ```

   **Check the bundle before you use it:**

   ```bash
   openssl storeutl -noout -certs configs/ca-bundle.pem
   ```

   `Total found` must be one more than for the host's bundle, or more if your file
   has several certificates. **Read the count.** The command succeeds even when it
   finds none.

2. Mount it in the controller service you use, in a Compose override file:

   ```yaml
   services:
     prefixd-rustbgpd: # or prefixd-gobgp
       environment:
         SSL_CERT_FILE: /etc/ssl/prefixd-ca-bundle.pem
       volumes:
         - ./configs/ca-bundle.pem:/etc/ssl/prefixd-ca-bundle.pem:ro
   ```

3. Check the configuration with the controller's own environment and mounts:

   ```bash
   docker compose --profile rustbgpd run --rm --no-deps prefixd-rustbgpd --check --config /etc/prefixd
   ```

   If you use a separate override file, include it here and in the next step with
   the same `-f` options. A check run on the host, or without `SSL_CERT_FILE`, may
   use a different CA store and miss the problem.

4. Recreate only the controller. A restart can outlive a leased rule's remaining
   lease or an unleased rule's TTL; see
   [controller stop and failure behavior](../reference/speaker-backends.md#controller-stop-and-failure-behavior)
   and read [controller restart](upgrading.md#controller-restart) first.

   ```bash
   docker compose --profile rustbgpd up -d --no-deps --no-build --force-recreate prefixd-rustbgpd
   ```

   For GoBGP, use the `gobgp` profile and `prefixd-gobgp` in both commands. These
   options keep the speaker and the other services running, and use the image you
   already have.

**Include the public CAs.** `SSL_CERT_FILE` and `SSL_CERT_DIR` replace the system
store instead of adding to it. They also affect the controller's other connections
that use that store, such as alert webhooks and rustbgpd over `https://` without
`ca_cert_path`.
Rebuild the bundle when you update the host's CA certificates.

#### What stops without CA certificates

If the file is empty, unreadable or in the wrong place, the controller may load no
CA certificates. Mitigation and local sign-in still work, and so does `prefixdctl`
with an `http://` API. Startup and `--check` refuse to run **only if rustbgpd uses
`https://` without `ca_cert_path`, or scrubbers are enabled and their readiness client cannot be built**.

**When CA changes take effect.** Directory sign-in and scrubbers read the CA
certificates only at startup, so fix the file and restart. Alerting reads them
again each time its configuration is saved or reloaded, so **a broken bundle can
stop alerts while the controller is running**.

| Feature | With no CA certificates |
| --- | --- |
| Directory sign-in | Fails with `internal_error`. The log has `http_client` |
| Alerts | Every delivery fails and is not retried. If any are configured, the log says `alerts cannot be sent` |
| Enabled scrubbers, if the readiness client cannot be built | **The controller does not start,** even in dry-run mode: `cannot initialize scrubber readiness client`. With a valid `readiness_ca_cert`, the client can be built with no system CAs |
| rustbgpd over `https://` | **The controller does not start:** `invalid rustbgpd TLS configuration`, unless `ca_cert_path` is set: the client then trusts only that CA and does not load the system CAs |
| `prefixdctl` | Works with an `http://` API, and for the database commands (`operators`, `tokens` and `migrations`). With an `https://` API, or a redirect to one, the command fails with an error. It never skips certificate checks |

**Before every restart, check the bundle and run `--check` with the same
environment and mounts as the controller,** as shown above. On bare metal, use the
service's environment and user. `--check` finds only the two problems that stop the
controller from starting. It does not test the directory sign-in or alert clients,
and with a valid `readiness_ca_cert` or rustbgpd `ca_cert_path` it can pass
while both fail. **Check the bundle
too.**

### mTLS (Mutual TLS)

For zero-trust environments:

```yaml
http:
  auth:
    mode: mtls
  tls:
    cert_path: "/etc/prefixd/server.crt"
    key_path: "/etc/prefixd/server.key"
    ca_path: "/etc/prefixd/ca.crt"  # Client CA
```

All three paths must be nonempty. Missing native TLS or missing/blank certificate,
key or client-CA paths stop startup before database or speaker connections. The
TLS listener requires a client certificate trusted by this CA. Every verified
API client has Admin privileges. This does not create a browser session or
enable the dashboard. Sign-out only clears a session; it cannot revoke a
certificate. Manage accounts and tokens with `prefixdctl`.

Do not select `mtls` when nginx terminates client TLS and forwards plaintext to
prefixd: proxy identity headers are not authentication. Use credentials
authentication (sessions and API tokens) for that internal connection, or
configure native mTLS on prefixd.

Do not let an identity proxy forward an `Authorization: Bearer` header to
prefixd (oauth2-proxy `--set-authorization-header`, nginx `auth_request`
forwarding `Authorization`, Traefik forward-auth passing `Authorization`). A
Bearer header replaces the dashboard session, so the dashboard signs in and
then gets 401 on every request. A proxy that adds `Authorization: Basic` cannot
carry an API token either: two `Authorization` headers get 401. See
[Bearer headers from identity proxies](upgrading.md#bearer-headers-from-identity-proxies).

---

## Multi-POP Deployment

Multiple prefixd instances share one PostgreSQL:

```
┌─────────────┐     ┌─────────────┐     ┌─────────────┐
│  prefixd    │     │  prefixd    │     │  prefixd    │
│  (iad1)     │     │  (fra1)     │     │  (sin1)     │
└──────┬──────┘     └──────┬──────┘     └──────┬──────┘
       │                   │                   │
       └───────────────────┼───────────────────┘
                           │
                    ┌──────┴──────┐
                    │  PostgreSQL │
                    └─────────────┘
```

### Configure POP Identity

Each instance uses a unique `pop` value:

```yaml
# iad1
pop: iad1

# fra1
pop: fra1
```

### Cross-POP Visibility

```bash
# List all mitigations across POPs
curl "http://localhost/v1/mitigations?pop=all"

# Get stats per POP
curl "http://localhost/v1/stats"
curl "http://localhost/v1/pops"
```

---

## Monitoring

The API listener serves unauthenticated `/metrics` for trusted-network scrapes;
it does not bind a second monitoring port. Default Compose does not publish the
API listener, and both nginx and the dashboard proxy reject metrics requests.
This is a network boundary, not per-route authentication: anyone with direct
access to the API listener can scrape it.

Prometheus at `127.0.0.1:9091` and Grafana at `127.0.0.1:3001` are published only
on host loopback by default. For remote monitoring access, use an
operator-controlled tunnel or an authenticated reverse proxy rather than
publishing these management interfaces directly. Keep direct API scrapes on the
trusted management network when deploying outside Compose.

### Prometheus

Scrape config:

```yaml
scrape_configs:
  - job_name: 'prefixd'
    metrics_path: /metrics
    static_configs:
      - targets: ['prefixd:8080']
```

### Key Metrics

| Metric | Description |
|--------|-------------|
| `prefixd_mitigations_active` | Active mitigations |
| `prefixd_events_ingested_total` | Events received |
| `prefixd_events_not_owned_total{source}` | Stored bans outside customer inventory |
| `prefixd_open_attacks{pop,coverage}` | Open attacks by the state of their rules |
| `prefixd_announcements_total` | FlowSpec announcements |
| `prefixd_bgp_session_up` | BGP session status |
| `prefixd_guardrail_rejections_total` | Rejected events |
| `prefixd_http_requests_total` | HTTP requests |
| `prefixd_http_rate_limited_total` | Requests refused by the rate limiter, by class |
| `prefixd_http_request_duration_seconds` | Request latency histogram |
| `prefixd_db_pool_connections` | DB pool stats (active, idle, total) |
| `prefixd_db_row_parse_errors_total` | Corrupted row parse errors |
| `prefixd_config_reload_total` | Configuration reloads by `status`: `success`, `refused` (protection review required), or `error` |
| `prefixd_signal_groups_total` | Signal groups created (correlation) |
| `prefixd_corroboration_met_total` | Groups that met corroboration threshold |
| `prefixd_corroboration_timeout_total` | Groups that expired without corroboration |
| `prefixd_correlation_confidence` | Derived confidence distribution |
| `prefixd_alerts_sent_total` | Webhook alert delivery outcomes by destination type and status |
| `prefixd_alerts_dropped_total` | Webhook alert deliveries dropped because a destination queue was full |
| `prefixd_observations_dropped_total` | Bans and unbans not recorded for observing playbooks, by reason |
| `prefixd_observation_queue_length` | Bans and unbans waiting to be recorded |
| `prefixd_build_info` | Running package version (`version` label, value `1`) on active and standby scrapes |
| `prefixd_quota_usage` | Active FlowSpec and blackhole quota usage by `quota_type` and `pop` from the last successful read |
| `prefixd_quota_limit` | Configured active quota limit for the same labels |
| `prefixd_quota_read_ok` | `1` when the latest active quota read succeeded, `0` when it failed |
| `prefixd_quota_last_success_timestamp_seconds` | Unix time of the last successful active quota read |

### Alerting

The shipped rules are in
[`grafana/prometheus-alerts.yml`](../../grafana/prometheus-alerts.yml), including
`PrefixdBGPDown`, `PrefixdQuotaNearLimit`, `PrefixdQuotaRefused` and webhook
delivery failures. See the [alert guide](grafana.md#alert-rules) for their gates,
labels and promtool tests. Example additional rules:

```yaml
groups:
  - name: prefixd
    rules:
      - alert: PrefixdHighRejections
        expr: rate(prefixd_guardrail_rejections_total[5m]) > 10
        for: 5m
        labels:
          severity: warning
```

### Health Checks

`<prefixd-version>` below stands for the running controller's package version.
The public response reports the configured authentication mode.

```bash
# Liveness check (public, lightweight - no database or speaker calls)
curl http://localhost/v1/health
# Example: {"status":"ok","version":"<prefixd-version>","auth_mode":"credentials"}

# Full health in the default credentials mode (cookies saved by session login)
curl -b cookies.txt http://localhost/v1/health/detail

# Or with an operator API token, kept off the command line
printf 'header = "Authorization: Bearer %s"\n' "$PREFIXD_TOKEN" |
  curl -K - http://localhost/v1/health/detail
# Reports database, peer observation, selected speaker/daemon metadata,
# controller uptime and active mitigations; not router enforcement.

# CLI status, with an operator token in the file PREFIXD_TOKEN_FILE names
prefixdctl status
prefixdctl peers
```

### Log size

Keep logs from filling the disk that PostgreSQL uses. prefixd limits its own
[rate-limit warnings](../reference/api.md#rate-limiting), but other services log
too. For example, the shipped nginx logs every request, including those from
clients without credentials.

**Compose.** The shipped `docker-compose.yml` configures Docker's `json-file`
log rotation on every service (including the one-shot `init` container) with
`max-size: "50m"` and `max-file: "4"`. That caps each service at about 200 MB
of logs — at most about 1.6 GB across all 8 services in a profile (1.4 GB
across the 7 long-running services; `init` exits after startup) — while keeping
enough history for an incident review.

Docker applies logging settings only when it creates a container. Existing
containers from an earlier checkout keep their old logging configuration until
recreated. The next `docker compose up -d` recreates every service whose log
configuration changed, including PostgreSQL and the speaker (whose BGP sessions
drop), and removes each recreated container's old log. Plan that recreation for
a maintenance window or your next upgrade.

Because `docker-compose.yml` names `driver: json-file`, it replaces a different
logging driver configured for the Docker host (such as `journald`, `fluentd` or
`syslog`). Check your host driver before recreating containers:

```bash
docker info --format '{{.LoggingDriver}}'
```

- **Host driver is `json-file`:** rotation works out of the box with no overlay.
  To change the limits (for example `100m` and `5` files), add a small Compose
  override file that sets `logging.options` for the services you want to adjust.
- **Host driver is anything else (for example `journald` or `fluentd`):** keep
  your host driver by clearing `logging` with `!reset null` (requires Docker
  Compose v2.24.4 or newer). Plainly overriding `driver` without clearing
  `options` can leave `max-size` or `max-file` attached, which drivers such as
  `journald` reject at container creation. Save this as
  `docker-compose.logging.yml` beside `docker-compose.yml` (or use
  `logging: !override` with your chosen `driver` and `options` instead of
  `!reset null` if you want to specify a driver in Compose):

```yaml
services:
  nginx:
    logging: !reset null
  init:
    logging: !reset null
  prefixd-rustbgpd:
    logging: !reset null
  prefixd-gobgp:
    logging: !reset null
  dashboard:
    logging: !reset null
  postgres:
    logging: !reset null
  rustbgpd:
    logging: !reset null
  gobgp-net:
    logging: !reset null
  gobgp:
    logging: !reset null
  prometheus:
    logging: !reset null
  grafana:
    logging: !reset null
```

Then set `COMPOSE_FILE` in `.env` (append `:docker-compose.logging.yml` if
`COMPOSE_FILE` is already set, for example alongside
`docker-compose.inventory.yml` — do not replace an existing value):

```dotenv
COMPOSE_FILE=docker-compose.yml:docker-compose.logging.yml
```

Verify that no service of your profile (`rustbgpd` or `gobgp`) still has the
shipped `max-size: "50m"` limit. This needs `jq`. Do not grep the whole `config`
output: it also prints the top-level `x-logging` block, which stays.

```bash
docker compose --profile rustbgpd config --format json | jq -r '.services | to_entries[] | select(.value.logging.options["max-size"] == "50m") | .key'
```

Expect no output, for both `!reset null` and a `!override` with your own
driver. A service name in the output still has the shipped limits; add it to the
override file. Manage log retention in your host driver or
log collector instead.

With `json-file` rotation enabled, Docker deletes the oldest lines when a
service reaches its cap. `docker compose logs` still works and reads all the
files that remain. Upgrade checks that search the whole log can miss a line that
was already deleted, so run them soon after the start, and send logs elsewhere
if you need a longer history.

**systemd.** The shipped unit logs to the journal, which has its own limits. By
default, systemd limits the persistent journal to 10% of its file system, and no
more than 4 GB, for all services together. It also drops messages from a service
that logs more than 10,000 in 30 seconds; that number rises with free disk
space. Check the current size with `journalctl --disk-usage`, and change
`SystemMaxUse=` in `/etc/systemd/journald.conf` if needed. A forwarder such as
rsyslog writes its own copy, which needs its own rotation.

### Request Tracing

Every request is assigned an `x-request-id` header (UUID). If the client sends one, it is preserved; otherwise prefixd generates it. The ID is:

- Added to the tracing span (visible in structured logs)
- Echoed back in the response `x-request-id` header, including a rate-limit
  `429`, an early `413` for an oversized body, and a directory sign-in failure
- Forwarded by nginx when using the included config

Work that a request starts, such as a scrubber change, alert delivery or an
API-token use stamp, keeps the same ID in its log lines. A WebSocket connection
runs after the request's `101` response, so it does not extend the request span.

Use it to correlate a user's action through nginx → prefixd → database:

```bash
# Send a request with a custom ID
curl -H "x-request-id: debug-123" http://localhost/v1/health

# Check the response header
curl -v http://localhost/v1/health 2>&1 | grep x-request-id
# < x-request-id: 550e8400-e29b-41d4-a716-446655440000
```

---

## Production Checklist

### Security

- [ ] Generate strong API token
- [ ] Create operators with appropriate roles
- [ ] Enable TLS (or use reverse proxy)
- [ ] Private management between prefixd and the selected speaker
- [ ] Firewall rules (only allow trusted detectors)

### Reliability

- [ ] PostgreSQL high availability
- [ ] prefixd unit installed and enabled, with the [restart behavior](#restart-behavior) understood
- [ ] [Log size](#log-size) limited for every service
- [ ] Backup strategy for database (required for rollback, see [Upgrade Guide](upgrading.md))

### Monitoring

- [ ] Prometheus scraping metrics
- [ ] Alerting rules configured
- [ ] [Alert destinations](alerting.md) configured and a test alert received
- [ ] Dashboard for visibility
- [ ] BGP session monitoring

### Configuration

- [ ] Inventory reflects actual network
- [ ] Playbooks match security policy
- [ ] Quotas set appropriately
- [ ] Safelist populated with infrastructure IPs
- [ ] Correlation config tuned (if enabled): `min_sources`, `confidence_threshold`, source weights

### Testing

- [ ] Test event ingestion
- [ ] Verify FlowSpec reaches routers
- [ ] Test mitigation withdrawal
- [ ] Verify TTL expiry works
- [ ] Test dashboard login
- [ ] Test signal adapters (if using Alertmanager/FastNetMon)
- [ ] Verify corroboration behavior with `min_sources` > 1 (if enabled)

---

## Lab Environment

Use the [maintained FRR interop lab](../../lab/README.md#flowspec-interop-lab-maintained)
to test prefixd's API through a speaker to a receiving router. From the
repository root, with Docker and containerlab installed:

```bash
just interop-frr          # rustbgpd and GoBGP
just interop-frr gobgp    # GoBGP only
# Set CLAB="sudo containerlab" if required by your containerlab installation.
```

The runner owns its isolated containers and network, checks exact IPv4 and IPv6
FlowSpec receipt, withdrawal, TTL expiry and speaker restart, and retains dated
receipts. It does not attach to the Compose stack. FRR FlowSpec receipt is
control-plane evidence; it does not prove packet filtering.

Juniper-specific setup remains in the
[legacy topology instructions](../../lab/README.md#legacy-topologies), including
cJunosEvolved and the untested, bare-metal vJunos-router lab. Historical Juniper
results used GoBGP; see the [vendor matrix](../reference/vendors.md) for their
scope and the dated FRR results.
