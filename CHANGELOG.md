# Changelog

All notable changes to prefixd will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.32.0] - 2026-12-26

prefixd 0.32.0 can blackhole an address at transit providers, records attacks
sent by customers, accepts Grafana Alerting webhooks and lets Admins pause and
resume automation in the dashboard. It needs PostgreSQL 16 or later. The
database upgrade is one-way: back up first, and upgrade all controllers together
with the dashboard. Read the upgrade notes before starting, especially with
overlapping customer networks, GoBGP on Compose or the FastNetMon notify script.

### Upgrade notes

- **[Database upgrade: PostgreSQL 16 or later and one-way migrations 040 to
  046](docs/how-to/upgrading.md#database-migrations-040-to-046).** Schema 39
  moves to 46 in one start; older binaries refuse schema 46, and prefixd now
  refuses PostgreSQL older than 16 before changing the database (16 and 18 are
  tested). Stop every controller sharing the database, verify a schema 39
  backup, and upgrade all controllers with the dashboard using the
  [0.31.1 to 0.32.0 guide](docs/how-to/upgrading.md#v0311--0320). Migrations
  040, 041, and 045 lock `mitigations`, `operations_incidents`, and
  `observed_rules` briefly; 042 and 044 lock `events` for a full read (0.1 to
  10 s for 042 and under 1 s for 044 on 1 million events in tests); 043 and 046
  lock no existing tables.
- **[Shorten any `customer_id` or `pop` over 255 UTF-8
  bytes](docs/how-to/upgrading.md#length-limits-for-customer-ids-and-the-pop).**
  Startup, reload, and `prefixd --check` now refuse longer values; run the new
  `--check` first, and do not rename `pop` in place. The corroborator route now
  returns `400` instead of `500` when `vector`, `customer_id`, `pop`,
  `service_id`, or `interface` exceeds 255 bytes.
- **[Check overlapping customer prefixes before
  upgrading](docs/how-to/upgrading.md#inventory-ownership-by-longest-prefix).**
  Host reports now go to the longest containing prefix instead of the first
  customer in `inventory.yaml`. Run `prefixd --check`: duplicate networks or
  assets across customers are refused, and nested networks can change ownership.
  Affected live host rules stop renewing; adjust overlaps with no live rule.
- **[Update clients for separate controller and detector
  incidents](docs/how-to/upgrading.md#separate-detector-incidents-and-migration-041).**
  `GET /v1/health/detail` replaces `operations.incident` with
  `operations.incidents` and adds `kind`. WebSocket `operations_incident` frames
  add `kind`; webhooks, PagerDuty, and Opsgenie add `incident_kind`.
  `operations.recovered` now names ended causes in plain text. Match both
  `operations incident write failed` and `operations incident evaluation failed`
  in log alerts.
- **[Update SQL reports reading
  `mitigations.unban_hold_until`](docs/how-to/upgrading.md#unban-hold-and-migration-040).**
  Migration 040 renames the column to `unban_hold_requested_until`, which can
  exceed `expires_at`; cap SQL reads with `CASE WHEN unban_hold_requested_until
  IS NOT NULL THEN LEAST(unban_hold_requested_until, expires_at) END`. In the
  API, `unban_hold_until` can now rise with `expires_at`.
- **[Update scripts that create mitigations by
  hand](docs/how-to/upgrading.md#changed-answers-when-creating-mitigations-by-hand).**
  When a database COMMIT gets no reply on manual mitigation, VPN, or
  upstream-change routes, prefixd now returns `503` `creation_unknown` instead
  of `500` `internal_error`; check whether the rule exists before retrying.
  `POST /v1/mitigations` with `"action": "blackhole"` now refuses unknown
  fields with `400`.
- **[Replace copied event cleanup SQL and review custom `events`
  autovacuum](docs/how-to/upgrading.md#attacks-sent-by-customers-and-migration-042).**
  The retention query now keeps customer outgoing attacks for 90 days instead of
  7, and migration 044 resets `autovacuum_vacuum_insert_*` on `events` (every
  10,000 inserts). Check filters on `event.outgoing_only` alerts (native
  FastNetMon outgoing vectors can change); `reject` audits add `customer_id`.
- **[Update scripts that parse dashboard CSV exports by splitting on
  commas](docs/how-to/upgrading.md#dashboard-csv-exports).** Every dashboard
  CSV export now quotes every cell and prefixes formula-like cells (including
  leading tabs, line breaks, full-width `＝`, `＋`, `－`, `＠`, or formulas
  after semicolons or line breaks) so spreadsheets keep them as text. Use a real
  CSV parser.
- **[GoBGP on Compose: move `ports` and `networks` overrides from `gobgp` to
  `gobgp-net`](docs/how-to/upgrading.md#gobgp-network-service).** A leftover
  `ports: !reset []` on `gobgp` publishes port 179 again without a warning;
  verify `gobgp-net` ports first and repeat any `logging` override there. Stop
  `prefixd-gobgp` in a quiet window and run `docker compose --profile gobgp up
  -d --no-build`. GoBGP recreates once, dropping BGP sessions briefly.
- **[Move the speaker to rustbgpd
  0.90.3](docs/how-to/upgrading.md#move-rustbgpd-to-0903).** Compose and CI
  now pin 0.90.3; the minimum stays 0.88.0, and 0.90.0 to 0.90.2 remain
  accepted. Restarting the speaker drops BGP sessions, so pick a quiet window
  and settle pending confirmed config changes first. `rbgp prepare-restart`
  helps only on later restarts, because the old binary performs this stop.
- **[Replace installed copies of `prefixd-fastnetmon.sh` and check the
  `ack_flood`
  playbook](docs/how-to/upgrading.md#fastnetmon-syn-and-ack-floods-in-the-notify-script).**
  Incoming TCP reports with a SYN rate at or below 60% of TCP (including zero
  SYN with both counters present) or no higher than UDP or ICMP now select
  `ack_flood` instead of `syn_flood` when traffic-share checks pass. The native
  JSON endpoint is unchanged.

### Known limitations

- **Do not count Junos FlowSpec rules over SNMP.** On a virtual router the count
  was far too low, or zero, while rules changed, although the rules were
  installed and the query succeeded. Use the
  [`show firewall filter` commands](docs/how-to/is-my-rule-working.md#junos)
  instead. The
  [receipt](docs/reference/qualification/junos-snmp-rule-count-2026-12-25.md)
  has the measurements.

### Security

- **Withdrawn operator names and notes are hidden from Viewers.** Mitigation
  lists, details, IP history, and incident reports now hide operator text in
  `reason` from Viewers after withdrawal;
  [verified automatic reasons](docs/reference/api.md#route-access) remain
  visible. Diversion lists and details also hide creator names and manual
  withdrawal notes from Viewers. The live feed leaves names and notes out for
  everyone; Operators and Admins see them in the API and dashboard.

### Added

- **[Blackhole at transit providers](docs/how-to/transit-blackhole.md).**
  Admins can send a manual blackhole (maximum one hour) to chosen providers in
  [`blackhole.upstreams`](docs/reference/configuration.md#transit-providers)
  via the [dashboard](docs/how-to/transit-blackhole.md#in-the-dashboard) or
  [API](docs/reference/api.md#blackhole-at-transit-providers), taking the
  address offline behind those providers. Untested providers need confirmation;
  detector bans answer `covered`. Lab only, no real traffic or provider: tested
  on FRR and as a speaker-only
  [Junos recipe](docs/reference/vendors.md#juniper-junos--guarded-upstream-blackhole-recipe)
  ([receipt](docs/reference/qualification/upstream-blackhole-junos-2026-12-25.md)).
- **Change live provider blackholes and view edge status.** Admins can add
  providers or extend expiry (up to one hour) via
  [`POST /v1/mitigations/{id}/upstreams`](docs/reference/api.md#change-upstream-blackhole),
  `prefixdctl mitigations upstreams`, or the dashboard without withdrawing. API
  `upstreams` and `prefixdctl mitigations get` report edge status (not provider
  drop); health adds `upstream_blackhole_not_sent`, and
  [`attack.ending`](docs/how-to/alerting.md#blackholes-at-transit-providers)
  warns 10 minutes before expiry in enforced mode.
- **VPN scope warning and blackhole settings.** With a VPN default scope, the
  dashboard, `GET /v1/config/settings`, and
  [manual blackhole](docs/reference/api.md#manual-blackhole) creation
  responses warn that the global route may not affect VRF traffic.
  `GET /v1/config/settings` adds `blackhole` (`enabled`, `leased`,
  `max_ttl_seconds`, provider names and test dates, and any warning), omitting
  markers, networks, and edge routers.
- **Track and report customer outgoing attacks.** prefixd now records the
  customer on every ban report and keeps both outgoing rates for
  [attacks sent by owned addresses](docs/reference/api.md#outgoing-reports)
  (including during pauses; 90-day retention in the documented cleanup;
  pre-upgrade attacks are not recorded).
  [`GET /v1/reports/outgoing`](docs/reference/api.md#list-addresses-that-sent-attacks)
  and **History > Outgoing attacks** provide customer text and a CSV to
  [pass on](docs/how-to/outgoing-attacks.md); prefixd contacts nobody.
- **Direct Grafana Alerting webhook support.** `POST /v1/signals/alertmanager`
  now accepts Grafana Alerting version `"1"` webhooks alongside Alertmanager v4
  (`"4"`). Resolved v1 alerts close earlier open firings of the same fingerprint
  at or before `endsAt` (bounded by `startsAt` and now); Grafana
  `DatasourceNoData`/`DatasourceError` alerts and outage or rule-edit state
  reasons are ignored with HTTP `200` and `validation_failed`
  ([guide](docs/how-to/detectors/grafana.md),
  [API](docs/reference/api.md#alertmanager-webhook)).
- **Pause and resume automation in the dashboard.** Admins can pause and resume
  under **Settings > System**. Both require a reason for the audit log, and
  resuming first shows what the pause held back. The warning banner on other
  pages links Admins there. The [API](docs/reference/api.md#automation-pause)
  is unchanged.
- `prefixdctl update apply X.Y.Z --plan` [previews a Compose upgrade](docs/reference/cli.md#preview-a-compose-upgrade), including manual steps and reasons to stop. It caches the target controller image for the configuration check without changing the deployment.
- `scripts/first-download.sh` verifies a signed Linux release and its archive
  before extracting `prefixdctl`. It leaves an existing binary untouched.
- [Is my rule working?](docs/how-to/is-my-rule-working.md) shows how to check
  a live FlowSpec rule on a Junos or IOS XR router and in customer traffic, with
  a table of what each result means.
- **Warn on `vector: unknown` playbooks that drop an address.** Startup, reload,
  `prefixd --check`, and playbook saves (including `check_only`) warn when an
  enforced `vector: unknown` playbook's first step is `blackhole`, or `discard`
  without `require_top_ports: true`. Use `police` instead; the playbook still
  loads unchanged
  ([configuration reference](docs/reference/configuration.md#playbooks-that-can-never-be-selected)).

### Changed

- The dashboard manual local blackhole form now uses a two-step confirmation
  showing impact and expiry, and no longer pre-fills the duration.
- FastNetMon Community 1.2.10 is qualified and used by the starter kit; 1.2.10
  itself needs no extra notify-script change beyond the 0.32 SYN/ACK update. See
  the [tested versions](docs/how-to/detectors/fastnetmon.md#tested-versions).
- The native FastNetMon endpoint now classifies
  [attacks sent by owned addresses](docs/how-to/detectors/fastnetmon.md#outgoing-reports)
  from outgoing counters instead of return traffic, so a sent SYN flood with
  returned ACKs is no longer stored as `ack_flood`. Incoming reports and
  outgoing reports that create rules are unchanged.
- **Separate controller and detector operations incidents.** Each POP now tracks
  open `controller` and `detector` incidents independently, so a silent detector
  no longer holds open the PagerDuty or Opsgenie page for a later controller
  failure. The dashboard shows both classes in the warning strip, wall display,
  **Settings > System**, and live toasts; see Upgrade notes for API, WebSocket,
  and webhook field changes.
- `prefixdctl update verify` uses the pinned cosign 3.1.6 Docker image when
  cosign is absent from `PATH`. Cache the image before verifying offline.

### Fixed

- **Alertmanager v4 resolves close earlier firings of the same fingerprint.** A
  resolved v4 alert now closes every open firing of the same source, POP,
  fingerprint, and address started at or before `startsAt`, even when its own
  firing is not stored. Grafana outage and rule-edit alerts forwarded via
  Alertmanager are ignored with HTTP `200` and `validation_failed`
  ([Grafana guide](docs/how-to/detectors/grafana.md)).
- **Dashboard proxy recovers promptly after controller container recreation.**
  Requests no longer hang trying a recreated controller's old IP address: the
  proxy bounds header waits, aborts upstream calls on browser disconnect,
  retries safe reads once on a new connection without repeating writes, and
  re-resolves DNS immediately
  ([deployment guide](docs/how-to/deployment.md#https-via-nginx-recommended-for-production)).
- Overview and Live now show manual rules covering an active attack instead of
  reading "Its rule has ended" and double-counting an attack that extended a
  manual blackhole as unprotected.
- On the Compose `gobgp` profile, restarting or crashing GoBGP no longer cuts
  the controller off from PostgreSQL, GoBGP, and clients. The controller stays
  up and re-announces active rules within one reconciliation interval with the
  same IDs and deadlines. `prefixdctl update verify` accepts both the old and
  new [layouts](docs/how-to/deployment.md#docker-gobgp-profile).
- A failed controller start no longer shortens a longer rustbgpd lease to
  `blackhole.lease_seconds` or changes rules when the HTTP port is busy. A
  standby also preserves a longer lease until takeover; normal renewal and rule
  mutations begin only after the controller binds its port and records
  readiness.
- **Unbans no longer fail with `503` on PostgreSQL 16 parallel plans.**
  Migration 043 replaces `prefixd_victim_inet` with a parallel-safe function so
  bursts or missing `events` statistics no longer fail (PostgreSQL 17+ was
  unaffected; 0.31.0 and 0.31.1 have a
  [one-statement workaround](docs/how-to/troubleshooting.md#unbans-answer-503-on-postgresql-16)).
- **Unbans stay fast during large attack bursts.** Unban, open-attack, and
  lost-rule lookups now disable PostgreSQL JIT compilation, cutting average
  unban time in a 200,000-attack burst test from over 3 seconds to under 1
  second on PostgreSQL 16 and 18.
- PostgreSQL now detects abandoned pool sessions after a controller network
  loss in about 25 seconds on idle Linux TCP connections, rather than up to
  two hours. [Deployment limits](docs/how-to/deployment.md) distinguish
  idle connections, unacknowledged replies and active queries.
  The same limit now covers the connection that holds the controller lock, so
  a standby no longer waits up to about 15 minutes when the network fails just
  as PostgreSQL answers.
- Compose setup no longer leaves partial default files on a full disk. After a
  full disk, check `correlation.yaml` for empty or truncated content, restore or
  remove it, and run `docker compose --profile <profile> up -d` (`restart` does
  not install defaults).
- `prefixdctl migrations` now exits 1 and writes to stderr when
  `schema_migrations` is missing, including with `-f json`.
- Forgotten passwords have a linked recovery path in the sign-in page and
  deployment guide. A rule added by hand says "Added by hand." with its reason
  instead of "Unknown attack" or a missing decision; a lifetime extension toast
  names the new end; blackholes that are off in `prefixd.yaml` show as a
  disabled entry in "Add by hand"; and the sidebar no longer clips its labels
  while its width changes.
- **Renewed rules keep their full unban hold.** A hold longer than `ttl_seconds`
  was previously cut to the first expiry and stayed cut after renewal, allowing
  immediate withdrawal on unban. The hold now runs from the latest ban up to the
  rule's current expiry without adding time, so `ttl_seconds` no longer needs to
  cover the hold for [renewed attacks](docs/reference/configuration.md#timers).

## [0.31.1] - 2026-12-25

This release fixes detector rules that missed their attack, open attacks that the
dashboard took for over, and alerts that were lost without an error. It has no
database migration, and going back to 0.31.0 needs no restore. Check the settings
and detector reports named below before upgrading: follow the [0.31.0 → 0.31.1
upgrade guide](docs/how-to/upgrading.md#v0310--0311). The direct [upgrade from
0.30.0](docs/how-to/upgrading.md#v0300--0311) is one-way and needs a verified
backup.

### Upgrade notes

- **[Upgrade export clients and install export
  alerts](docs/how-to/upgrading.md#export-evidence-after-031).** Upgrade
  `prefixdctl`, the dashboard and the controller together: against an older
  controller without `retained`, newer `prefixdctl status` omits per-prefix
  `unexported` detail lines and the newer dashboard shows no-export labels with
  a note that they can be from an earlier read, while older clients treat
  retained warnings as current. Update other health clients to check per-row
  `retained` and summary `historical`, install the updated
  `PrefixdBlackholeNotExported` alert rule (now grouped by `fence_domain`
  without `instance`) and route `PrefixdBlackholeExportUnknown`.
- Alert deliveries no longer follow redirects. After upgrading, press **Send
  test message** for every destination. If one reports a redirect, enter its
  final URL. Some receivers, such as a Google Apps Script web app, accept the
  POST and then answer 302 to a one-time URL. Do not configure that URL; put a
  relay that answers 2xx in front of it. See the
  [alerting guide](docs/how-to/alerting.md#send-a-test-alert).
- **[Send `saved_index` when keeping alert secrets via `PUT /v1/config/alerting`](docs/how-to/upgrading.md#alerting-api-secret-merge-saved_index).**
  `GET /v1/config/alerting` now returns a 0-based `saved_index` on every
  destination, and `PUT /v1/config/alerting` refuses `"***"` secrets or kept
  `*_env` keys without a valid unused `saved_index` instead of matching by
  channel, region, URL or uniqueness. Upgrade the dashboard with the controller
  and update any hand-built script that submits `"***"` without `saved_index`.
  `saved_index` is API-only and is refused in `alerting.yaml`.
- Alertmanager setups that relied on `labels.instance` for `victim_ip` or
  `labels.alertname` for `vector` stop creating rules. Add `labels.victim_ip`
  and `labels.vector` to attack alerts, route them by an operator-owned label,
  and follow [Alertmanager attack labels](docs/how-to/upgrading.md#alertmanager-attack-labels)
  for the relabeling.
- **[Replace the FastNetMon notify
  script](docs/how-to/upgrading.md#fastnetmon-vector-selection-after-031).**
  After upgrading the controller, install the new script on every Community
  host; an old one keeps sending the old vectors. More incoming floods are now
  `unknown`: check that a playbook matches it. The shipped one polices all
  traffic to the victim to 1 Mbit/s, and with `reports_end: true` that lasts for
  as long as the attack stays open, up to 6 hours by default.
- **[Check ICMP rules with ports](docs/how-to/upgrading.md#icmp-rules-and-destination-ports).**
  Manual rules that combine `icmp` or `icmpv6` with `dst_ports` are refused with
  `400`, as are diversions with ports for any protocol but TCP and UDP.
  `require_top_ports: true` no longer selects an `icmp_flood` playbook. Live ICMP
  rules with ports end at their deadline and use a quota slot until then.
- **[Check scripts that create accounts](docs/how-to/upgrading.md#password-length-in-prefixdctl).**
  `prefixdctl operators create` now refuses passwords outside 8 to 256 bytes.
  Existing accounts keep signing in.
- **[Check `http.rate_limit.burst`](docs/how-to/upgrading.md#rate-limit-burst-minimum).**
  `http.rate_limit.burst: 0` is now refused at startup and by `prefixd --check`
  instead of returning `429` to every rate-limited request. Raise `burst` to at
  least `1` (default `500`) before upgrading.
- **[Check `timers.reconciliation_interval_seconds`](docs/how-to/upgrading.md#reconciliation-interval-minimum).**
  `timers.reconciliation_interval_seconds: 0` is now refused at startup, on
  reload and by `prefixd --check` instead of panicking the reconciliation loop.
  Raise it to at least `1` (default `30`) before upgrading.
- **[Check stored safelist rows and configured prefixes](docs/how-to/upgrading.md#safelist-ipv6-prefix-lengths).**
  An IPv6 length with a leading zero such as `2001:db8::/032` is now refused.
  Before upgrading, run the query on the upgrade page and delete each stored
  row by its exact text with the old release's dashboard, API or `prefixdctl
  safelist remove`, then remove the spelling from every `prefixd.yaml`. Delete
  the row before any reload: while it remains, configuration reloads and
  non-host safelist additions fail with `503 storage_unavailable`, renewal and
  ending passes for open attacks fail, protection coverage is unknown, and
  safelist overlap checks fail.
- **[Check generic webhook field paths](docs/how-to/upgrading.md#check-webhook-field-paths).**
  Each `fields.*` JSONPath in a generic webhook adapter must select at most one
  value; several matches now get a per-item error instead of silently dropping
  the value. A path that selects two `"unban"` values for `action` used to
  become a ban. An unban still drops several matches for time, size, confidence
  and port paths. Keep `[*]` in `root_path`.

### Added

- **List the rules that end next.** Set the order on the Rules page to
  "Ending first", or read [`GET
  /v1/mitigations?sort=expires_at`](docs/reference/api.md#list-mitigations).
  Newest first stays the default.

### Changed

- **One number says how many addresses need you.** The menu, Overview, Live and
  the full-screen display count addresses, and say "at least" when not all could
  be read. The line below the title counts the rules in trouble and, when one
  needs you, the attacks without a rule. It also says when nobody knows whether
  an address needs you.
- **A new filter or order clears the picked rules.** "Withdraw selected" on the
  Rules page only has what was picked in the list on screen. An open
  confirmation closes with its list. After a request was sent it stays open and
  shows the results.

### Fixed

- **Old export evidence is no longer shown as current.** After a failed read or a
  change of the active controller, health kept the last list of routes that no
  peer receives and called it current. It now marks each entry with `retained`,
  and `historical` on a summary also covers a changed or restarted peer. A failed
  read of the blackhole exports always degrades health with
  `blackhole_export_error`, and a new alert reports it. See [export
  evidence](docs/how-to/upgrading.md#export-evidence-after-031).
- Alert deliveries follow no redirects and report a 3xx response as a failed
  delivery instead of counting a redirected page as sent. The error says the
  destination answered with a redirect and that the final URL must be
  configured, without naming the configured URL or the `Location` header. See
  the [alerting guide](docs/how-to/alerting.md#rules-prefixd-enforces).
- **Resolve kept alert secrets by saved position instead of guessing.** Editing
  a Slack channel or changing an Opsgenie region, PagerDuty events URL,
  Telegram chat ID or Generic URL while keeping `"***"` could match another
  saved destination, blame an untouched card or overwrite a saved secret.
  `GET /v1/config/alerting` now returns each destination's 0-based
  `saved_index` and `PUT /v1/config/alerting` resolves `"***"` secrets and kept
  `*_env` bindings solely from that position (same type, used at most once,
  target-change checks preserved; only Slack's legacy `channel` may change with
  a kept secret). The dashboard sends `saved_index` back and marks cards that
  need secret re-entry when saved alerts change under an open draft. See
  [alerting configuration](docs/reference/api.md#update-alerting-config).
- Alert text is cut on a character boundary to each destination's documented
  limit. Opsgenie messages stay within 130 characters with the full message in
  the description, PagerDuty summaries stay within 1,024 characters with the
  full message in `custom_details.report` when shortened, and Slack, Discord
  and Telegram text fit their limits. See the
  [alerting guide](docs/how-to/alerting.md#what-alerts-look-like).
- Alertmanager attack reports now read only `labels.victim_ip` and
  `labels.vector`; `labels.instance` and `labels.alertname` are ordinary alert
  labels. An alert without both labels is reported as a `validation_failed`
  item with no event or rule, and other alerts in its batch are still
  processed. A resolve without them reads the missing values from its stored
  firing, so a firing opened by 0.31.0 from `labels.instance` still ends. See
  the [API reference](docs/reference/api.md#alertmanager-webhook).
- **Pages stay readable at 200% text on a small screen.** Chart times no longer
  overlap, and the latest reports of a rule fit.
- A FastNetMon report of a GRE, ESP or other flood outside TCP, UDP and ICMP no
  longer gets a rule for the little TCP, UDP or ICMP beside it, and a flood of
  large UDP packets no longer gets one for the small ACKs beside it. The notify
  script and the native endpoint compare the leading protocol with all incoming
  traffic and
  [use `unknown`](docs/how-to/detectors/fastnetmon.md#when-the-vector-is-unknown)
  when a rule for it would miss the flood.
- A direct flood on a DNS or NTP server that FastNetMon reports is no longer
  taken for amplification from the server's own port. Only sampled packets to
  the victim count toward
  [reflector ports](docs/how-to/detectors/fastnetmon.md#udp-amplification).
- The native FastNetMon endpoint no longer classifies an ICMP flood as
  `syn_flood` because of a few SYN packets beside it.
- **ICMP rules no longer carry ports.** An `icmp_flood` ban with destination
  ports created a rule that matches no packet and was reported as mitigated.
  Policy now [drops the ports](docs/reference/api.md#destination-ports-and-splitting)
  and matches ICMP to the victim.
- **`prefixd_http_in_flight_requests` falls again when a client disconnects.**
  A request that was canceled before its answer kept the gauge raised until the
  next restart. Such requests now also count in `prefixd_http_requests_total`
  and `prefixd_http_request_duration_seconds` with `status_class="canceled"`. See
  [HTTP request series](docs/reference/api.md#http-request-series).
- **Incident reports keep their audit trail and limit operator details.** The
  incident report now selects audit entries by the incident's mitigation and
  event IDs before applying its 1,000-row limit, states when the event,
  mitigation or audit limit omits older rows, and hides audit actors and
  withdrawal reasons below the Operator role. See
  [incident reports](docs/reference/api.md#generate-incident-report).
- **Saving correlation settings checks the next start.**
  `PUT /v1/config/correlation` now validates webhook adapters against both the
  running settings and the `prefixd.yaml` on disk, as a reload does, so a save
  can't make the next restart fail.
- **`prefixdctl operators create` applies the API's password rule.** It refuses
  passwords outside 8 to 256 bytes and keeps spaces around a typed password,
  which are then part of it. Earlier versions dropped them, so accounts created
  that way still sign in without the spaces.
- **A detector no longer prolongs an operator's discard of all traffic.** An
  `unknown` ban without ports extended a manual discard with protocol `any` and
  no ports. It is now
  [refused](docs/reference/api.md#ingest-attack-event) with
  `destination_ports_required`, and the manual rule keeps its deadline. Rules
  that a playbook created still extend, except
  [live rules from 0.30.0](docs/how-to/upgrading.md#live-discards-of-all-traffic).
- **The dashboard no longer says "All quiet" during an open attack.** A detector
  that reports the end of an attack can be silent until then. The dashboard now
  counts [open attacks](docs/reference/api.md#open-attacks) without a rule
  whatever the age of the last report, and a rule at another POP no longer hides
  one. Events in the API name their POP in `pop`.
- **Refuse an IPv6 safelist length with a leading zero.** The API,
  `prefixd --check`, startup, reload and configured safelist imports now refuse
  spellings such as `2001:db8::/032` that the `ipnet` parser accepted but
  PostgreSQL cannot cast to `inet`, which made every safelist overlap check fail
  until the row was deleted. Existing stored rows remain removable by their
  exact text through the API, dashboard and `prefixdctl`.
- **Supervise the reconciliation loop, controller fence, lease renewal and
  scrubber controller.** Previously only the open-attack pass and open-attack
  renewal tasks were supervised, so a panic or unexpected exit in the
  reconciliation loop, controller fence, injection lease renewal (when active)
  or scrubber controller (when enabled) left the HTTP server accepting bans
  without expiring rules, renewing leases or repairing speaker state. An
  unexpected exit or panic in any of those watched tasks now logs an error
  naming the task and stops the process without delaying normal shutdown
  (read-only observers and the incident evaluator remain unsupervised).
- **Refuse `timers.reconciliation_interval_seconds: 0` before startup.** Setting
  `timers.reconciliation_interval_seconds` to `0` previously passed
  `prefixd --check` and startup and then panicked the reconciliation loop.
  Startup, reload and `prefixd --check` now refuse `0` and name the key. See
  [timers](docs/reference/configuration.md#timers).
- **Refuse several values from a generic webhook field path.** Every
  `fields.*` JSONPath and each `computed` path must select at most one value.
  Several matches now produce a `validation_failed` mapping error instead of
  being dropped; an `action` path selecting two `"unban"` values could default
  to `ban` and create or extend a rule. Missing and null keep their existing
  meanings, and an unban still reaches its rules when a time, size, confidence
  or port path selects several values.

## [0.31.0] - 2026-12-25

prefixd 0.31.0 can keep FlowSpec rules active while a detector reports an open
attack and warn before protection ends. Operators can pause automatic
mitigation at one POP or try a playbook without sending rules to the speaker.
The dashboard is new: it opens on what is under attack, what prefixd did about
it and when each rule ends. This upgrade requires a verified backup and a coordinated
stop of all controllers sharing a database. Keep the speaker running during
the controller upgrade.

### Upgrade notes

#### Every installation

- **[Check PostgreSQL
  capacity](docs/how-to/upgrading.md#postgresql-16-minimum).** Move PostgreSQL
  14 or 15 to 16 or 18 first, even if the controller starts. Reserve 15
  connections per controller including standbys, up by four.
- **[Move FlowSpec TTL
  limits](docs/how-to/upgrading.md#flowspec-ttl-bounds).** Move
  `guardrails.min_ttl_seconds` and `guardrails.max_ttl_seconds` overrides to
  `timers`, delete both old keys and update settings clients. For trial
  installs, set `mode: dry-run` explicitly: `configs/prefixd.yaml` runs
  enforced and `prefixd.yaml.example` is gone.
- **[Remove customer policy
  profiles](docs/how-to/upgrading.md#customer-policy-profiles).** Remove
  `policy_profile` from `inventory.yaml` to clear the warning. Inventory and
  IP history responses omit the field; the setting never changed policy.
- **[Check each configuration
  directory](docs/how-to/upgrading.md#check-configuration-symlinks).** Run the
  new `prefixd --check --config /etc/prefixd` with the service environment,
  repair dangling links and use regular files. Keep all three required files
  in place for reload and check warnings for ignored inventory keys.
- **[Allow time for two index
  builds](docs/how-to/upgrading.md#rule-reports-and-migration-039).**
  Migrations 035 and 039 each scan `events` and block writes during the build;
  035 also blocks reads. Check that leases and rule lifetimes outlast the
  rehearsed outage.
- **[Plan a one-way upgrade](docs/how-to/upgrading.md#upgrade-checklist).**
  Freeze inputs, retries and operator writes, drain withdrawals, stop all
  controllers including standbys and verify a final backup. Start the new
  version to migrate automatically: 0.30.0 ignores automation pauses and
  `prefixdctl rollback` cannot undo migrations 029 through 039.
- **[Verify rules before resuming
  delivery](docs/how-to/upgrading.md#update-the-clients).** Check schema
  39/39, health, lease renewal where enabled and rules on each receiver.
  Replace the dashboard, reload tabs and install matching `prefixdctl`: old
  tabs cannot save and `speaker list-routes` needs `read_at`.
- **[Restore to go back](docs/how-to/upgrading.md#schema-029-is-one-way).**
  Isolate detectors outside prefixd, then restore the backup together with the
  configuration files saved before the upgrade: 0.30.0 refuses the new
  playbook fields and alert events. With an enforced blackhole step, it starts
  only with a nonempty `blackhole.detector_sources`. It also refuses to start
  while the speaker holds a leased rule that the backup does not know, so keep
  the order in the guide. Compare restored intent with live rules and reapply
  token revocations: a restore can revive withdrawn rules and lose pauses and
  consumed event IDs.

#### Compose, systemd and speakers

- **[Stage Compose files
  together](docs/how-to/upgrading.md#docker-compose-upgrade).** Verify the
  release before replacing files, then stage `docker-compose.yml`,
  `docker-compose.postgres.yml` and `scripts/postgres-guard.sh`. Bootstrap
  defaults to PostgreSQL 18 but keeps existing 16 volumes on 16; changing the
  selector does not migrate data.
- **[Replace only the controller
  first](docs/how-to/upgrading.md#docker-compose-upgrade).** A full `docker
  compose up -d` recreates PostgreSQL and the speaker: BGP sessions drop and
  the speaker loses all its rules, leased or not, until prefixd announces them
  again. Routers drop them too, unless Graceful Restart keeps them. To keep
  another logging driver, [override the new `json-file`
  defaults](docs/how-to/upgrading.md#compose-container-log-limits) before
  recreating containers.
- **[Check the shutdown delay](docs/how-to/upgrading.md#controller-restart).**
  Shipped Compose files now drain for five seconds, but the default remains
  30. A changed value counts from the next start, so 0.30.0 still stops with
  its old one. Allow enough time for a load balancer to reroute traffic.
- **[Check Graceful
  Restart](docs/how-to/upgrading.md#move-rustbgpd-to-0900).** With Graceful
  Restart on any neighbor, upgrade prefixd first, then rustbgpd to 0.90.0
  (minimum 0.88.0). Check remote proxy ping limits and `.env` for an old
  `PREFIXD_RUSTBGPD_IMAGE` pin; set `admin_down` or `graceful_restart = false`
  on neighbors known to be away; withdraw diversions before restarting the
  speaker.
- **[Check blackhole leases
  separately](docs/how-to/upgrading.md#check-speaker-support-and-blackhole-playbooks).**
  With only FlowSpec leased, an enforced blackhole step without listed sources
  blocks startup, saves and reloads. 0.30.0 could accept such a save while
  running, so run the new `prefixd --check` before stopping it. Check
  `blackhole.leased` and authorized sources: an empty list permits no detector,
  and VPN and lease capabilities show backend support, not a successful
  operation.
- **[Treat VPN creation returning `202` as
  accepted](docs/how-to/upgrading.md#check-speaker-support-and-blackhole-playbooks).**
  Preview can pass with the speaker offline. Check saved intent and speaker
  state instead of resending an unconfirmed request.

#### Playbooks, inventory and safelists

- **[Fix unreachable playbooks and invalid
  overrides](docs/how-to/upgrading.md#check-playbook-order-and-matchers).**
  Startup rejects unreachable playbooks, `min_sources` below 1 and confidence
  thresholds outside the finite range 0 to 1. Check `udp_amplification`
  fallback: the selected `udp_flood` thresholds apply.
- **[Check first-step
  TTLs](docs/how-to/upgrading.md#check-playbook-ttls-for-open-attacks).** An
  enforced FlowSpec TTL outside admission limits blocks saves and reloads but
  normally warns at startup. For `reports_end: true`, a reachable enforced
  police or discard TTL above the action's maximum attack age blocks startup
  even without correlation; leave room for retries.
- **[Check expiry before migration
  033](docs/how-to/upgrading.md#corroboration-and-migration-033).** Older
  passes have no policy identifier. The next report must meet the current
  gate, so extensions can stop even with `corroboration_met: true`.
- **[Preview reports without
  ports](docs/how-to/upgrading.md#destination-port-0).** For each detector and
  size threshold, test the port 0 fallback: `[0]` skips `require_top_ports`
  and can trigger a broader rule, even a blackhole. Existing rules and manual
  port 0 remain valid.
- **[Budget quota for split
  bans](docs/how-to/upgrading.md#destination-port-splitting-and-rates).** A
  long destination list can now create multiple rules instead of returning
  `422`. Each uses quota, and police rates divide across planned chunks of the
  first eight distinct allowed ports.
- **[Review protection loss before
  confirming](docs/how-to/upgrading.md#review-protection-loss).** Broad
  safelist additions and large inventory losses can return `409` or CLI exit
  12; review affected addresses before retrying as Admin. Send an empty reload
  body, `null` or a JSON object, and fix rejected edits on disk before a
  restart.
- **[Compare standby
  safelists](docs/how-to/upgrading.md#safelist-on-takeover).** A standby
  imports configured prefixes at takeover, not at startup. Check for extra
  exemptions before deploying.
- **[Check safelist results](docs/how-to/upgrading.md#safelist-results).**
  Expect `503` on standby and check state after `500
  mutation_outcome_unknown`. On `withdrawal_error` or `prefixdctl safelist
  add` exit 9, check active rules even though the entry was saved.

#### Detector integrations

- **[Upgrade controllers before
  FastNetMon](docs/how-to/upgrading.md#fastnetmon-restart-retries).**
  Reinstall the notify script on each host, remove `EVENT_POST_ATTEMPTS` for
  the ten-minute retry budget and preserve JSON error codes through proxies.
  Keep outgoing detection off until then and [review `min_bps` and
  `min_pps`](docs/how-to/upgrading.md#fastnetmon-outgoing-reports) against the
  new Community rates.
- **[Enable renewal only for reliable
  ends](docs/how-to/upgrading.md#open-attacks-and-migration-035).** A missing
  `reports_end` stays off; new installs enable it for FastNetMon and
  Alertmanager. Set `send_resolved: true` for Alertmanager and update jobs
  using the retention SQL with its new final statement.
- **[Use one stable ID per
  attack](docs/how-to/upgrading.md#late-detector-reports).** Keep the ID for
  retries and the end; a blank ID no longer deduplicates reports. Treat
  `attack_already_ended` and unban `rule_kept` as complete and `422
  attack_age_exceeded` as final, including in batch results.
- **[Accept recorded bans without a
  rule](docs/how-to/upgrading.md#handle-awaiting_corroboration-in-detector-clients).**
  Handle `paused` and `awaiting_corroboration` in replies and stored outcomes
  without resending. Check `reason` for unmet thresholds and individual items
  even on `200`.
- **[Validate detector
  fields](docs/how-to/upgrading.md#check-detector-sources-and-sizes).** Fix
  blank sources, negative `bps` or `pps` on bans, NUL characters and adapter
  event IDs over 1,024 bytes at the sender. [Map each generic webhook port
  list](docs/how-to/upgrading.md#check-webhook-port-formats) to one JSON array
  of integers; an invalid list now rejects the ban. Inspect `failed` and
  `results` for refusals.
- **[Remove duplicate JSON
  keys](docs/how-to/upgrading.md#update-the-api-clients).** Include nested
  objects and unmapped fields. Expect `422 invalid_body` on single events and
  corroborator signals, a failed item in a batch or `400` from a signal
  adapter.
- **[Read every rule in a ban
  response](docs/how-to/upgrading.md#update-the-api-clients).** Check
  `warning` and individual outcomes on `202`: a saved FlowSpec rule can be
  `unconfirmed` without an add attempt after a timeout or the six-second add
  window. Check reconciliation. A database failure before any rule is saved now
  returns `503 storage_unavailable` instead of `500` on `/v1/events` and
  `/v1/signals/fastnetmon`: retry with the same ID.

#### API, CLI and dashboard clients

- **[Read error codes instead of matching
  messages](docs/how-to/upgrading.md#update-the-api-clients).** Expect `code`
  and optional `details` even on request errors formerly returned as text or
  empty bodies. Read validation lists from `details.errors`.
- **[Parse timestamps](docs/how-to/upgrading.md#time-text-and-input).** Allow
  fractions without trailing zeros and use RFC 3339 in detector reports. Check
  the new upper bound and rejected spellings before sending historical or
  synthetic dates.
- **[Return the revision on every configuration
  save](docs/how-to/upgrading.md#update-configuration-writers).** Send the
  latest top-level `revision` with playbooks and alerting, and `{"config":
  {...}, "revision": "..."}` for correlation. Missing revisions return `400`;
  on `409 conflict_config_revision`, check `details.reason` before editing
  again.
- **[Check file ownership and
  backups](docs/how-to/upgrading.md#keep-configuration-file-access-after-upgrading).**
  Inspect modes on existing configuration and `.bak` files and set the
  directory group and setgid bit if operators need group access. New files use
  `0600`; serialized saves over 4 MiB fail.
- **[Preserve each playbook's
  `mode`](docs/how-to/upgrading.md#playbooks-that-only-observe).** Send every
  mode back when saving, or the request fails while any playbook observes.
  Before downgrading, restore the earlier file or remove whole observing and
  newly scoped playbooks: stripping only the fields can enable or broaden
  enforcement.
- **[Check HMAC variable
  names](docs/how-to/upgrading.md#update-configuration-writers).** Even
  disabled adapters require `PREFIXD_WEBHOOK_` followed by one or more
  uppercase ASCII letters, digits or underscores. Every signed-in role can
  read `auth.secret_env`, not the value; preserve the name on save and rotate
  any secret entered there.
- **[Remove NUL from operator and configuration
  text](docs/how-to/upgrading.md#check-configuration-text-for-nul).** Check
  stored settings, drafts, reasons, scopes and query filters. Correct `400
  validation_failed` rather than retrying unchanged.
- **[Use certificates in mTLS
  mode](docs/how-to/upgrading.md#password-login-is-refused-in-mtls-mode).**
  Password login returns `403 login_disabled_mtls` without creating a session.
  Use credentials mode for the dashboard.
- **[Keep the cookie on session
  outages](docs/how-to/upgrading.md#handle-authentication-storage-failures).**
  On `503` during login or session recovery, check PostgreSQL and the current
  session before signing in again. Retry failed logout after `503` or `500`:
  the session can still be valid.
- **[Distinguish pending withdrawals from
  failures](docs/how-to/upgrading.md#withdrawal-answers).** For a single rule,
  only `200` means done; `202` means pending and `not_saved` covers this
  attempt only. Check `withdrawal` for rules and diversions, verify state on
  missing or `unknown` markers, and inspect every bulk result because `failed`
  counts only `not_saved`.
- **[Allow gaps in older
  records](docs/how-to/upgrading.md#policy-decisions-and-migration-032).**
  Allow missing port coverage and policy decisions on older records. New
  detector rules and WebSocket updates show correlation at admission; older
  rows can show later group values.
- **[Update audit and account
  exports](docs/how-to/upgrading.md#update-account-reports).** Older
  controllers ignore new audit filters; upgrade before exporting. Allow a
  **Created by** column or nullable `created_by`, and include
  `sso_account.create` and `sso_account.restore` in directory reports.
- **[Review notification quiet hours](docs/how-to/upgrading.md#dashboard).**
  Hours now follow the display time zone in each browser. Select UTC to keep
  the previous schedule.

#### Alerts, health checks and logs

- **[Replace `mitigation.escalated` before
  startup](docs/how-to/upgrading.md#remove-escalation-filters).** Check both
  `prefixd.yaml` and `alerting.yaml`, and stop sending the obsolete mute.
  Replace the event or remove the destination; clearing a list can widen
  delivery.
- **[Update explicit event
  filters](docs/how-to/alerting.md#choose-events-per-destination).** Add
  `event.not_owned`, `event.outgoing_only`, `attack.unprotected` and
  `attack.ending` where needed; unfiltered destinations already include all
  four. Before downgrading, remove all four from filters and saved mutes and
  stop retries of outgoing-only reports.
- **[Opt in to operations
  alerts](docs/how-to/alerting.md#send-operational-incidents).** Set
  `operations: true` per destination. Do not add `operations.degraded` or
  `operations.recovered` to `events`: those names are refused. With
  `heartbeat_interval_seconds`, [accept `detector_silent` and
  `detector_traffic_stale`](docs/how-to/upgrading.md#detector-incidents-and-migration-038)
  in health, WebSocket and webhook causes, plus `detector_waiting` in health
  detail. After renaming a POP or changing the speaker backend, [close incidents
  that cannot
  clear](docs/how-to/upgrading.md#operations-incidents-and-migration-031).
- **[Review Prometheus rules before
  loading](docs/how-to/upgrading.md#update-monitoring).** Set `fence_domain`
  per deployment, POP and speaker target, shared by active and standby
  controllers. Upgrade controllers first, then check routing, thresholds, new
  zero series and the `InvalidSourceOnly` refusal label.
- **[Handle degraded and incomplete
  health](docs/how-to/upgrading.md#review-router-session-health).** Read
  `reasons` and `router_sessions`: one enabled peer down can degrade health
  with live enforced rules. Allow `503` after five seconds;
  `scrubbers_unavailable: true`, `active_mitigations: null` and missing
  shutdown counts mean unknown.
- **[Update lease
  monitors](docs/how-to/upgrading.md#update-lease-state-monitors).** Watch
  `estimate_lapsed`, `unknown` and `prefixd_injection_lease_renewal_overdue`.
  Only a complete speaker read confirms `expired` for the held generation.
- **[Update speaker logs](docs/how-to/upgrading.md#update-monitoring).** Match
  `export observation summary` once per affected pass and read
  `export_evidence.error` on the rule. Update Unix socket refusal matches and
  use `prefixd_rustbgpd_read_aborts_total{outcome="failed"}` for failed walks.
- **[Revise database
  alerts](docs/how-to/upgrading.md#review-database-timeout-alerts).** [Match
  SQLSTATE](docs/how-to/upgrading.md#update-monitoring) for errors that can
  include data, and distinguish `client_deadline` from `pool_timeout`.
  `database work timed out before commit` does not prove rollback.

### Known limitations

- **Renewal needs a running prefixd.** A rule whose TTL ends while prefixd is
  stopped or cannot reach PostgreSQL can end, even if the attack continues.
  Blackholes, rules with an old-format scope hash and manual rules are never
  renewed.
- **Router enforcement is not visible.** prefixd shows what the speaker holds
  and exports, and optional router session health. A rule that a router refuses
  or drops still shows as active.
- **What was not tested.** Junos checks used one virtual router and at most
  10.5 Mbit/s ([scope](docs/how-to/juniper.md#what-is-proven-and-what-is-not)).
  No router hardware, Cisco IOS XR, Arista EOS, live Entra ID or AD FS sign-in,
  or live scrubber was tested. Speaker, browser and interop suites run on amd64
  only.
- **Limits from 0.30.0.** The [0.30.0 known
  limitations](https://github.com/lance0/prefixd/releases/tag/v0.30.0) on
  standby renewal, unknown deferral commits, unleased rules, speaker calls
  already sent, and alert ordering still apply.

### Security

- **[Check Junos before opening a FlowSpec
  session](docs/how-to/juniper.md#junos-flowspec-flaws-october-2026).**
  JSA112187 covers routing process crashes and possible code execution on
  Junos OS. The tested vJunos-router 25.4R1.12 is affected. Use a fixed
  release for the router branch.

### Added

- **[Keep protection active during an open
  attack](docs/reference/configuration.md#open-attacks).** For sources that
  report ends, prefixd can renew a live detector FlowSpec rule at half TTL if
  the attack still qualifies. Renewals stop at the action age or rule lifetime
  limit, whichever comes first. The last renewal can be shorter than the
  normal minimum. Renewal never recreates an expired rule or extends a manual
  rule or blackhole.
- **Find attacks that lost protection.** Reports, address history and customer
  and detector details show whether open attacks still have rules.
  `attack.rules` lists up to 20 live rules. `prefixd_open_attacks` counts
  attacks by coverage. `attack.unprotected` warns about attacks without a live
  rule, partial refusals and unknown coverage, independently of ending
  warnings. It stays silent while a confirmed [scrubber
  diversion](docs/how-to/alerting.md#open-attacks-without-a-rule) covers the
  attack, and warns when that diversion ends first.
- **[See when a rule will stop](docs/reference/api.md#get-event).** Report and
  rule details explain when automatic protection ends and what action remains
  possible. `prefixdctl events show` and the event API expose
  `automatic_stop_at` and `renewal_blocked_reason`. Reports highlight stops
  within 15 minutes. The `attack.ending` alert also waits until half the
  interval has passed, measured from creation or, when renewal is blocked, the
  last update.
- **[Find the reports that kept a rule
  alive](docs/reference/api.md#list-events).** Open **Reports that kept this
  rule** in the full record for times, detectors and rates. The
  `mitigation_id` filter on `GET /v1/events` and `prefixdctl events list
  --mitigation-id` list bans that recorded the rule, newest first. A refused
  ban that renewed a smaller rule names it in `outcome_reason` instead.
- **[Pause automatic mitigation at one
  POP](docs/reference/api.md#automation-pause).** An Admin can pause with a
  reason. The pause survives restarts and takeover. Automatic rule creation
  and extensions stop. Unbans, expiry, reconciliation, speaker lease renewal
  and manual work continue. Check `GET /v1/automation/review` before resuming:
  paused bans do not replay.
- **[Watch for silent
  detectors](docs/reference/configuration.md#detector-heartbeats).** Set a
  maximum gap under Detectors. In credentials mode, send `POST
  /v1/detectors/heartbeat` with a source-bound ingest token. Optionally check
  that traffic counters advance. Status, health detail and `prefixdctl doctor`
  distinguish stale traffic from a missed heartbeat. Monitoring continues
  during a pause and changes no rules.
- **[Follow operational
  incidents](docs/how-to/alerting.md#send-operational-incidents).** One
  incident per POP tracks delayed withdrawals, failed speaker observations,
  repeated reconciliation failures and detector outages across takeover.
  Health detail includes `operations` and the WebSocket feed sends
  `operations_incident`. Subscribed destinations get `operations.degraded`
  when causes change and `operations.recovered` on resolution, with the same
  incident ID. OpenAPI now describes feed messages as `WsMessage`.
- **[Plot reported rates](docs/reference/api.md#reported-attack-rates).** `GET
  /v1/events/rates` returns 60 samples over 15, 30 or 60 minutes for the eight
  highest attacks, the remainder and the total. These are detector reports,
  not measurements at the router.
- **[Match playbooks by source, customer, service or attack
  size](docs/reference/configuration.md#match-criteria).** Set `source`,
  `customer_id`, `service_id`, `min_pps` or `min_bps`. All specified
  conditions must match. The first matching enforced playbook wins. Reorder
  playbooks in the dashboard and check warnings for missing inventory entries
  and discard or blackhole actions without a size threshold.
- **[Test a report before
  saving](docs/reference/api.md#preview-an-attack-event).** The dashboard,
  `prefixdctl events preview` and `POST /v1/events/preview` compare a report
  with loaded or draft playbooks. See the winner and excluded ports. Nothing
  is saved or announced.
- **[Observe a playbook without enforcing
  it](docs/reference/configuration.md#observe-a-playbook-before-enforcing-it).**
  New dashboard playbooks start in `observe` mode. Files without `mode` still
  enforce. Switching a live playbook to observe shows which playbooks could
  take over and requires confirmation if a discard or blackhole could take its
  place. Existing rules stay in place.
- **Compare proposed rules with real decisions.** The Playbooks page and `GET
  /v1/playbooks/observations/rules` show what would have been created,
  extended or refused. `GET /v1/playbooks/observations` totals results and
  added rule time. Allow about 400 MB per POP for up to 200,000 rows and 30
  days of observations.
- **[See why a rule was added](docs/reference/api.md#get-mitigation).** Rule
  details and `prefixdctl mitigations get` show the original playbook step,
  port group, fallback and corroboration evidence even after withdrawal. Lists
  and WebSocket messages include a `policy_decision` summary. The Attacks page
  shows which thresholds still need to be met or when the requirements are
  unknown.
- **Check port coverage.** Reports, IP history and duplicate ban responses
  include `port_coverage` for omitted, refused and unknown ports. Overview and
  Rules show the first three destination ports and a count of the rest. Rule
  CSV exports append `dst_ports` and `src_ports`.
- **Review configuration edits before saving.** Playbook, alerting and
  correlation editors show a summary and a comparison with secrets masked. A
  conflicting revision disables saving and shows the newer copy beside the
  draft. Copy unsaved work before replacing the draft.
- **Review changes to protection.** Reload shows gains and losses by address
  family and customer. Startup, takeover and configuration checks warn about
  lost coverage. `prefixdctl inventory coverage` finds gaps in announced
  prefixes. `event.not_owned` and `prefixd_events_not_owned_total` flag bans
  outside customer inventory.
- **Check destinations before adding manual rules.** Global and VPN FlowSpec
  previews warn when no customer owns a single destination. The dashboard asks
  for confirmation. The creation audit records `destination_owned` for
  destination rules, not source-only VPN rules. Unmanaged ranges remain
  ineligible.
- **[Import inventory from NetBox 4.7](docs/how-to/netbox.md).** `prefixdctl
  inventory import netbox` previews tagged customers, prefixes, services and
  assets. Use `--output` to replace the file. Exit 13 holds changes for review
  without writing. Move customers when they have [no live
  rule](docs/how-to/netbox.md#moving-from-a-hand-written-file). A new customer
  ID withdraws enforced network rules and stops the renewal of host rules.
- **Find pending withdrawals.** Filter with `status=withdrawing`. List and
  detail responses include `withdrawal_pending`; Operators and Admins can see
  the requester and reason. Health detail gives the backlog and oldest age. A
  `possible late add` warning identifies a completed withdrawal or expiry
  matching an unknown leased FlowSpec rule without deleting it.
- **[Search the full audit log](docs/reference/api.md#list-audit-entries).**
  Filter by action, actor, operation ID and victim address, or search for
  literal text. Address searches include later actions on the rule. Searches
  that exceed five seconds return `503`.
- **Export longer histories.** Use `--cursor` or `--all` with `prefixdctl
  events list`, `audit list`, `signal-groups list` and `mitigations list`.
  Allow 120 seconds per page. A later failure exits nonzero and marks output
  incomplete. `mitigations get` explains peer export evidence and `speaker
  list-routes` includes the read time in JSON.
- **[Identify who
  acted](docs/how-to/alerting.md#who-created-or-ended-a-mitigation).** Chat
  notifications name the requester. Webhooks and incident details include
  `actor_type` and `actor_id`. Access and `prefixdctl operators list` show who
  created a local account when recorded.
- **[Rotate API tokens](docs/reference/api.md#rotate-api-token).** An Admin
  session can issue a replacement with the original scope, detector and POP.
  Choose a new expiry or explicitly set none. Save the new secret when shown
  and revoke the old token after switching clients. Access flags tokens
  expiring in the next 14 days or expired in the last 14 days, regardless of
  table filters.
- **Check router sessions without announcing a rule.** `GET /v1/health/peers`
  and Overview show why a peer is disabled or held down. `prefixdctl doctor`
  with `--expect-peer` checks for missing peers and address families. `GET
  /v1/doctor` also reports ownership, leases and export. Exit 10 means a check
  failed and 11 means evidence is incomplete.
- **[Check UDP discard installation on virtual
  Junos](docs/reference/cli.md#prefixd-router-check).** Pipe `prefixdctl
  mitigations list --router-check` into `prefixd-router-check --rules -`. A
  stale or incomplete list yields no verdict. Only UDP host discards on
  vJunos-router 25.4R1.12 get verdicts. Overlaps yield `unknown`.
- **Monitor quota headroom and stalled work.** Active controllers sample quota
  usage every 15 seconds and report whether the read succeeded. Prometheus
  rules cover missing samples, overdue withdrawals, stalled shutdown, delivery
  errors, BGP sessions, token expiry and pauses over 30 minutes.
- **Check the running build and schema.** Status and health detail include the
  build channel, commit and dirty state when available, plus applied and
  expected schema versions. A mismatch can degrade health without changing
  readiness. `prefixdctl version` identifies the local CLI.
- **[Verify an upgrade before changing the
  host](docs/how-to/upgrading.md#verify-before-upgrading).** `prefixdctl
  update verify` checks signed artifacts online or offline and compares live
  mounts and network mode with Compose without replacing containers. Linux
  release archives now include the systemd service and speaker drop-ins;
  [compare local
  edits](docs/how-to/upgrading.md#systemd-units-in-the-release-tarball) first.
- **Catch up after a dashboard disconnect.** A reconnect message links to
  rules added or ended during the gap, subject to notification preferences. If
  the check is incomplete, the message says rules may have changed. New
  installations show setup steps before the first report. Single-key shortcuts
  can be disabled without losing keyboard search. Search links to all matching
  rules or reports and shows source-only prefixes. Closing search restores
  keyboard focus.
- **Connect detectors and test locally.** See the new [custom and signed
  webhook recipes](docs/README.md#how-to) and [FastNetMon
  Community](docs/tutorials/fastnetmon-starter.md). Use the [FRR
  overlay](docs/how-to/frr-lab.md) with either quickstart profile and [follow
  an attack from report to review](docs/cookbook/attack-to-review.md).
- **Practice recovery.** The [failover and backup
  guide](docs/how-to/failover-and-backup.md) includes a drill for controller
  loss, database promotion and restore with live speaker rules. Compare [what
  stays
  installed](docs/reference/speaker-backends.md#controller-stop-and-failure-behavior)
  during an outage by rule type and lease setting.
- **Set up directory sign-in on Compose.** The [OIDC
  walkthrough](docs/how-to/oidc.md#compose-install-step-by-step) includes an
  HTTPS example and a local Admin sign-in check for an issuer outage.
- **Check receipt and filtering separately.** The [Juniper MX
  walkthrough](docs/how-to/juniper.md) follows a test rule through withdrawal.
  The [VPN
  checks](docs/how-to/vpn-flowspec.md#check-the-rule-on-the-speaker-and-router)
  distinguish global validation from VPN import. In the [FRR 10.7.1
  lab](docs/reference/vendors.md#support-matrix), received redirect rules
  redirected no packets.

### Changed

- **The dashboard has a new design.** Every page is rebuilt with one layout for
  lists, details and forms, in light and dark. Details open beside the list,
  and each page also works on a phone and with the keyboard alone.
- **Overview and Live share the home page.** The dashboard remembers the last
  view. Open `/?view=live&wall=1` for a full-screen display with warnings for
  stale data or a lost connection. Detector rates replace the old charts and
  activity feed.
- **The dashboard calls mitigations rules, events reports, signal groups
  attacks and sources detectors.** History groups Reports, Changes and One
  address. Settings includes Alerts, Access and System. Old links still work.
  The bat is the new logo.
- **Share a filtered list.** Rules, Reports, Changes, One address and Attacks
  keep filters in the URL, not the number of loaded rows. Invalid filters show
  an explanation instead of unfiltered results. Changes searches the full
  audit log and can load past 1,000 entries.
- **Check direction before acting on a report.** The Reports page shows the
  outgoing rate for outgoing attacks and both directions in the details.
  Report CSV exports append `action`, `direction`, `outgoing_bps` and
  `outgoing_pps`. Changes exports append `victim_ip` and `reason`.
- **Attacks lists every attack by default.** The states are now "Waits for
  reports", "Rule added" and "No new rule" instead of Open, Resolved and
  Expired. API values and links stay the same.
- **The Rules list opens on active and withdrawing rules**. Select up to 100
  rules to withdraw together. The confirmation names the address for a single
  withdrawal. The rule timeline separates the request from completion,
  including a withdrawal that needed a retry. Routine extensions no longer
  trigger notifications.
- **Check what the speaker confirmed.** Rule details distinguish saved intent,
  speaker acceptance, a rule still held by the speaker and export to peers.
  Unsupported, failed and stale reads have different labels. Export to a peer
  does not prove router enforcement. Human-readable CLI output distinguishes
  active intent from a dry run.
- **Add rule replaces Mitigate now.** Find custom rules and blackholes under
  **Add by hand**. Preview refusals retain `failed_check` and `reason`. Press
  `/` for search, `n` to add a rule, `g s` for Scrubbers or `g y` for System.
  In Live, `J` and `K` select a rule and `Enter` opens it.
- **Review settings beside the list.** Check report counts and weights under
  Detectors, affected rules under Protected addresses and speaker rules under
  System. Scrubbers lists outstanding diversions first.
- **An unban can leave a shared rule in place.** With end reporting on for any
  source, `kept_mitigation_ids` lists rules still needed by another open
  attack or whose last change has no recorded end. A retry uses the stored
  decision, even after a hold ends. Selection accounts for changes while the
  unban waited for the rules.
- **A larger attack must qualify for the selected playbook.** A pass under a
  different playbook no longer suffices. While the larger attack waits for
  corroboration, the same detector can keep a smaller police rule if current
  policy still allows it. The answer is `extended` with a reason naming both
  playbooks. A refused larger rule can also leave the smaller one renewed:
  check `details.renewed` even on a refusal.
- **Outgoing-only reports warn instead of limiting the sender.** An explicit
  outgoing ban with incoming rates below one tenth of outgoing rates in both
  packets and bits returns `outgoing_only`. Check the host and outbound
  traffic: FastNetMon Community may report no further attack on the host until
  the ban ends.
- **API errors distinguish `503 standby` from `503 fence_lost`.** Batch,
  signal and bulk failures carry individual codes. Decode errors identify the
  field without repeating submitted values. The dashboard proxy reports `502
  upstream_unreachable` when it cannot reach the controller.
- **A pending withdrawal keeps the original request.** A repeat returns `202`
  with the original operation ID, time, actor and reason without sending
  another delete. A lost commit reply can return `503 withdrawal_unknown`; an
  unconfirmed session write can return `500 mutation_outcome_unknown`. An
  inactive rule returns `400 mitigation_not_active`. The CLI exits 1 for
  pending or unknown results. Bulk `200` responses add `pending` and `unknown`
  counts.
- **Database waits apply to the whole ban.** One detector event shares five
  seconds of reads and write preparation across its rules. Commit can take
  longer. A storage outage before any success returns `503`; a native batch
  returns `207` with a rejected item. If another rule succeeded, check the
  `202` warning. Replaying that ID does not fill in missing rules.
- **Manual rules and scrubber operations allow five seconds for database reads
  and write preparation.** An unconfirmed diversion withdrawal can block all
  profiles and trigger withdrawal of outstanding diversions across profiles on
  the next pass. Before commit, a storage outage on diversion withdrawal
  returns `503 storage_unavailable` with `not_saved`.
- **Safelist additions record covered withdrawals before sending deletes.**
  Each withdrawal gets five seconds of database preparation. The `201` lists
  only confirmed completions.
- **Export checks share ten seconds per pass.** The controller sizes requests
  for the peer count and observed response time. After takeover, an earlier
  FlowSpec inventory failure no longer counts as current. Earlier evidence
  remains `historical` until refreshed. `prefixd_bgp_session_up` excludes
  retention-only peers.
- **Incomplete rustbgpd replies no longer count as success.** A blackhole add
  without an outcome stays unconfirmed. Missing page versions or inconsistent
  row counts fail the blackhole inventory read.

### Fixed

- **Restarting the controller no longer resets the lease countdown.** Health
  uses the time left on the generation rustbgpd reports. Restart loops no
  longer reset the renewal limit based on the latest stored expiry of leased
  rules. An individual rule can still outlive its TTL while another shares the
  lease.
- **A standby can start during a leased rule addition.** Startup rechecks
  active rules and pending withdrawals before refusing an unexplained speaker
  route. A failed read still stops startup.
- **Remote rustbgpd connections recover after a silent network drop.** HTTP/2
  keepalive lets the next call reconnect. Check [proxy ping
  limits](docs/reference/speaker-backends.md#remote-mtls); an interrupted call
  can still fail and a slow reconnect can cost a lease.
- **Blackhole cleanup no longer deletes or audits a route twice.** Before
  deleting an apparent orphan, prefixd checks the exact local route again. A
  changed, foreign or ambiguous route stays untouched. An incomplete read
  cannot authorize a delete.
- **Expiry no longer waits for a full repair pass.** The active controller
  checks once a second and between repair candidates, normally withdrawing due
  rules within about two seconds. A failed read or delete pauses checks until
  the next pass. A background add or delete has 30 seconds of speaker time
  across retries.
- **A locked table no longer stalls reconciliation indefinitely.** Each repair
  or cleanup candidate has five seconds for database reads and write
  preparation. A failed read never counts as an empty inventory.
- **Export checks account for round-trip time** instead of shrinking batches
  when most of the delay is per request. An aborted read reports a changed
  speaker view rather than assuming local intent changed.
- **A bulk acknowledgment no longer deadlocks with a detector unban.** Unbans
  also release the rule lock between saved withdrawals. The 13-second
  withdrawal wait covers all targets together. On `503 withdrawal_incomplete`,
  reconciliation still retries saved withdrawals.
- **Audits now distinguish delayed withdrawals from cleanup.** Withdrawal and
  expiry entries include `requested_at` and the original actor, reason and
  operation ID. Blackhole cleanup records the route and owner without a
  withdrawal operation ID.
- **A late ban cannot undo a matching end.** A stored end suppresses the ban
  for up to 24 hours. A ban now waits up to three seconds in total for pending
  withdrawals before admitting available rules.
- **A duplicate match in an amplification playbook no longer causes a partial
  failure.** The first match wins. Repeated destination ports count once in
  new manual and detector rules and previews. Reports retain the original
  list.
- **A repeat ban cannot refresh a host FlowSpec rule outside the timer
  limits.** Checks and saves also consider settings on disk for the next
  restart. Existing conflicts can warn so operators can repair playbooks one
  at a time.
- **A malformed webhook port list cannot silently widen a rule.** Generic
  webhook bans fail instead of discarding bad port values. An unban can still
  proceed without invalid optional measurements.
- **Unreadable stored events no longer cause endless webhook retries.**
  Alertmanager and generic webhooks flag `internal_error` on the item and
  return `200` unless another item needs a retry. Native batches report `207`.
  A failed local route lookup before an unleased detector blackhole requests a
  retry instead.
- **FastNetMon Community preserves delivery order across retries.** A later
  ban waits for an earlier unban at the same address. An outgoing unban
  cancels only waiting outgoing bans. Large dumps no longer exceed the
  command-line limit or truncate source port counts.
- **Only the stored safelist decides about live rules.** An entry deleted
  through the API but still in `prefixd.yaml` refused extensions and source-only
  VPN rules and stopped automatic renewal. The other way round, a new ban still
  extended the live rule of a single address on the safelist. A ban that would
  otherwise add or extend a rule there is now refused as `safelisted`, and the
  live rule ends at its deadline. A restart, or the first takeover by a standby
  that started after the deletion, imports the file again: remove the entry from
  every file and restart such standbys.
- **A standby no longer changes the active safelist at startup.** At first
  takeover it skips entries deleted since it started. Deletion now requires
  the active controller and an audit record. A lost commit reply prompts a
  state check instead of a claim that nothing changed.
- **Customer history includes addresses covered by a prefix.** IP history and
  incident reports no longer require an exact asset match. Signal groups
  retain customer, service and interface information that arrives during an
  update.
- **Reload refuses missing or unreadable required files** instead of skipping
  a section. A separate configuration file no longer requires environment
  variables used only by the inline settings it replaces.
- **Reloading alerts no longer reopens a resolved incident.** A pending
  trigger retry cannot undo a later resolution, including after a destination
  is removed.
- **Database stalls cause less disruption.** Idle controller write
  transactions release locks after five seconds between statements. Canceled
  authentication reads no longer tie up connections indefinitely, and token
  last-use times can lag under load. A slow count no longer delays shutdown.
- **The dashboard recovers after a controller outage.** The live feed
  reconnects and temporary read failures retry, unlike `403` and `404`. During
  a burst of rule messages, the dashboard refreshes each feed once at a time
  and reads the last change again. A failed lookup of related rules no longer
  looks like an empty list.
- **The dashboard no longer repeats old speaker evidence.** While the speaker
  does not answer, rules read "Not confirmed" with the time of the last read.
  Paused automation stays visible beside other warnings.
- **Failed session checks no longer force sign-in.** A failed sign-out leaves
  the session visible and offers a retry. Login errors explain invalid
  credentials, an unavailable controller or disabled password login instead of
  showing raw JSON.
- **Canceling a blackhole clears the confirmation.** Enter the address again
  on the next request.
- **`prefixdctl` hides credentials in errors** and escapes control and
  invisible formatting characters in human-readable output. Unset
  `PREFIXD_TOKEN` when switching to the dashboard's `PREFIXD_TOKEN_FILE`
  setup. Setting both to nonempty values is an error.
- **CLI filters treat values literally.** Special characters in `mitigations
  list` filters no longer change the query. Remove any percent-encoding your
  scripts add. The command suggests `--all` when more rows exist. `mitigations
  withdraw -f json` prints JSON even when the withdrawal is pending.
- **OpenAPI now describes VPN creation on `202`, configuration and alert test
  responses, valid action values and `401` errors on statistics, POP and IP
  history reads.**
- **Compose bootstrap waits for controller startup** before reading operator
  accounts. Running it just after `docker compose up` no longer races the
  creation of the operators table.
- **[Directly connected eBGP routers can reach
  rustbgpd](docs/tutorials/quickstart.md#peer-with-a-router).** The optional
  `docker-compose.router.yml` uses host networking for TTL 1 neighbors and
  IPv6 BGP sessions.
- **Main dashboard pages fit a 390-pixel screen at 200% text.** A diversion
  export with no peer session now explains why nothing was sent.

## [0.30.0] - 2026-12-20

prefixd 0.30.0 adds opt-in detector unban holds and a rollback command for
migration 028. This release includes a signed manifest and native Linux
arm64 images and tarballs. If you use rustbgpd, upgrade it to v0.88.0
before starting prefixd 0.30.0.

### Upgrade notes

- **Verify the signed release before installing it.** Releases now publish
  `prefixd-release-manifest.json` and its Sigstore bundle, with no unsigned
  fallback. Verify the signature and digests first, then install by digest.
  Releases through 0.29.1 have no manifest. See
  [Verify a signed release](docs/how-to/upgrading.md#verify-a-signed-release).
- **Upgrade rustbgpd to v0.88.0 first, while 0.29.1 keeps running.** Startup
  refuses v0.87.0 and older, and migration 028 runs before the version check.
  Finish every preparation step before the first speaker restart, including
  `rustbgpd --check` and `rbgp` script updates for `--json --json-version 2`. Operators with
  Linux FIB tables (v1–4 needs a v0.87.0 hop first), scrubber diversions or an
  RPKI filter have extra pre-restart steps. Wait for reconciliation before
  upgrading prefixd. Follow [v0.29.1 → 0.30.0](docs/how-to/upgrading.md#v0291--0300).
- **Check your RPKI filter if you use blackholes.** From rustbgpd v0.87.0, the
  speaker can rate local blackholes RPKI-Invalid and withhold them
  (`export_policy`). Permit BLACKHOLE (`65535:666`) ahead of any Invalid deny on
  every validating hop before restarting the speaker, then test one ban. FlowSpec
  is unaffected. See [RPKI filters](docs/reference/speaker-backends.md#router-and-speaker-requirements).
- **Check `prefixd.yaml` before stopping 0.29.1.** Remove
  `timers.quiet_period_after_withdraw_seconds`, which 0.30.0 now refuses at
  startup, reload and `--check`. Run the 0.30.0 binary's `prefixd --check`
  before stopping controllers.
- **Compose installs a release, not moving `main` builds.** `docker-compose.yml`
  now pins the release tag and auxiliary image digests, and adds a `/v1/ready`
  healthcheck to both controller profiles. Set `PREFIXD_IMAGE` to
  `ghcr.io/lance0/prefixd:main` and `PREFIXD_DASHBOARD_IMAGE` to
  `ghcr.io/lance0/prefixd-dashboard:main` to keep tracking main, or override the
  healthcheck for `http.tls` or a custom port. See
  [Compose release pins and healthchecks](docs/how-to/upgrading.md#compose-release-pins-and-healthchecks).
- **Stop every controller on the database for migration 028 (one-way).** Leave
  the speaker running, take a final backup, then start 0.30.0 and wait for
  readiness before starting standbys. Validating a `CHECK` scans `mitigations`
  under `ACCESS EXCLUSIVE`; count the whole stop, backup and scan against the
  remaining lease. To downgrade, restore that backup into a separate database,
  then follow the [rollback 0.30.0 to 0.29.1](docs/how-to/upgrading.md#rollback-0300-to-0291)
  procedure. See [v0.29.1 → 0.30.0](docs/how-to/upgrading.md#v0291--0300).
- **Give nginx or your proxy matching API timeouts.** The dashboard now bounds
  requests (60 s default; 70 s alert test; up to 290 s bulk withdraw). Add a
  600-second read timeout on `/api/prefixd/` in custom proxy configs so large
  bulk withdrawals are not cut off at 60 seconds. See
  [HTTPS via nginx](docs/how-to/deployment.md#https-via-nginx-recommended-for-production).
- **Update scripts for distinct `prefixdctl` exit codes.** Codes are now `0`
  success, `1` other failure, `2` usage, `3` connection, timeout, redirect, TLS
  certificate or required-body failure, `4` 401/403, `5` 404, and `6` 400/422.
  `update check` and `rollback` never use `3`–`6`. See
  [exit codes](docs/reference/cli.md#exit-codes).
- **Detector unban holds are opt-in; review API field changes.** Holds default
  to off; test in a lab before enabling, and accept `unban_deferred` in unban
  clients. Even with holds off, mitigation and WebSocket JSON add
  `unban_hold_until` and `deferred_by` (`null`), `GET /v1/config/settings`
  replaces `quiet_period_after_withdraw_seconds` with `unban_hold_seconds`, and
  `GET /v1/health/detail` reports `"database": "error: unavailable"` on failure.
- **Update log alerts and `--check` matchers.** Startup and reload log
  `unknown configuration key ignored`. `prefixd --check` prints
  ``<file>: unknown key `<key>`; ignored`` to stderr (no next-release refusal). Repeatable
  SSO failures, `ignored unusable SSO issuer signing keys` and `password
  sign-in failed` warn once per minute with `suppressed` ([details](docs/how-to/upgrading.md#sign-in-failure-warnings)).
  Alert drops log `dropping alert delivery because destination queue is
  saturated`; unban DB errors log `detector unban storage access failed`.

### Known limitations

- **Standby renewal after a deferred unban.** A standby refreshes its lease
  bound once per reconciliation interval (30 s default) without sharing bounds
  with the active controller. If PostgreSQL fails first, it keeps the rule's
  original TTL as its bound (up to 120 s past it at defaults; [ADR 036](docs/adr/036-unban-hold.md#5-bounds)).
- **Unknown deferral commit during a long outage.** If a deferred-unban commit
  times out or fails after `COMMIT` is sent, renewal lowers to the hold deadline.
  If the commit actually rolled back and PostgreSQL stays down past that bound,
  rustbgpd removes the rule early until the next database read restores it.
- **Unleased rules during a hold.** GoBGP rules and unleased rustbgpd rules
  still need a running controller to expire. If prefixd stops during a hold, a
  deferred rule stays announced until prefixd returns or the speaker drops it,
  even though the detector already unbanned.
- **Speaker calls already sent.** Canceling an add or losing the controller
  fence stops retries and later calls, but cannot recall an RPC already sent on
  the connection. The next reconciliation pass corrects any drift.
- **Alert ordering and restarts.** For PagerDuty and Opsgenie, a timed-out
  `mitigation.created` request can still arrive after a resolve, and a config
  reload resets per-destination ordering. Alerts queued in memory are lost on
  controller restart ([current limits](docs/how-to/alerting.md#current-limits)).
- **What was not tested.** Qualification did not test data-plane forwarding on
  a real router, external alert providers, sign-in through a real identity
  provider, or production-size `mitigations` scan time for migration 028.
  Speaker, browser and interop suites still run on amd64 only.

### Security

- **vite** — Updated 8.3.6 → 8.3.7, which fixes remote code execution through
  a dev server exposed to the network (GHSA-p4f5-76q4-ffq7, critical). The
  dashboard image is not affected: it contains no Vite. Vite is used only to run
  the dashboard tests; `bun run dev` and the production build use Next.js.
- **semver** — Updated 7.8.5 → 7.8.6, which fixes slow parsing of crafted
  version ranges (GHSA-rfgr-cjwv-66j6, moderate). The dashboard image includes
  semver as a dependency of sharp, which Next.js installs. In the image only
  sharp loads it, and sharp parses ranges from its own package metadata, not
  from requests.

### Added

- **[Apply and verify a database rollback](docs/reference/cli.md#roll-back-a-database).**
  `prefixdctl rollback` compares a stopped schema 028 database with a restored
  0.29.1 backup; `--commit` applies route, access, purge, sequence and
  `rollback.apply` audit-receipt changes atomically (repeating it is a no-op; a
  lost reply reports an unknown outcome). `rollback verify` checks convergence
  after old startup, keeping access failures visible while routes are pending.
  Live tests covered the control plane on rustbgpd 0.88.0 and GoBGP 4.10.0,
  not router enforcement or fresh directory sign-in. See
  [rollback 0.30.0 to 0.29.1](docs/how-to/upgrading.md#rollback-0300-to-0291).
- **Detector unban holds (ADR 036).** `timers.unban_hold_seconds` (restart-only;
  in `restart_required`) and playbook `unban_hold_seconds` defer unbans until
  the hold deadline (off by default). `GET /v1/events`, Alertmanager/webhook
  items and the Events pill add `unban_deferred`; mitigations and WebSocket
  `mitigation_updated` add `unban_hold_until` and `deferred_by`. Adds `unban_deferred`,
  `unban_deferral_cleared`, `superseded_deferral`, `prefixd_unbans_deferred_total{pop}`
  and `detector unban hold exceeds a playbook TTL`.
- **Account security actions are audited.** Local operator create (including
  `prefixdctl operators create`, actor `prefixdctl`), delete, password change or
  reset, and directory account delete now write `operator.create`,
  `operator.delete`, `operator.password_change` or `sso_account.delete` in the
  same transaction; audit failure rolls back the change. No password, hash,
  session ID, issuer or subject is recorded ([account actions](docs/reference/api.md#account-actions)).
- **Signed release manifest.** Releases publish `prefixd-release-manifest.json`
  and its Sigstore bundle binding the tag, commit, amd64/arm64 image index
  digests, tarball and SBOM digests, rustbgpd minimum and qualified upgrades.
  The release workflow signs it before moving version tags, and the install
  contract verifies it on both architectures ([Release manifest](docs/reference/release-manifest.md)).
- **Check for a stable release** from Administration → Status or with
  `prefixdctl update check`. Both compare the running controller with the latest
  stable GitHub release and link to its notes and
  [upgrade steps](docs/how-to/upgrading.md#check-for-a-release). Checks run only
  on request and install nothing.
- **Linux arm64 images and tarball.** `prefixd` and `prefixd-dashboard` are now
  multi-arch indexes for linux/amd64 and linux/arm64, and releases add
  `prefixd-linux-arm64.tar.gz` (Debian 12, glibc 2.36) in `SHA256SUMS`. CI runs
  the Rust suite and one rustbgpd Compose quickstart natively on arm64.

### Changed

- **rustbgpd v0.88.0 minimum.** Startup refuses v0.87.0 and older. Compose pins
  the v0.88.0 image digest, and the vendored speaker proto matches v0.88.0.
  GoBGP is unaffected.
- **`timers.quiet_period_after_withdraw_seconds` removed.** `prefixd.yaml` now
  refuses the unused key, and `GET /v1/config/settings` exposes
  `timers.unban_hold_seconds` instead.
- **Distinct `prefixdctl` exit codes.** Transport, timeout, redirect, TLS
  certificate and required-body read failures now exit `3`; HTTP 401/403 exits
  `4`, 404 exits `5`, and 400/422 exits `6`. `update check` and `rollback` keep
  `0`, `1` and `2` only.
- **Unknown configuration key messages.** Startup, reload and `prefixd --check`
  now report `unknown configuration key ignored` / `unknown key ...; ignored`
  without promising refusal in the next release.
- **Compose image pins and readiness healthcheck.** `docker-compose.yml` pins
  the release and auxiliary images, `scripts/release-prepare.sh` moves the
  release pins, and both controller profiles check `/v1/ready`.
- **Dependency updates.** Controller: ecdsa 0.17.0 → 0.17.1 in both lockfiles,
  hyper-util 0.1.21 → 0.1.22, inquire 0.9.4 → 0.9.5, rcgen 0.14.10 → 0.14.12,
  rustls-native-certs 0.8.3 → 0.8.5, tonic-build 0.14.9 → 0.14.11 and
  tonic-prost-build 0.14.6 → 0.14.11. Dashboard: @radix-ui/react-alert-dialog
  1.2.1 → 1.2.5, @radix-ui/react-checkbox 1.4.1 → 1.4.5, @radix-ui/react-dialog
  1.3.1 → 1.3.5, @radix-ui/react-dropdown-menu 2.2.1 → 2.3.0,
  @radix-ui/react-label 2.1.17 → 2.1.20, @radix-ui/react-select 2.4.1 → 2.5.0,
  @radix-ui/react-slot 1.5.0 → 1.5.3, @radix-ui/react-tabs 1.2.1 → 1.2.5,
  @radix-ui/react-tooltip 1.4.1 → 1.5.0 and motion 15.0.2 → 15.0.3. Dev only:
  oxlint and @oxlint/plugins 1.97.0 → 1.98.0, @vitejs/plugin-react 6.3.0 →
  6.3.1 and vitest 5.1.0 → 5.1.2.

### Fixed

- **Bans just after a correlation window closes.** Before the next sweep, a
  ban for the same victim and vector could return HTTP 500 and leave a stored
  event without a mitigation. The ban now starts a new signal group immediately.
- **A new rule that the speaker refused no longer stays active.** When another
  injection owner already held the same FlowSpec rule or blackhole, prefixd
  answered `409` but left its own mitigation active, although it was never
  installed. Reconciliation then reported an error on every pass until the
  mitigation expired. prefixd now withdraws it at once and records the reason in
  the audit log. The other owner's rule was never changed.
- **Database details stay out of API answers.** Generic database errors now
  return `"The database could not complete the request; check the current state
  before retrying."` (including batch, Alertmanager, webhook and health
  peer-observation errors). `GET /v1/health/detail` reports
  `"database": "error: unavailable"` and logs `database health check failed`.
  The full database driver error is logged.
- **Shared five-second database budget for withdrawals and extensions.** Each
  operator withdrawal (and each bulk item) shares five seconds after acquiring
  the lifecycle lock, reserving one second for completion. Lifetime extension
  shares five seconds through preparation. On a preparation timeout it logs
  `lifetime update timed out; no change saved`. Speaker calls and commit replies
  stay outside the budget.
- **Bounded unban reads and detached commits.** An unban's reads share one
  five-second deadline, and its commit has a five-second deadline (`503`) that
  a client disconnect no longer cancels. Storage errors now log
  `detector unban storage access failed`.
- **An unban event ID is decided once.** The stored decision is rechecked inside
  the commit transaction, so a resend overlapping a landing commit answers from
  that decision instead of withdrawing a newer ban.
- **Controller fence checked across every write and speaker call.** Unbans,
  expiry, repair, FlowSpec/blackhole mutations, withdrawal completion, and
  scrubber adds, renewals, saves and preview now stop on any fence loss since
  the turn began, even if reacquired. Mid-request loss returns `503`
  (uncommitted writes, unbans, extensions, scrubber), `202` (`"announcement_outcome":
  "unconfirmed"`), `409` (retired refusal), `200` `withdrawal failed` (bulk) or
  `201` `withdrawal_error` (safelist); see [standby controller](docs/reference/api.md#standby-controller).
- **Expired scrubber diversion no longer disarms its profile.** It now leaves
  through its own withdrawal while healthy diversions keep running.
- **No add is started at or after its mitigation's expiry.** FlowSpec and
  blackhole adds and repairs recheck expiry after the last read and before every
  attempt, canceling waits past the TTL.
- **Alert destinations no longer delay or drop each other.** Each destination
  has its own queue (`max(1, 64 / configured destinations)`), and alerts and
  `POST /v1/config/alerting/test` fan out concurrently. A full destination drops only
  its own deliveries, increments `prefixd_alerts_dropped_total{destination}`,
  logs `dropping alert delivery because destination queue is saturated` and
  reports an error in test results, never logging URLs, tokens or names.
- **PagerDuty and Opsgenie incidents no longer reopen after resolve.**
  Withdrawal or expiry cancels pending `mitigation.created` retries at each
  destination, and resolves wait for an in-flight trigger. Chat and generic
  destinations are unchanged.
- **Dashboard dialogs recover when a request gets no answer.** API requests use
  a 60 s default deadline (70 s alert test; 60 s plus 3 s per bulk target, up to
  290 s). Timeouts and 502/504 proxy errors report an unknown outcome instead of
  hanging, re-enabling Cancel, retry and close.
- **Bulk withdraw lists targets and retries failures.** `Withdraw selected (N)`
  shows each target's scope, action and expiry, marks refresh changes, lets you
  retry failed or unanswered targets with the original reason, and separates
  `No longer active` items from local completions.
- **Request IDs cover early refusals and detached work.** Early `429` and `413`
  responses and refused directory callbacks echo `x-request-id` and log under
  it; rate-limit warnings, scrubber changes, alert delivery and token use stamps
  keep the causing request's ID. WebSockets never hold the request span.
- **Reduced motion in the event details panel.** The panel now reads the
  reduced-motion preference before its first render so it opens in place with
  the updated Radix dialog packages.
- **Mitigate now shortcut and mobile audit layout.** On the Mitigations page,
  `n` and **Mitigate now** reopen the form without clearing filters. On phones,
  audit entries give the actor its own line.
- **Failed password sign-ins are visible at the default log level.** Invalid
  logins now log `password sign-in failed` at `WARN` at most once a minute with
  `client` and `suppressed`, and no longer log `operator not found` or
  `invalid password` with usernames at `DEBUG`.
- **Directory sign-in warnings bounded and session saves classified.**
  Repeatable pre-validation failures (including token exchange and when SSO is
  off) share one warning per stage, reason and OAuth error per minute. ID token,
  role, grant and session failures still log every time. Failed session saves
  now log `SSO sign-in failed` with `stage=session`, `reason=session_store`
  and, when available, `http_status`; `SSO sign-in succeeded` logs only after
  the save commits.
- **The nginx log check supports HTTPS files.** `scripts/test-nginx-logs.sh` now
  handles HTTPS configs with a temporary self-signed certificate using `openssl`.

## [0.29.1] - 2026-12-14

prefixd 0.29.1 fixes a crash that affects every release from 0.9.0 through
0.29.0. Upgrade soon. Many overlapping API requests could end the controller
process, and the requests did not need an account. Until you upgrade, let only
trusted networks reach the API, and do not raise `http.rate_limit`. This release
also fixes two log floods that had no limit and needed no credentials, and keeps
a blank `RUST_LOG` from turning off all logging. There is no migration and no
change to `prefixd.yaml`. If you run your own Compose file or systemd unit,
update its `RUST_LOG`.

### Upgrade notes

- Follow [0.29.0 → 0.29.1](docs/how-to/upgrading.md#v0290--0291): replace the
  controller and dashboard, and check `RUST_LOG`. The schema stays at version 27,
  so controllers that share a database can be upgraded one at a time, and going
  back to 0.29.0 needs no database restore. rustbgpd 0.83.0 remains the minimum.
  From a release older than 0.29.0, follow the sections up to
  [0.28.0 → 0.29.0](docs/how-to/upgrading.md#v0280--0290) first.
- **Update `RUST_LOG`.** The Compose file and systemd unit of earlier releases
  set it, and it replaces the default log filter. The fix below for HTTP/2 and
  TLS library warnings therefore does not apply to a deployment that keeps the
  old value. Take the new file, or copy its `RUST_LOG`. A `log_level` with
  per-target directives needs the same change. See
  [library warnings from clients](docs/how-to/upgrading.md#library-warnings-from-clients).
- **`prefixd_reconciliation_repairs_total` no longer rises on a plain
  controller restart.** Against rustbgpd, re-adding a leased rule or blackhole
  route that the speaker still holds unchanged now counts in the new
  `prefixd_lease_readds_total{status}`. Review alerts and dashboards that
  allowed for the old rise: any increase in the repair counter is now a missing
  or changed rule. It still rises after a speaker restart or a lapsed lease. To
  watch failed announcements of leased rules, include
  `prefixd_lease_readds_total{status="error"}`. See
  [lease re-adds and repairs](docs/how-to/upgrading.md#lease-re-adds-and-repairs).
- **`rate limit exceeded` is no longer logged for every refused request.** Each
  request class logs its first refusal, then at most one line every 60 seconds.
  The new `suppressed` field counts the refusals in between, and `client` is only
  the client of the request that caused the line. `SSO sign-in failed` with
  `reason` `rate_limited` follows the same limit. Alerts and scripts that count
  these lines or collect client addresses from them need a change; use
  `prefixd_http_rate_limited_total{class}` for the count. See
  [rate-limit warnings](docs/how-to/upgrading.md#rate-limit-warnings).
- A failed blackhole announcement during reconciliation now logs
  `failed to re-announce blackhole route` instead of
  `failed to repair blackhole route`, because it can be a lease re-add. Update
  any log search for the old text.

### Known limitations

- Clients without credentials can still make the log grow, at the rate that the
  rate limiter admits. For example, each request to start an SSO sign-in logs
  `SSO sign-in failed` with `reason` `not_enabled`, even when SSO is off. At the
  stock limit, that was about 17 KB/s, or roughly 1.5 GB a day. nginx also logs
  every request, and the shipped Compose file sets no limit on container logs.
  Set a limit for every service; see
  [log size](docs/how-to/deployment.md#log-size).
- The [0.29.0 known limitations](https://github.com/lance0/prefixd/releases/tag/v0.29.0)
  still apply, except that a controller restart no longer counts retained leased
  rules as repairs.

### Security

- **Many overlapping API requests could crash the controller.** A request that
  waited, for example on the database, could leave its log span active on a
  thread that then served other work. With enough overlapping requests the spans
  nested until closing them overflowed the thread's stack, which ended the
  process. All releases from 0.9.0 through 0.29.0 are affected, at the default
  log level.
  - **Who can trigger it:** any client that can send enough overlapping requests
    to the API. No account is needed. With the rate limit raised, failed sign-in
    attempts alone crashed the published 0.29.0 image, and so did load on a read
    endpoint. 0.29.1 survived three runs of each.
  - **What the rate limit does:** the crash was reproduced only with the limit
    raised. With the stock limit, one client address did not crash an unfixed
    build in a 120-second test. The limit applies to each client address, with
    IPv6 clients grouped by /64, so many addresses that can reach the controller
    directly could together exceed it; that was not tested. Behind a reverse
    proxy, such as the nginx in the shipped Compose stack, all clients share one
    limit.
  - **Until you upgrade:** let only trusted networks reach the API, and do not
    raise `http.rate_limit`.
  - **While the controller is down,** it withdraws and expires nothing. rustbgpd
    withdraws leased rules if the controller does not return within the lease.
    Unleased rules, including every GoBGP rule, stay announced and can outlive
    their TTL.

  Log lines from other requests and from background work could also carry the
  wrong `request_id`.

- **Refused requests could fill the disk with log lines.** The rate limiter
  logged a warning for every request it refused, before authentication, so a
  client without credentials controlled how many. It now logs at most one line
  per request class every 60 seconds, with the number of refusals that were not
  logged, however many requests or client addresses there are. In a 30-second
  test with 200 connections from one client, the old code logged 6.9 million
  warnings (1.9 GB) and the new code logged one. Status codes, responses, limits
  and metrics do not change.

- **A client with direct access to the listener could fill the log through
  library warnings.** This is separate from refused requests: the lines came
  from libraries below the rate limiter. The client needed no credentials. The
  HTTP/2 library logged a warning for every unrequested PING reply, and the TLS
  library for every malformed handshake, so one connection that sent 1.7 MB of
  PING replies produced 100,000 warnings (27 MB). At `log_level` `info` and
  `warn`, the default filter now hides the warnings of the library modules that
  can log them. The shipped Compose file and systemd unit have the new filter.
  With the shipped Compose stack, clients connect to nginx and do not have this
  access. The filter also hides TLS alerts from servers prefixd connects to when
  they do not end the connection; `debug` shows them. prefixd still reports a
  failed connection itself.

### Changed

- **Dependency updates.** Controller: rustls 0.23.47 → 0.23.48, http-body
  1.0.1 → 1.1.0, clap 4.6.7 → 4.6.10, regex 1.13.1 → 1.13.2 and serde 1.0.229 →
  1.0.230. Dashboard: motion 14.3.0 → 15.0.2 and lucide-react 1.86.0 → 1.89.0.
  Development only: oxlint and @oxlint/plugins 1.96.0 → 1.97.0,
  @testing-library/jest-dom 7.0.1 → 8.0.0 and @types/node 26.6.5 → 26.6.11.

### Fixed

- **A blank `RUST_LOG` turned off all logging, errors included.** It now counts as
  unset, so `log_level` applies.
- A controller restart against rustbgpd no longer counts every retained leased
  rule as a reconciliation repair. A full leased re-add is now classified by what
  the speaker held in the same pass: unchanged is a `lease re-add`, counted in
  `prefixd_lease_readds_total`; missing or different is a repair, counted in
  `prefixd_reconciliation_repairs_total` and logged as a warning with `reason`
  `missing`, `action_drift` or, for a blackhole route, `drift`. A rule lost
  across a controller restart now shows as a repair; before, it was logged as a
  `lease re-add` like every other leased rule. Which rules are sent again does
  not change.
- The deployment guide now covers [log size](docs/how-to/deployment.md#log-size)
  for every service. The 0.28.0 → 0.29.0 upgrade checks now show a lapsed lease:
  through 0.29.0, the repair counter and the `lease re-add` log lines could not.

## [0.29.0] - 2026-12-12

prefixd 0.29.0 adds optional dashboard sign-in through OpenID Connect, with
roles from directory groups and permanent audit IDs for directory accounts. A
deployment without an `oidc` block keeps the single local operator path. Detector
prefix events gain reflector source-port police rules and FastNetMon Advanced
total-hostgroup alerts. The native HTTPS listener and the rustbgpd client now
accept only TLS 1.3 with post-quantum or P-384 key exchange, and with
`ca_cert_path` set the rustbgpd client trusts only that CA. The listener bounds
slow request bodies and idle connections, rustbgpd FlowSpec inventory reads are
paged, and SQLx warnings that can carry a database password stay out of the
log. It applies migration 027, which is one-way, and source builds need Rust
1.94. rustbgpd v0.83.0 remains the minimum; v0.87.0 and later negotiate
X25519MLKEM768.

### Upgrade notes

- Follow the ordered [0.28.0 → 0.29.0 procedure](docs/how-to/upgrading.md#v0280--0290).
  It starts with checks that show, before you stop anything, whether a client,
  certificate or environment variable will break. Without SSO, its first four
  steps are the whole upgrade; SSO is optional, and its notes come last here.

- **Stop every controller that shares the database before upgrading.** Migration
  027 runs even if you do not use SSO. It is one-way, and a rolling upgrade is not
  safe. Prepare and pull the release, pause inputs, and stop every controller,
  including standbys. Then take the final backup, upgrade and start. If the backup
  fails, start the old controllers again. Keep the speaker running. Count the whole
  stop, including the backup, against the remaining lease. Unleased rules can
  outlive their TTL. Follow the
  [0.28.0 → 0.29.0 procedure](docs/how-to/upgrading.md#v0280--0290); see also
  [schema version 27](docs/how-to/upgrading.md#schema-version-27).

- **Scrubber diversions end at the controller stop.** rustbgpd withdraws each
  outstanding diversion's redirect within the remaining lease window after the
  stop: normally 30 seconds, up to 2 minutes. 0.29.0 starts with every profile
  unarmed and drains the saved diversions. Plan the window for a time when no
  diversion is needed, or arm the profile and create the diversion again after
  the post-upgrade checks; see
  [step 2 of the procedure](docs/how-to/upgrading.md#2-upgrade).

- **The native HTTPS listener refuses TLS 1.2 and plain X25519 or P-256 key
  exchange.** With `http.tls` set, prefixd accepts only TLS 1.3 with
  post-quantum key exchange or P-384. Check every detector, script and probe
  that connects to it directly; each needs TLS 1.3 and either ML-KEM or P-384,
  such as curl linked against OpenSSL 1.1.1 or later with its default groups.
  Clients limited to X25519 and P-256 cannot connect. P-256 certificates are
  still accepted, but P-384 ECDSA or RSA-3072 is recommended for listener,
  mTLS CA and client certificates. A TLS-terminating proxy in front of prefixd
  is unaffected. The procedure's
  [pre-upgrade checks](docs/how-to/upgrading.md#1-check-before-you-upgrade)
  test each client against an OpenSSL stand-in server that enforces the
  listener's protocol and groups; before OpenSSL 3.5, the stand-in offers only
  P-384, which is stricter. See
  [TLS 1.3 on the native HTTPS listener](docs/how-to/upgrading.md#tls-13-on-the-native-https-listener).

- **The rustbgpd client now requires TLS 1.3 and ML-KEM or P-384.** With an
  `https://` `bgp.rustbgpd.endpoint`, a rustbgpd endpoint behind a proxy or load
  balancer that offers only TLS 1.2, or only X25519 and P-256 key exchange,
  stops working, and the controller does not start. A direct connection to
  rustbgpd keeps working: prefixd's client negotiates X25519MLKEM768 with
  v0.87.0 and later, and P-384 with older releases. The v0.87.0 listener still
  accepts P-384 from clients without ML-KEM. Before upgrading, check from the
  controller host with the endpoint's host and port:
  `openssl s_client -tls1_3 -groups P-384 -connect speaker.example:50051 </dev/null`
  must print `New, TLSv1.3`. Unix socket and loopback `http://` endpoints are
  unaffected. A `ca_cert_path` or client certificate file that holds no valid
  certificate now fails `prefixd --check` and startup with `invalid rustbgpd TLS
  configuration`; before, an unusable CA file was skipped. See
  [TLS 1.3 on the rustbgpd client](docs/how-to/upgrading.md#tls-13-on-the-rustbgpd-client).

- **With `bgp.rustbgpd.ca_cert_path` set, the rustbgpd client trusts only that
  CA.** A speaker whose certificate chains to a public CA, or any CA not in
  that file, no longer connects, and the controller does not start. Point
  `ca_cert_path` at the CA that issued the speaker's certificate, or unset it
  to use the system CA store. Check from the controller host with
  `openssl s_client -verify_return_error -CAfile <ca_cert_path> -no-CApath -connect host:port </dev/null`.
  See [the rustbgpd client trusts only `ca_cert_path`](docs/how-to/upgrading.md#the-rustbgpd-client-trusts-only-ca_cert_path).

- **Source builds need Rust 1.94.0 or later,** up from 1.89, because prefixd now
  uses sqlx 0.9.1. Container images need no Rust change. sqlx 0.9.1 also
  changes how it reads the libpq environment and `.pgpass`, whatever the
  connection URL:
  - `.pgpass` passwords are unescaped as in libpq (`\:` and `\\`).
  - An IP address in `PGHOSTADDR` is now dialed in place of the URL host,
    while TLS still verifies the host name.
  - A `PGHOSTADDR` that is not an IP address is silently ignored.

  Before upgrading, check the controller's environment for `PGHOSTADDR`,
  `PGHOST` and `PGPASSFILE`, and any `.pgpass` for backslashes. See
  [sqlx 0.9 and Rust 1.94](docs/how-to/upgrading.md#sqlx-09-and-rust-194).

- **Request bodies have a 30-second total limit,** starting when the controller
  first reads them. After that, the request gets `408` and nothing is accepted.
  Reinstall the bundled FastNetMon script, which now retries `408` with the same
  event ID. Custom detectors need a retry for it too. See
  [listener, API and startup changes](docs/how-to/upgrading.md#listener-api-and-startup-changes).

- **The listener now closes a connection that does not send a request in time.**
  A new connection must send its first complete request head within 10 seconds
  of the TLS handshake, or of connecting over plain HTTP. An HTTP/1 connection
  that idles 120 seconds between requests, or takes that long to send a request
  head, is closed. A probe or script that opens a connection and waits before
  sending must change. Clients whose pooled connections idle less than 120
  seconds, such as Go's `net/http` and reqwest (90 seconds) or an nginx upstream
  (60 seconds), close them first and are unaffected. A client with an unbounded
  pool, such as a Python `requests.Session`, can send a request onto a
  connection as it closes. Set a pool idle timeout under 120 seconds, or retry
  only where a resend is safe: event ingest with the same external event ID,
  which answers a duplicate as already recorded. Read the mitigation and audit
  log before retrying any other change, and note that corroborator signals are
  not deduplicated. See
  [listener, API and startup changes](docs/how-to/upgrading.md#listener-api-and-startup-changes)
  and [retrying after a connection error](docs/reference/api.md#retrying-after-a-connection-error).

- **Compose gives the controller 65 seconds to stop, up from 35.** After the
  30-second drain, the listener now gives open connections up to 30 seconds
  over plain HTTP as well as HTTPS. If you raised `shutdown.drain_timeout_seconds`
  or set your own `stop_grace_period` or systemd `TimeoutStopSec`, make the stop
  timeout longer than the drain plus 30 seconds. See
  [listener, API and startup changes](docs/how-to/upgrading.md#listener-api-and-startup-changes)
  and [shutdown](docs/reference/configuration.md#shutdown).

- **Record the Compose speaker profile and image versions in `.env`.** Without
  the profile, a plain `docker compose down` stops PostgreSQL but leaves the
  controller and speaker running, and `down -v` deletes the database under them.
  On an existing Compose install, run
  `scripts/compose-bootstrap.sh env rustbgpd` (or `gobgp`) from the updated
  checkout: it keeps the password `.env` sets and adds `COMPOSE_PROFILES`. Then
  `docker compose config --services` must list the controller and speaker.
  `scripts/compose-bootstrap.sh env` now requires the profile, and
  `scripts/compose-bootstrap.sh rustbgpd|gobgp` refuses to run until
  `.env` records it. Both read `.env` as Compose does and refuse an
  unreadable `.env`, mismatched quotes, or a `COMPOSE_PROFILES` that is not
  exactly `rustbgpd` or `gobgp`, changing nothing. They also refuse an
  exported `COMPOSE_ENV_FILES` or `COMPOSE_DISABLE_ENV_FILE`. Also record
  `PREFIXD_IMAGE` and `PREFIXD_DASHBOARD_IMAGE` in `.env`. If only the upgrade
  shell sets them, a plain `docker compose up -d` from another shell starts an
  old 0.28.0 pin, which cannot open the migrated database, or `:main`. See
  [step 3](docs/how-to/upgrading.md#3-check-after-the-upgrade) for both.

- **Over HTTP/1, a response sent before the request body was fully read now includes
  `Connection: close`,** and the connection closes. Clients must open a new one. This
  includes early errors and requests with unread bodies, including empty chunked
  bodies sent to routes that never read them. See
  [listener, API and startup changes](docs/how-to/upgrading.md#listener-api-and-startup-changes)
  and [connection reuse](docs/reference/api.md#connection-reuse).

- A request with no credential now gets `401` before its body, query or path values
  are checked. If any of those are also invalid, it no longer gets that error.
  Password sign-in and webhook routes still read the body first. See
  [listener, API and startup changes](docs/how-to/upgrading.md#listener-api-and-startup-changes).

- `DELETE /v1/operators/{id}` now returns `409` for the last local Admin. See
  [listener, API and startup changes](docs/how-to/upgrading.md#listener-api-and-startup-changes).

- The dashboard's proxy error log now has only `Proxy request failed:` and an error
  code. Update any log rule that matches `Proxy error:`. See
  [listener, API and startup changes](docs/how-to/upgrading.md#listener-api-and-startup-changes).

- `POST /v1/signals/fastnetmon` now reads a payload with `alert_scope: "hostgroup"`
  as a total-hostgroup alert and refuses any scope other than `host` or
  `hostgroup` with `400`. Before, such a payload with an `ip` became a host event
  under `fastnetmon-hostgroup`. Send host alerts with `alert_scope: "host"` or
  without it. See
  [listener, API and startup changes](docs/how-to/upgrading.md#listener-api-and-startup-changes).

- **Long community lists are now refused at load.** `blackhole.communities`
  takes at most 64 entries, `blackhole.large_communities` at most 32, and each
  `bgp.vpn_scopes` entry at most 32 `route_targets`. These conservative
  maximums keep every route well inside one 4,096-octet BGP UPDATE, with room
  left for communities that export policy adds. A configuration that 0.28.0
  accepted with more fails `prefixd --check` and startup with an error that
  names the key, its count and the maximum, for example
  `blackhole.communities has 65 entries; the maximum is 64, which leaves room
  in one BGP UPDATE for export policy`. Run
  `prefixd --check --config /etc/prefixd` with the new binary before
  upgrading. Active blackholes keep the communities they were created with
  until they expire or are withdrawn. Shortening a VPN scope's
  `route_targets` is a route-target change that `--check` cannot see against
  recorded rules: 0.29.0 refuses to start while a live rule keeps the longer
  list, after migration 027 has run, so only a backup restore gets back to
  0.28.0. Before you shorten the list, run the read-only pre-upgrade query
  for live VPN rules with more than 32 route targets, and drain or let expire
  every rule it lists on 0.28.0. Run it again after pausing inputs, and stop
  no controller until it prints nothing.
  See
  [blackhole](docs/reference/configuration.md#blackhole) and the
  [pre-upgrade checks](docs/how-to/upgrading.md#1-check-before-you-upgrade).

- **Remove any `udp_amplification` prefix playbook before downgrading.** prefixd
  0.27 and 0.28 refuse it at load. prefixd 0.26 and older ignore `scope` and
  load it as a host playbook. See
  [rollback and downgrade](docs/how-to/upgrading.md#6-rollback-and-downgrade)
  and [detector prefix events and downgrade](docs/how-to/upgrading.md#detector-prefix-events-and-downgrade).

- **An open dashboard now stays signed in, and every password session ends 30
  days after its sign-in.** A session ends after 7 days without a request, and
  the dashboard's own refreshes count as requests, so a dashboard left open on
  screen stays signed in until the 30-day limit. Sign out of a shared or
  unattended screen. No configuration change is needed. A script that signs in
  with a cookie jar should save the refreshed cookie as well as send it (curl
  `-c` and `-b` on the same file). See
  [dashboard session lifetime](docs/how-to/upgrading.md#dashboard-session-lifetime).

- **If you enable SSO: custom nginx and proxy configurations need a change
  first.** The SSO callback URL contains a one-time code and state. The shipped
  `configs/nginx.conf` keeps them out of its logs. Copy its rules, and check every
  other proxy in front of prefixd. See
  [enable directory sign-in](docs/how-to/upgrading.md#5-optional-enable-directory-sign-in-sso)
  and [keep the SSO callback out of proxy logs](docs/how-to/deployment.md#keep-the-sso-callback-out-of-proxy-logs).

- **If you enable SSO: access does not end when a group is removed.** Groups are
  checked only at sign-in. A current session lasts up to 8 hours by default, and a
  sign-in already in progress can start another. To remove someone, change their
  access at the identity provider, delete their directory account, and check for
  it again later. Then reset passwords, and review the accounts, API tokens and
  configuration they could have changed. See
  [enable directory sign-in](docs/how-to/upgrading.md#5-optional-enable-directory-sign-in-sso)
  and [remove access](docs/how-to/oidc.md#remove-access).

- **If you enable SSO: changing or removing the `oidc` block does not remove
  access.** The controller then refuses sessions made under the old block, but
  does not end them. If the old block is restored, the unexpired ones work again.
  To end a person's sessions, delete their account. See
  [enable directory sign-in](docs/how-to/upgrading.md#5-optional-enable-directory-sign-in-sso).

- **If you enable SSO: directory account data is kept after deletion.** The
  issuer, subject and display name stay in the database so audit entries can be
  matched to a person. Cover this in your retention policy. See
  [enable directory sign-in](docs/how-to/upgrading.md#5-optional-enable-directory-sign-in-sso).

### Known limitations

- This release was qualified on the control plane against lab peers. The
  upgrade and rollback proofs observed IPv4 FlowSpec at an FRR peer on
  rustbgpd and GoBGP; no router platform's enforcement was tested.
- After a controller restart against rustbgpd, the startup re-add of each
  leased rule (`lease re-add`) counts in
  `prefixd_reconciliation_repairs_total{status="success"}`, so an alert on that
  series' increase fires on every restart. To tell a real repair apart, look
  in the controller log for `repairing local announcement` or, for a blackhole
  mitigation, `repairing local blackhole route`.
- With no BGP peer Established, each reconciliation pass logs
  `last complete export observation has no committed Established peer` and
  reads export status once per rule, so the log and the speaker reads grow with
  the rule count.
- FastNetMon Advanced total-hostgroup alerts are covered by controller
  integration tests and a manual run of FastNetMon's published example
  payload. The FastNetMon interop lane runs FastNetMon Community only.

### Security

- **url, cookie** — Updated url 2.5.8 → 2.5.9, with the form_urlencoded 1.2.2 →
  1.2.3 update it requires, and cookie 0.18.1 → 0.18.3 in both lockfiles. They
  fix a stack overflow in `Url::origin()` on nested `blob:` URLs
  (RUSTSEC-2026-0592) and nonce reuse in `PrivateJar` after a process forks
  (RUSTSEC-2026-0594). A source search of the Linux build found no calls to
  `Url::origin()` outside `url`, and `cookie` is built without private cookies.
- **chrono** — Added a cargo-deny exception for RUSTSEC-2026-0543. The crate is
  unmaintained and has no patched release; prefixd, SQLx, openidconnect and
  oauth2 still use it.
- **rsa** — openidconnect now compiles rsa to check ID token signatures with public
  keys, so cargo-deny also excepts RUSTSEC-2023-0071. The advisory is about leaking
  private keys, and this code has none. A new rule rejects any other crate that uses
  that rsa version.
- **serde_json** — Updated serde_json to 1.0.157 in both lockfiles for
  RUSTSEC-2026-0650 (stack overflow parsing untrusted JSON values) and
  RUSTSEC-2026-0649 (RawValue validation).
- **Native HTTPS listener TLS policy.** The listener and mTLS now set their own
  policy instead of inheriting rustls defaults: TLS 1.3 only; key exchange
  groups X25519MLKEM768, SecP256r1MLKEM768, MLKEM1024 and secp384r1; and the
  three TLS 1.3 cipher suites. Every post-quantum group stays secure while
  ML-KEM holds, and P-384, the only classical group, is the curve CNSA 1.0
  approves for key exchange. Plain X25519 and P-256 appear only inside the
  hybrids. Clients that prefer a post-quantum group, such as OpenSSL
  3.5 and later, negotiate it; other TLS 1.3 clients use P-384, because the
  client's group order decides. Each handshake's protocol version and group are
  logged at `debug` level. The deployment guide's nginx example uses the same
  groups and recommends P-384 ECDSA or RSA-3072 certificates. See
  [native TLS policy](docs/reference/configuration.md#native-tls-policy).
- **rustbgpd client TLS policy.** The rustbgpd gRPC client now sets the same
  policy as the native listener instead of tonic's defaults: TLS 1.3 only, the
  same key exchange groups offered X25519MLKEM768 first, and the three TLS 1.3
  cipher suites. prefixd's client negotiates X25519MLKEM768 with rustbgpd
  v0.87.0 and later, and P-384 with older releases; the v0.87.0 listener still
  accepts P-384 from clients without ML-KEM. Every connection, initial or
  reconnect, has ten seconds for TCP and TLS, and a timed-out reconnect is
  retried like any other unavailable speaker. TCP connections use happy eyeballs across address
  families. The configuration reference now documents every
  outbound TLS client; see
  [outbound connections](docs/reference/configuration.md#outbound-connections).
- **Listener connection timeouts.** A client that connected, or finished its TLS
  handshake, and then sent nothing could hold a connection and its task until it
  disconnected. The listener now sets a 10-second limit on a connection's first
  request and a 120-second limit on each HTTP/1 request head, which also closes
  idle HTTP/1 keep-alive connections. Both apply to plain HTTP, HTTPS and mTLS.
  Neither cuts a request whose head has arrived. An HTTP/2 connection is limited
  only until its first request, and an upgraded WebSocket is not limited. Plain
  HTTP now uses the same server as HTTPS, so its graceful shutdown also gives
  open connections at most 30 seconds. The shutdown log now says
  `drain complete, closing the listener` after the drain, and
  `graceful shutdown complete` only once the listener has closed. See
  [connection timeouts](docs/reference/configuration.md#connection-timeouts).
- **The rustbgpd channel trusts only the configured CA.** The rustbgpd gRPC
  client added `ca_cert_path` to the system CA store, so with a private CA
  configured, any public CA could still vouch for the speaker's hostname, and
  a misissued public certificate would have been accepted on the channel that
  adds and withdraws FlowSpec rules. With `ca_cert_path` set, its certificates
  are now the only trust anchors and the system store is not loaded; without
  it, the system store is used as before. No configuration connects
  unverified. See
  [ADR 023](docs/adr/023-rustbgpd-over-grpc.md#amendment-the-configured-ca-is-the-only-trust-anchor).
- **Database passwords in SQLx warnings stay out of the log.** While building
  connection options, SQLx logs two warnings that can carry a password: a
  malformed `.pgpass` or `PGPASSFILE` line, logged whole, and an unrecognized
  database URL parameter with its value, such as `?passwd=...`. The controller
  now drops both events before any level filter, so no `log_level` or
  `RUST_LOG` value shows them. Those two warnings are gone entirely, including
  the name of an unrecognized parameter. SQLx's other `.pgpass` messages still
  log. See [observability](docs/reference/configuration.md#observability).
- **libsqlite3-sys** — Updated 0.30.1 → 0.40.0 in both lockfiles, which sqlx
  0.9.1 allows, and removed the RUSTSEC-2026-0459 exception from both
  full-lock audits. SQLx's SQLite driver is still never compiled. sqlx 0.9.1
  no longer locks rsa through its MySQL driver, so the rsa exception now
  covers only openidconnect.

### Added

- **Reflector source-port prefix rules.** A `scope: prefix` playbook can now use
  `vector: udp_amplification` with one `rules` step. Each rule polices the
  detector's prefix, UDP and reflector source ports, with no destination port.
  `from_event` matches fixed groups of the reflector-port library, so a prefix
  has at most four source-port rules with the defaults and decoy ports extend
  them instead of filling the budget; a group also polices library ports that
  were not reported. Static lists are used as written. Discard is refused at
  load: source ports can be spoofed, and a discard would drop a service's
  replies, such as DNS, for every address in the prefix. Policing still
  rate-limits legitimate replies from those ports to the whole prefix, and
  each group rule polices at `rate_bps` on its own. Each rule counts against
  every quota, including `max_active_prefix_per_customer`. Rules match only the first
  fragment of a fragmented reply, and fragment rules are refused at prefix
  scope. Without a library port, the event still falls back to the `udp_flood`
  prefix playbook. Existing playbooks are unchanged. No router platform is
  qualified. See [prefix playbooks](docs/reference/configuration.md#prefix-playbooks)
  and [ADR 033](docs/adr/033-detector-prefix-mitigations.md#amendment-reflector-source-port-prefix-rules).

- **Dashboard sign-in through OpenID Connect.** In `credentials` mode, the new
  `http.auth.oidc` settings add sign-in through one issuer, such as Entra ID or
  Keycloak, with roles from directory groups. The highest mapped role wins. Each
  sign-in has its own role and end time: 8 hours by default, never extended by
  activity and not tied to the ID token's expiry. Signing in on another device or
  POP does not change a session you already have. A sign-in that started before an
  account was deleted cannot bring it back. At most 16 sign-in starts and 16
  callbacks can contact the issuer at once. Local sign-in works while the issuer is
  down. ID tokens must use an allowed asymmetric algorithm, and RSA keys
  must be at least 2048 bits. Live Entra, AD FS and production HTTPS have not been
  tested. See the [setup guide](docs/how-to/oidc.md).

- **Permanent audit IDs for directory accounts.** Their actions are recorded as
  `oidc:<account_id>`. The ID stays the same if the person's name changes, or if
  the account is deleted and they sign in again. Admins with a signed-in session
  can match it to an issuer, subject and name in the dashboard or with
  `GET /v1/sso-accounts`, and can end an account's sessions with
  `DELETE /v1/sso-accounts/{id}`. No API token can use either route.

- **FastNetMon Advanced total-hostgroup alerts on `/v1/signals/fastnetmon`.** A
  ban with `alert_scope: "hostgroup"` and exactly one `hostgroup_networks` entry
  becomes a detector prefix event for that network, keyed by `attack_uuid`, with
  its vector from the counters and no ports. It needs a credential bound to
  `fastnetmon-hostgroup` and passes every prefix guardrail, so only a portless
  `udp_flood` prefix police playbook installs a rule. The unban needs only
  `attack_uuid` and withdraws what that ban created or last extended. A ban
  with no network, several networks, a single address or malformed counters is
  refused with `400`. An unban for an `attack_uuid` this source never banned
  answers `no_active_mitigation` and is not stored. Per-network hostgroups and
  FastNetMon Community stay host-only. See
  [carpet bombing and prefix events](docs/how-to/detectors/fastnetmon.md#carpet-bombing-and-prefix-events).

### Changed

- **rustbgpd FlowSpec inventory reads are paged.** Reconciliation and the
  scrubber's guarded inventory read local rules from rustbgpd in pages of 1000,
  so a large rule set no longer has to fit in one gRPC response. A change between
  pages restarts the read, up to three times within the reader's existing
  deadline. After that, or after any page error, repeated page token or row-count
  mismatch, the read fails as before and is never treated as empty. Only a
  family with more than 1000 rules is paged. rustbgpd v0.86.0 keeps one page
  version for its whole FlowSpec table, so any of these aborts a paged read:
  any local FlowSpec add or delete, including prefixd's own announcements and
  withdrawals during an attack; a FlowSpec selection change from any peer; a
  peer coming up, being deleted or being rebound; and lease expiry. With
  `rfc9117` validation, unicast churn that covers a rule's destination does
  too. Repeated "inventory read failed" errors during attack churn or a session
  flap therefore mean the restarts ran out; the read fails closed and the next
  pass reads again. rustbgpd v0.86.0 is the first release that pages; v0.83.0,
  which does not, still works. The blackhole read now opts in to pages from a startup
  selection release, so it is not held until its deadline while rustbgpd
  publishes a full table after a restart. See
  [rule and reconciliation semantics](docs/reference/speaker-backends.md#rule-and-reconciliation-semantics).
- **CI qualifies rustbgpd v0.86.0 as well as v0.83.0.** The rustbgpd fixture
  suite runs against immutable pins of both releases, and the rustbgpd proto is
  now the v0.86.0 release asset. The minimum stays v0.83.0, startup still
  refuses older daemons, and Compose still pins v0.83.0.
- **CI qualifies rustbgpd v0.87.0.** The rustbgpd fixture suite also runs
  against an immutable pin of v0.87.0. Against v0.87.0 and later, the mTLS
  fixture checks that the daemon logs X25519MLKEM768 for every prefixd
  connection it accepted and refuses a TLS 1.2-only client with a
  protocol-version alert. prefixd needs no change for
  v0.87.0: it calls none of the RPCs that now require `operator_only`, reads
  the whole neighbor list in one reply, and already follows page tokens to the
  end on every paged read. The proto stays the v0.86.0 release asset, the
  minimum stays v0.83.0, and Compose still pins v0.83.0.
- **The native HTTPS listener uses axum-server 0.9.2.** Graceful shutdown now
  closes connections that have not finished their TLS handshake, instead of
  waiting up to 10 seconds for the handshake timeout. Request handling and
  timeouts are otherwise unchanged. prefixd sets the listener's TLS policy
  itself, so axum-server's TLS defaults do not apply and operators have nothing
  to do.
- **The database and session stack moves to sqlx 0.9.1,** tower-sessions 0.15,
  axum-login 0.19 and tower-sessions-sqlx-store 0.16.0, with time 0.3.55,
  which that store requires. This follows
  [ADR 037](docs/adr/037-sqlx-09-session-store-upgrade.md) and supersedes
  Dependabot PR 507.
  - The schema and the stored session encoding do not change, so existing
    dashboard sessions stay signed in.
  - Every sign-in still rotates the session ID, and directory sessions still
    end at their grant deadline.
  - sqlx now rejects an `infinity` or out-of-range timestamp itself, so
    prefixd's own timestamp check is removed. Such a row still fails the
    request or command with a database error and never stops the process.
    Every controller and `prefixdctl` query reads timestamps in binary
    format, where the message now reads `Postgres TIMESTAMP out of range`
    instead of `outside the supported finite range`. A text-format read
    reports a timestamp parse error.
  - IPv6 literal hosts in connection URLs, such as
    `postgres://prefixd:password@[2001:db8::10]/prefixd`, are handled
    throughout, including the name the TLS handshake verifies.
  - The migration runner binds its lock timeout as a parameter instead of
    formatting it into SQL. It keeps the same transaction-local scope.

  Source builds need Rust 1.94; see the upgrade notes.
- **A dashboard session in use stays signed in, for up to 30 days.** A password
  session ends after 7 days without a request, as documented, and 30 days after
  its sign-in. Before, a request did not extend it, so a session ended 7 days
  after sign-in even while in use. A request extends the stored expiry, at most
  once an hour, and re-sends the cookie with a matching `Max-Age`. The extension
  never saves the session, so a logout or sign-in in another tab during the
  request stays done. A directory session still ends at its grant deadline. A
  session signed in before this release keeps its 7-day expiry and gets the new
  behavior at its next sign-in. See
  [dashboard session lifetime](docs/how-to/upgrading.md#dashboard-session-lifetime).

### Fixed

- A plain `docker compose down` now stops the whole Compose deployment. The
  controller and speaker services belong to a profile, and the documented
  `down` and `down -v` named none, so they stopped PostgreSQL, nginx, the
  dashboard and monitoring but left the controller, the speaker and `init`
  running, and exited 0. The speaker kept announcing under a controller in
  standby, and `down -v` deleted the database that would let a later
  controller withdraw those rules. `scripts/compose-bootstrap.sh env <profile>`
  now records `COMPOSE_PROFILES` in `.env`, keeps a matching value, and refuses
  a different one or a different exported `COMPOSE_PROFILES`. It also refuses
  an exported `COMPOSE_ENV_FILES` or `COMPOSE_DISABLE_ENV_FILE`, which make
  plain Compose commands read a file other than `.env`, or none. The quickstart
  says what happens to announced rules across `down` and `up` on each speaker.
  See [stop and start the stack](docs/tutorials/quickstart.md#stop-and-start-the-stack).

- A failed rustbgpd connection now says why. Startup failed with only
  `rustbgpd connection failed`, so a wrong `ca_cert_path` showed its cause only
  in rustbgpd's log. The error is now
  `rustbgpd connection to <host:port> failed: <cause>`, and the cause names the
  class: TLS unknown CA, name mismatch, no common protocol version, a refused
  handshake or client certificate, a missing HTTP/2, a refused or unresolvable
  endpoint, or the connection timeout. A TLS alert cause names only what the
  alert proves. A timeout was `rustbgpd connection timed out` and now ends
  `failed: connection timed out`. A Unix socket failure names `unix:<path>`.
  The `retrying rustbgpd RPC` log gains a `cause` field, and an RPC that fails
  while the channel reconnects ends its error with the cause. Causes are fixed
  phrases, so no userinfo, token, credential path or certificate content
  appears. Exit behavior is unchanged. See
  [connection errors](docs/reference/speaker-backends.md#connection-errors).

- `prefixdctl` run without a token again ends a `401 Unauthorized` with the
  hint to set `PREFIXD_TOKEN` or `PREFIXD_TOKEN_FILE`, or `--session-cookie`.
  The controller's 401 now carries a JSON error message, and the CLI showed the
  hint only when the body was empty. It now keeps the message and adds the hint
  whenever no credential was sent. When a token or session cookie was sent, it
  says that credential was rejected instead, without printing it. An empty or
  whitespace-only token or session cookie, such as `PREFIXD_TOKEN=`, now counts
  as unset: prefixdctl no longer sends an empty `Authorization: Bearer` header
  or calls it rejected, and `PREFIXD_TOKEN=` beside `PREFIXD_TOKEN_FILE` uses
  the file instead of failing as two token sources. The hint appears only when
  no credential is left after that; a 401 for a token from the file says the
  API token was rejected.
- A request whose session ends while it waits for its body or for the database can
  no longer create an operator or API token, or change a password. It gets `401`.
- Having no CA certificates no longer stops the controller because of alerts or
  disabled scrubbers. Alert deliveries fail instead. Mitigation and local sign-in
  still work. Startup and `--check` refuse to run only if rustbgpd uses `https://`,
  or scrubbers are enabled and their readiness client cannot be built. Alerting reads
  the CA certificates again each time its configuration is saved or reloaded. See
  [what stops without CA certificates](docs/how-to/deployment.md#what-stops-without-ca-certificates).
- `prefixdctl` no longer crashes when no CA certificates load. Database commands and
  commands with an `http://` API work. With an `https://` API, or a redirect to one,
  they fail with an error. Certificate checks are never skipped.
- Over HTTP/1, clients are now told when their connection closes because the request
  body was not fully read. Before, a client could reuse it, and its next request
  could fail.
- Creating two operators with the same name at the same time now returns `409` for
  the second one, not `500`.
- A clash between deleting an operator and another account change can no longer
  cause a deadlock.
- Two simultaneous deletes can no longer remove every local Admin.
- A password sign-in that replaces an existing session now always gets a new
  session ID.
- Expired-session cleanup now continues after a database error. Before, one error
  stopped it until the controller restarted.
- The dashboard proxy now forwards every `Set-Cookie` header, not just the last
  one, and no longer logs request URLs when its API URL is invalid.
- The Users tab now shows an error when deleting an operator fails.
- Without an `oidc` block, the Users tab no longer shows the Directory accounts
  card or its empty, loading or error states. The card still appears when
  directory accounts remain from an earlier `oidc` block, so they can be reviewed
  and deleted.
- `GET /v1/speaker/routes` and `prefixdctl speaker list-routes` now fail with
  `502` after 3 seconds when the speaker does not answer. Before, a slow or stuck
  speaker could hold the request for minutes. The error says the speaker did not
  answer in time, and no partial inventory is returned.
- The peer read in `GET /v1/health/detail` now gives up after 3 seconds and
  reports `gobgp.status` as `error`. Before, a stuck speaker could hold the request
  for up to 90 seconds.
- `/v1/signals/fastnetmon` compares the SYN share of TCP exactly when it
  classifies a vector. A share just above 60%, such as 601 of 1,000 TCP packets
  per second, was truncated to 60% and classified `ack_flood`; it is now
  `syn_flood`. Host alerts on this endpoint change too.
- `/v1/signals/fastnetmon` stores the payload as sent in the event's
  `raw_details`. Before, it stored its parsed view, which dropped every field
  the adapter does not model, such as `outgoing_udp_pps`, and added `null` for
  absent ones.
- The [0.28.0 to 0.29.0 upgrade steps](docs/how-to/upgrading.md#v0280--0290)
  no longer set `umask 077` for the whole shell. Under it, a checkout update
  that rewrote `configs/prefixd.yaml`, for example `git stash pop` over local
  edits, left the file readable only by you. The controller, which runs as
  UID 999, then could not read it and restarted in a loop, and rustbgpd
  withdrew the leased rules one lease later. The steps now restrict the umask
  to the commands that write the backup, the rollback boundary and the
  rollback exports, and check the configuration with the new image after the
  checkout update and before any controller stops. The 0.27.0 to 0.28.0 steps
  get the same change for their backups and token files.
- The 0.29.0 upgrade steps now read the operator token from `.prefixd/cli.token`,
  the file `scripts/compose-bootstrap.sh` writes. Their health check prints
  `PASS` or `FAIL`: it accepts `degraded` only when `no_established_peer` is
  the sole cause, and fails on a database, peer observation, speaker daemon,
  lease or other export fault. They count `.pgpass` backslashes as `0` when
  the file does not exist, and wait for readiness without printing an error
  for each attempt. When the controller cannot read the mounted
  configuration, they grant read access to its group, GID 999, rather than
  making the file world-readable, since it can hold inline secrets.
- `scripts/compose-bootstrap.sh` no longer passes on prefixdctl's "The token
  below is shown once", since it writes each token to a file and prints none.
  It now names the file and says that it is the token's only copy.
- The [quickstart](docs/tutorials/quickstart.md#host-ports) shows how to change
  host ports that are already in use with a `docker-compose.override.yml`,
  which needs Docker Compose 2.24.4 or later, and gives the dashboard URL
  instead of the macOS-only `open` command.
- A blackhole or VPN scope configuration can no longer describe a route too
  large for one BGP UPDATE. Before, an unbounded `blackhole.communities`,
  `blackhole.large_communities` or VPN `route_targets` list passed validation,
  and a long enough list made a route the speaker refused, or could not send
  to a peer without the extended message capability.

## [0.28.0] - 2026-11-16

### Upgrade notes

- Follow the ordered [0.27.0 → 0.28.0 procedure](docs/how-to/upgrading.md#v0270--0280)
  for the database-wide maintenance window. Prepare detector scripts and private
  token-file paths before stopping the old controllers; mint tokens only after
  migration 022 creates `api_tokens`. `prefixdctl tokens create` does not migrate
  the database. Include shutdown, migration and the first confirmed lease
  extension in the downtime budget, and prepare the event index concurrently
  when needed.

- **Alertmanager notifications identify a firing.** Both firing and resolved
  alerts require a nonblank `fingerprint` and valid RFC3339 `startsAt`; their
  shared event ID combines both. Drain or let expire existing Alertmanager
  mitigations before upgrading, because new episode IDs do not pair with
  historical fingerprint-only bans. Standard Alertmanager webhooks already
  supply both fields. Historical unban replays with an active target but no
  saved withdrawal intent now return `409` for operator review. See [the upgrade guide](docs/how-to/upgrading.md#alertmanager-firing-identity).

- **Interrupted detector bans.** Migration 026 preserves the original admission
  POP: new incomplete or failed bans with no admitted intent can resume using
  the same event ID on that POP. Another POP refuses the replay; use separate
  event IDs for separate intended POP admissions. Historical ambiguous attempts
  return an explicit unknown outcome conflict; inspect their event, mitigation
  and audit before authorizing a new admission with a new ID. Install `jq` on FastNetMon hosts
  before reinstalling the script: it requires successful curl completion and
  valid JSON with a recorded admitted outcome and mitigation UUIDs before
  treating a retried `409` as local intent, and logs `INTENT_RECORDED`. See
  [interrupted detector bans](docs/how-to/upgrading.md#interrupted-detector-bans).

- **Portless detector police rules match the whole protocol.** UDP/TCP events
  without destination ports no longer borrow the service's `allowed_ports`.
  New rules police all traffic of that protocol to the victim, legitimate
  traffic included. Review rates, or set `require_top_ports: true` and supply
  detector ports. Portless UDP/TCP detector discard is refused; prefix TCP
  police still requires ports. Existing rules keep their saved matches until
  expiry or withdrawal. See
  [detector port selection](docs/how-to/upgrading.md#detector-events-without-destination-ports).

- If earlier versions ran with debug logging, treat retained login logs as
  credentials and reset affected operator passwords; those logs can contain
  password hashes. See [earlier debug logs](docs/how-to/upgrading.md#password-hashes-in-earlier-debug-logs).

- Reload the bundled Prometheus rules to enable
  `PrefixdLeasedMitigationsAtRisk`, which uses new leased-intent and renewal
  metrics from the upgraded controller. Keep 15-second scrape and evaluation
  intervals; see [leased outage alert](docs/how-to/upgrading.md#leased-mitigation-outage-alert).

- **Compose needs `POSTGRES_PASSWORD`.** `docker-compose.yml` no longer falls
  back to the published `prefixd_secret`; every Compose command refuses to run
  until the variable is set. Before upgrading an existing Compose stack, put
  the password its database was created with into `.env`, mode 0600:
  `POSTGRES_PASSWORD=prefixd_secret` if you never set one. A different value
  locks the controller out of PostgreSQL, and with leased FlowSpec its rules
  lapse within one lease while it cannot start. `scripts/compose-bootstrap.sh
  env` generates a password for a fresh checkout only, and refuses when a
  PostgreSQL volume exists. If `.env` already sets the variable, there is
  nothing to do. An exported `POSTGRES_PASSWORD` overrides `.env`; keep it
  unset. See
  [Compose database password](docs/how-to/upgrading.md#compose-database-password).
- **The FastNetMon script needs `PREFIXD_API`.** It no longer defaults to
  `http://localhost:8080`; without the variable it logs an error and posts
  nothing. Set it in `/etc/default/prefixd` to the controller's ingress before
  installing the new script.
- **The shared bearer token is removed.** `http.auth.mode: bearer` and
  `http.auth.bearer_token_env` are refused at startup, on reload and by
  `prefixd --check`, each naming its removal release, and the controller no
  longer reads `PREFIXD_API_TOKEN`; it logs a warning naming the variable when
  it is still set and starts normally. Before upgrading, inventory every client
  of the shared token, stage `http.auth.mode: credentials`, remove
  `bearer_token_env` and the variable from the staged configuration and
  environment, and run the new binary's `prefixd --check`. After the
  upgrade, mint one token per detector and automation with
  `prefixdctl tokens create` and install it; detectors get 401 until then. An
  ingest token cannot read, so a custom detector script that looks up and
  withdraws mitigations must unban by event instead, naming the victim, as the
  bundled FastNetMon script does. See
  [source-bound ingest tokens](docs/how-to/upgrading.md#source-bound-ingest-tokens).
- **Ingest is bound to the credential's source.** Every ingest route
  (`/v1/events`, the batch route, every `/v1/signals/*` adapter and the
  corroborator) accepts an ingest token only for the source it is bound to,
  and an Admin for any source. Operator sessions and operator tokens get 403
  there. A mismatched source gets 403 naming the claimed and bound sources
  and writes nothing; one mismatched item refuses a whole batch. FastNetMon
  hostgroup alerts on `/v1/signals/fastnetmon` need a token bound to
  `fastnetmon-hostgroup`. Mint one ingest token per detector source.
- **A detector unban names its victim.** It withdraws the live mitigations for
  that victim on the controller's POP that the bound source created, and
  answers `no_active_mitigation` when there are none; `event_id` no longer
  selects them, and the statuses `not_found` and `ignored_no_event_id` are
  gone. An unban with a vector other than `unknown` withdraws only that
  vector's mitigations, with UDP floods and amplification as one family;
  FastNetMon unbans send `unknown`. The unban is stored with its POP and
  targets and all immutable withdrawal intents atomically before any delete;
  it answers `503`, touching nothing, if that transaction fails. A
  resend of an unban event ID on the same POP reuses those targets, and one
  naming another victim gets `409`. With correlation, only the source whose
  event met the threshold withdraws the mitigation by unban. The first failed
  delete of any kind stops the unban with `503` and the rest of its intents
  pending, and a storage failure on the unban path is `503`, not `500`. A
  `mode: corroborating` source's unban is now refused on the batch route and
  every adapter too, as on `/v1/events`, and stores nothing. An unban with nothing to withdraw records the new event outcome
  `no_active_mitigation`; event filters that counted such unbans as
  `withdrawn` must add it; Alertmanager and webhook adapters
  report `withdrawn` or `no_active_mitigation` per unban and answer `503` when
  one failed, and `withdrawn_noop` is gone.
- **Detector audit actors name the credential.** Detector-created mitigations,
  their refusals and detector unban withdrawals record `token:<name>` for an
  ingest token and `webhook:<adapter>` for an HMAC adapter, with the source in
  `details.source`; an Admin who posts an event is recorded as that Admin.
  Audit filters that matched a source name in `actor_id` must match
  `details.source`.
- **Webhook adapter refusals.** At startup, on reload and through
  `PUT /v1/config/correlation`: `auth.type: none` is refused unless
  `http.auth.mode` is `none`; an HMAC adapter named in
  `blackhole.detector_sources` or `guardrails.detector_prefix_sources` must map
  `fields.source_id`; an HMAC adapter that maps `fields.action` must map
  `fields.source_id`, so a replayed signed unban reuses its original targets;
  and an HMAC `auth.secret_env` must name a variable in
  the `PREFIXD_WEBHOOK_` namespace whose value is at least 32 bytes. Rename
  existing secret variables, for example `RADWARE_WEBHOOK_SECRET` to
  `PREFIXD_WEBHOOK_RADWARE_SECRET`. Adapter names must match
  `^[a-z0-9][a-z0-9-]{0,63}$`, and a disabled adapter skips these refusals
  until enabled. An adapter named in either allowlist answers `400` to a
  payload in which any ban has no event ID, and an HMAC adapter refuses an
  unban with no event ID as that item's `error`. `prefixd --check` reads adapter
  secrets from its environment, so run it with the controller's.
  `blackhole.detector_sources` and
  `guardrails.detector_prefix_sources` entries must match
  `^[a-z0-9][a-z0-9_-]{0,63}$`.
- This release adds migration 024, a nullable `detector_source` column on
  `withdrawal_requests` that keeps a detector unban's source for its
  completion audit and metric. It rewrites no row and adds no rollback
  constraint of its own.
- This release adds migration 025, nullable `unban_pop` and
  `unban_target_ids` columns on `events` that hold a detector unban's replay
  record. It rewrites no row and adds no rollback constraint of its own.
- **Reinstall the FastNetMon script** on every FastNetMon host. It posts ban
  and unban events with an ingest token bound to `fastnetmon`, read from
  `PREFIXD_TOKEN_FILE` or `PREFIXD_TOKEN` and passed to curl on stdin. It no
  longer reads `PREFIXD_OPERATOR`, `UNBAN_QUERY_*` or `WITHDRAW_*`;
  `BAN_POST_ATTEMPTS` and `BAN_POST_DELAY_SECONDS` are renamed
  `EVENT_POST_ATTEMPTS` and `EVENT_POST_DELAY_SECONDS`. It refuses to run
  without a token unless `PREFIXD_AUTH_MODE=none`, and refuses a zero
  connect or total timeout. See
  [FastNetMon](docs/how-to/detectors/fastnetmon.md).
- This release adds migration 022, the `api_tokens` table and a `CHECK` on
  `operators.username` (`^[A-Za-z0-9_-]{1,64}$`). The migration refuses to apply,
  and the controller does not start, while any username falls outside the
  pattern; run the
  [pre-check query](docs/how-to/upgrading.md#operator-usernames) and rename
  those operators first. The release is one-way and rules out a rolling
  replacement: controllers sharing a database upgrade together, and detectors
  switch credentials when the active controller changes. Rollback is a restore
  of the pre-upgrade backup. Starting 0.27.0 or older against the migrated
  database is a security regression, because it reads the shared token again.
- Identity management needs a signed-in session: `/v1/tokens`, operator
  create and delete (`POST /v1/operators`, `DELETE /v1/operators/{id}`) and
  password set or reset (`PUT /v1/operators/{id}/password`). Every API token
  gets 403 on these routes, admin tokens included, and so do mTLS clients and
  `none` mode, which previously could manage operators as Admin. Automation
  that used a token, mTLS or `none` mode to manage operators must use
  `prefixdctl operators` on the local database or an Admin session. Admin
  tokens keep every other Admin capability.
- `prefixdctl` reads its token from `PREFIXD_TOKEN`, not `PREFIXD_API_TOKEN`,
  and warns when only the old variable is set. A token and a session cookie
  together are a usage error (exit 2).
- Requests made with an operator or admin token are attributed to
  `token:<name>` instead of `bearer-token`, in audit rows, `acknowledged_by`,
  mitigation creators and safelist `added_by`. Update audit log filters,
  `GET /v1/audit` consumers and dashboards that match `bearer-token`.
- Notification preferences (`GET` and `PUT /v1/preferences`) need a signed-in
  session; a token, an mTLS client and `none` mode get 403. A token or `none`
  mode had no operator account to store them under.
- **Mitigate now creates a manual mitigation.** The dashboard's Mitigate now
  action no longer posts an event with `source: "dashboard"` to `/v1/events`,
  which Operator sessions can no longer reach. It opens the manual FlowSpec
  rule form, prefilled with the protocol, action, rate and TTL of the playbook
  that matches the chosen attack vector, and creates the rule with
  `POST /v1/mitigations` as the signed-in operator. The rule goes through
  manual admission, not correlation or playbook evaluation, takes destination
  ports as the operator enters them, and is audited under the operator's
  username rather than a `dashboard` detector. The shipped `correlation.yaml`
  drops its `dashboard` source; no credential posts as `dashboard` any more, so
  remove a `dashboard` entry from your `correlation.yaml` and from
  `blackhole.detector_sources` or `guardrails.detector_prefix_sources`.
- A token cannot pass through a proxy that adds `Authorization: Basic`: two
  `Authorization` headers are refused with 401. `prefixdctl` refuses a token
  together with `user:password` in `--api` (exit 2).
- Identity proxies that inject `Authorization: Bearer` (oauth2-proxy
  `--set-authorization-header`, nginx `auth_request` forwarding
  `Authorization`, Traefik forward-auth) must stop forwarding it to prefixd:
  the header replaces the dashboard session, so the dashboard signs in and
  then gets 401 everywhere. A logout sent with a Bearer header ends no
  session. See
  [Bearer headers from identity proxies](docs/how-to/upgrading.md#bearer-headers-from-identity-proxies).
- Migration 022 also reserves the usernames `prefixdctl`, `anonymous` and
  `mtls-client` in any case, which prefixd records as actors for the local
  CLI, `none` mode and mTLS clients, and adds a `CHECK` that an operator's role
  is `admin`, `operator` or `viewer`. It refuses to apply over such rows; run
  the [username](docs/how-to/upgrading.md#operator-usernames) and
  [role](docs/how-to/upgrading.md#operator-roles) pre-checks first. An
  operator with an unknown role, formerly read as `operator`, is now refused.
- A request with `Authorization: Bearer` is authenticated by its token alone:
  its session cookie is ignored, and an invalid token gets 401 even beside a
  valid session. Clients that sent both now act as the token.
- Victim addresses are stored in canonical form on every ingest route and in
  manual mitigations: IPv6 lowercase and zero-compressed. A detector event's
  IPv4-mapped IPv6 host is its IPv4 address, so such an event now mitigates as
  an IPv4 victim where it was skipped as unowned before; a mapped detector
  prefix is refused with 400. Manual input names the family it means:
  `POST /v1/mitigations`, its preview and a manual blackhole refuse an
  IPv4-mapped destination with 400 naming the IPv4 form to use, and so does
  the safelist API. A mapped entry in `safelist.prefixes` or in inventory
  prefixes and assets, which never protected or owned the IPv4 host, is
  refused at startup, on reload and by `prefixd --check`; replace it with the
  IPv4 form before upgrading. Alert payloads,
  WebSocket messages, audit details and API responses now carry the canonical
  victim, so SIEM rules, alert routing and scripts that matched a detector's
  raw spelling must match the canonical form. Migration 023 rewrites the IPv6
  victim of live mitigations and open signal groups the same way; events,
  audit rows and ended mitigations keep the spelling the detector sent, and
  the `victim_ip` filter, IP history and incident reports compare addresses,
  so they find every spelling. The migration also adds a function and two
  indexes for those lookups and drops `idx_events_victim_ingested`. Building
  the events index takes time proportional to stored history while no controller
  runs, which counts against leased rules. Time it on a restored copy; on a large
  history, build and validate it concurrently before the window as
  [event index build time](docs/how-to/upgrading.md#event-index-build-time)
  describes. 023 adds no
  rollback constraint of its own; the release is one-way because of
  migration 022. See
  [canonical victims](docs/how-to/upgrading.md#canonical-victims).
- Unknown configuration keys in `prefixd.yaml`, `correlation.yaml` and
  `alerting.yaml` are ignored in this release with a warning, and the next
  release refuses them at startup and on reload. Run `prefixd --check` against
  your configuration and remove every key it reports before that upgrade. See
  [unknown configuration keys](docs/how-to/upgrading.md#unknown-configuration-keys).
- Startup now runs its configuration-only checks before it opens the database:
  the database URL, the `http.tls` files, the speaker endpoint and its
  credentials, scrubber readiness credentials and the playbook checks against
  settings. A configuration startup refused after connecting is
  now refused earlier, with every error on its own line.
- This release adds migration 021, which narrows the unique scope index
  `idx_mitigations_active_scope` to `active` and `escalated` rows. A narrower
  predicate covers a subset of the rows the old index already kept unique, so
  the migration cannot fail on existing data and rewrites no row. Migration 022
  in the same release rules out a rolling replacement and starting 0.27.0
  again, as its item above describes. From this release on, a controller
  refuses a database that records a migration newer than it knows, but 0.27.0
  and older have no such check. See
  [database schema version and downgrade](docs/how-to/upgrading.md#database-schema-version-and-downgrade).
- The lease state adds `standby`. During a PostgreSQL outage the active
  controller loses its fence within seconds, so once renewal stops at the TTL
  bound it reports `standby` with `renewal_stopped: "ttl_bound"`, not
  `expired`, even after rustbgpd has removed the routes, because another
  controller could still be renewing the owner. `expired` at the bound appears
  only when reads fail while the fence is still held. To detect an outage
  stop, alert on `renewal_stopped` in health detail together with
  `prefixd_controller_fence_active`, not on
  `prefixd_injection_lease_state{state="expired"}` alone.
- Mitigation behavior is unchanged, but Compose installs keep the
  `playbooks.yaml` an earlier release copied into the `prefixd-config` volume,
  so startup and reload now warn that `udp_flood_police_first`,
  `syn_flood_police` and `ack_flood_police` have steps that are not executed.
  To clear the warnings, delete step 2 of each in the dashboard playbook editor
  or in `/etc/prefixd/playbooks.yaml`; see
  [multi-step playbooks](docs/how-to/upgrading.md#multi-step-playbooks).
- A stored `pending` mitigation, which no release has written, is no longer
  live intent. It stays as inert history: it no longer counts toward quotas or
  conflicts, cannot be withdrawn, and no longer blocks a new mitigation for its
  scope and POP.
- Alert payloads change shape:
  - The test alert's `event_type` is `test`, not `mitigation.created`. A
    generic webhook consumer must accept `test` and must not treat a test as
    a new mitigation. `test` is not a filter value; an `events` list that
    names it is refused at startup, on reload and by the editor.
  - The test alert's `mitigation_id` is `prefixd-test-<UUID>`, unique to each
    test, not a UUID. Consumers that parse it as a UUID must accept it.
  - Opsgenie `mitigation.withdrawn` and `mitigation.expired` close the
    mitigation's alert by alias instead of creating a new alert. A destination
    whose filter lists only those events now opens no alerts; add
    `mitigation.created` to it if you relied on them.
  - Dry-run mitigation alerts' titles start with `Dry Run: `, which also
    appears in PagerDuty summaries and Opsgenie messages. Update routing or
    suppression rules that match the title or summary exactly or by prefix.

### Known limitations

- The leased-risk alert needs a prior complete inventory sample and a stable
  Prometheus target identity. Its outage lookback is one hour; removing a
  target from discovery is not covered. With the shipped scrape, evaluation
  and hold intervals, notification is not guaranteed before lease expiry.
- `prefixd --check` cannot run checks that need a live speaker, database or
  listener: the speaker connection and version, the playbook checks against the
  speaker's actual capabilities, blackhole, VPN scope and lease support,
  scrubber readiness probes, database registration, fencing and migrations, and
  binding the listen address. It names them on every run.
- `inventory.yaml` is not checked for unknown keys yet.
- The TTL bound on lease renewal is owner-wide, because the rustbgpd lease is.
  During a PostgreSQL outage every leased FlowSpec rule and leased blackhole of
  a controller is renewed until the latest leased `expires_at` among them,
  plus the margin, and lapses within one more lease. A 60-second rule next to
  an 1800-second rule can stay installed for about 1800 seconds plus the
  margin and one lease. Expiry withdraws it once the database returns.
- The margin is `max(blackhole.lease_seconds,
  timers.reconciliation_interval_seconds + blackhole.lease_seconds / 3)`, so a
  reconciliation interval longer than the lease lengthens that tail by up to
  one interval.
- TTL expiry, reconciliation repair, the safety rechecks and the lease re-add
  keep the durable speaker retry budget and hold the lifecycle mutex for one
  rule at a time. Against a speaker that never answers, an interactive request
  queued behind one of them can still wait for that rule's whole budget: about
  90 seconds with GoBGP and about 30 seconds with rustbgpd. See the
  [interactive speaker deadline](docs/reference/speaker-backends.md#interactive-speaker-deadline).
- If an operator withdraws a rule within seconds of its timed-out add, the
  delete can complete as not found before the speaker applies the late add,
  leaving a local route with no live owner. A FlowSpec rule is reported as
  unknown and never removed; a leased one is kept by this controller's own lease
  renewal until renewal stops. A blackhole route that exactly matches the frozen
  route of a withdrawn or expired enforced-origin row of this POP, with no live
  row or pending withdrawal at its prefix, is withdrawn by the next
  reconciliation pass; any other is reported as unknown.
- A detector event that creates several rules admits them under one lock hold
  and still makes one bounded attempt per rule, so a wedged speaker can hold
  the lifecycle mutex for up to N × 3 seconds for an event with N rules.

### Security

- Operator password hashes and incoming passwords are redacted from debug
  output, including login and session diagnostics. Token creation responses,
  database configuration and alert destination configuration also hide secrets
  when formatted for debugging; their intended API and storage formats stay
  unchanged.

- The Compose stack has no default database password, and the repository's
  `.gitignore` covers `.env` and the bootstrap's `.prefixd/` token directory,
  so neither secret is committed by accident.
- Named, hashed, revocable API tokens replace the shared bearer token. Only the
  SHA-256 is stored, the secret is shown once, and revocation takes effect on
  the next request. A token's scope limits what it reaches: an ingest token is
  refused with 403 on every route but the ingest routes, before its body is
  read, and no token, admin tokens included, can manage tokens, create or
  delete operators or set passwords, so a stolen admin token cannot mint a
  replacement or an Admin account that outlives its revocation. A token bound
  to a POP is refused on another POP's controller on a shared database.
- A detector source is now an authenticated identity, not a label. Before
  this release any Operator credential could post `source: fastnetmon` to
  `/v1/events`, and the shared token could reach `/v1/signals/fastnetmon`, to
  get a detector blackhole that a manual request needs Admin for, claim a
  prefix-allowlisted source, satisfy `min_sources` under several labels,
  borrow a heavier source's weight or unban another detector's mitigation. A
  stolen detector token now acts only as its own source and cannot read or
  withdraw anything outside it.
- Webhook adapter secrets live in the `PREFIXD_WEBHOOK_` namespace with at
  least 32 bytes, so a configuration change through
  `PUT /v1/config/correlation` cannot point an adapter at a guessable
  variable such as `PATH` and keep posting signed events after the token
  that made the change is revoked.
- A Bearer request has its session cookie removed before the session is
  loaded, so a bad token never falls back to a session and a stale cookie
  cannot fail a valid token during a database outage. Token secrets and hashes
  stay out of logs, errors, API and WebSocket payloads, health detail,
  `prefixd --check` output and CLI help.
- `prefixdctl --help`, `-h` and `help` no longer print the values of
  `PREFIXD_TOKEN` or `PREFIXD_API`, whose URL userinfo is sent as Basic
  auth. They name the variables only, as they already did for
  `PREFIXD_SESSION_COOKIE`.

### Added

- `PrefixdLeasedMitigationsAtRisk` alerts per controller instance and POP when
  scrapes fail or renewal is overdue while leased FlowSpec or blackhole intent
  was active. It retains the last complete count through database failures,
  excludes unleased and dry-run rows, and checks renewal time on each scrape
  even if the renewal task stalls. The outage lookback is one hour; the alert
  reports renewal risk, not router enforcement.
- `prefixdctl tokens verify` reads a token secret from `--token-file` or stdin,
  never the command line, looks it up in the local database and prints the
  token's name, scope, source, POP and status without the secret or its hash.
  It exits 1 for an unknown, revoked or expired token and for malformed input.
- API tokens: `POST /v1/tokens`, `GET /v1/tokens` and
  `POST /v1/tokens/{name}/revoke`, from an Admin session, and
  `prefixdctl tokens create|list|revoke` on the local database. Tokens have an
  `ingest`, `operator` or `admin` scope, an optional source, POP and expiry,
  and a last-used time; creation and revocation are audited as
  `api_token.create` and `api_token.revoke`. See
  [API tokens](docs/reference/api.md#api-tokens).
- The dashboard's Administration page has an **API tokens** tab for an Admin
  session: a table of every token, active first and filterable by creator; a
  create dialog that shows the new secret once, with a copy button and
  ready-to-paste setup that stores the token in a file only the client's
  account can read, then configures FastNetMon, a FastNetMon hostgroup shim,
  Alertmanager, a bearer webhook or Grafana, `prefixdctl` and a `curl -K -`
  test, none of which contains the secret; and revocation behind a confirmation that names the token, its
  source and its last use. The secret is kept only while the dialog is open,
  never in the data cache, the URL, browser storage or the console, and
  closing the dialog before copying asks first. See
  [Create API tokens](docs/how-to/deployment.md#create-api-tokens).
- `prefixd --check` validates the configuration directory and exits before
  connecting to PostgreSQL or the speaker. It shares startup's loader and its
  pre-database checks, prints every error on its own line with the full path
  of the file it came from, and exits 1 on any error. With leased FlowSpec on
  by default, a refused restart no longer has to be diagnosed while active
  mitigations lapse.
- `prefixd --check` names each unknown configuration key, with its full key
  path, for `prefixd.yaml`, `correlation.yaml` and `alerting.yaml`.
- `just interop-fastnetmon` and a new Interop CI job run FastNetMon Community
  1.2.9, pinned by digest, with the bundled notify script against prefixd,
  rustbgpd 0.83.0 and FRR 10.7.1. Bans from `fastnetmon_api_client`, from the
  script run directly and from a replayed NetFlow v5 flood must create the
  mitigation and the exact rule at FRR, re-bans must extend it, and unbans,
  including FastNetMon's own timer unban of the detected ban, must withdraw it.
  The detected ban's rule polices UDP to the victim without a port component,
  and the lane asserts that it covers the flood's port. The lane runs prefixd in
  `credentials` mode with API tokens minted by `prefixdctl`: the script holds
  an ingest token bound to `fastnetmon`, the driver an operator token for its
  reads, and an ingest token bound to another source and the operator token
  must both get 403 on `/v1/events` with nothing stored. The
  [dated receipt](docs/reference/qualification/fastnetmon-community-2026-11-16.md)
  and `lab/interop/fastnetmon-probe.sh` record the image's missing `curl`,
  each notify call's arguments and stdin, and what is unqualified for
  FastNetMon Advanced.
- `scripts/compose-bootstrap.sh` bootstraps a fresh Compose stack with no
  shared secret. `env` writes a random `POSTGRES_PASSWORD` into a 0600 `.env`
  before the first start, one run at a time; it refuses while the variable is
  exported in the shell, when a PostgreSQL volume exists, and when it cannot
  list volumes.
  `rustbgpd` or `gobgp` then creates the first Admin at
  a hidden password prompt, unless one exists, and mints an ingest token bound
  to `fastnetmon` and an operator token for `prefixdctl` into `.prefixd/`
  (directory 0700, files 0600, each token's name beside it). It never prints a
  token or passes one on a command line, allows one run at a time, accepts only
  a single canonical token line, and names any token it minted but could not
  store so it can be revoked. A rerun keeps token files, resets their mode, and
  checks each with `prefixdctl tokens verify`: it stops if a token was deleted,
  revoked or expired, or does not match its file's recorded name, scope and
  source, as when the files are swapped or truncated. The quickstart uses it,
  then confirms dry-run and rehearses one detector event and its unban with
  the ingest token through `curl -K -`. The
  [dated receipt](docs/reference/qualification/compose-onboarding-2026-11-16.md)
  walks it on a fresh stack for both profiles.

### Changed

- `prefixdctl` reads its token from a file with `--token-file` or
  `PREFIXD_TOKEN_FILE`, `/dev/stdin` included, so `docker compose exec -T -e
  PREFIXD_TOKEN_FILE=/dev/stdin ... < .prefixd/cli.token` keeps the token out
  of the container's environment. A token file with `--token` or
  `PREFIXD_TOKEN`, an unreadable file, a file of more than one line and one
  over 1 KiB are usage errors (exit 2) that name the file, never its contents.
  Only commands that call the API read it; local database commands ignore it.
- `prefixdctl status` shows the running mode, `Mode: enforced` or
  `Mode: dry-run`, and `--format json` adds `mode`. It reads
  `GET /v1/config/settings`, so status makes two requests. When that read
  fails or takes more than 3 seconds, status prints `Mode: unavailable`, omits `mode`, warns on stderr and
  keeps the exit code of the health request.
- The Administration **Users** tab lists accounts read-only, with a note to
  use `prefixdctl operators`, unless the viewer is an Admin with a signed-in
  session; in `none` and `mtls` mode its create, delete and password actions
  are hidden instead of failing with 403. The dashboard no longer requests
  notification preferences in those modes.
- The webhook adapter editor names the rules the controller enforces: an
  adapter name matching `^[a-z0-9][a-z0-9-]{0,63}$`, an HMAC `secret_env` in
  the `PREFIXD_WEBHOOK_` namespace with at least 32 bytes, `fields.source_id`
  on an HMAC adapter that maps `fields.action` or is on a detector allowlist,
  and `auth.type: none` only with `http.auth.mode: none`. It checks the name,
  the namespace and the `source_id` rule for `fields.action` before saving,
  and a refused save keeps the editor open with the controller's reasons
  instead of closing it behind a raw error toast.
- The bundled FastNetMon script needs bash, curl and jq. It validates duplicate
  responses with jq, takes the victim from its argument and never from stdin,
  keeps no state between ban and unban, and bounds each attempt with
  `EVENT_CONNECT_TIMEOUT_SECONDS` (default 5) and `EVENT_MAX_TIME_SECONDS`
  (default 15).

- `prefixdctl operators create` refuses usernames outside
  `^[A-Za-z0-9_-]{1,64}$`, the rule the API already applied, and both refuse
  the reserved names `prefixdctl`, `anonymous` and `mtls-client`.
- `prefixdctl tokens create --expires-in` and `POST /v1/tokens` `expires_at`
  accept at most about 100 years (36525 days).
- `prefixdctl`'s 401 hint names `PREFIXD_TOKEN`.
- The Compose file and `.env.example` no longer pass `PREFIXD_API_TOKEN`.
  `scripts/chaos-test.sh` reads an operator token from `PREFIXD_TOKEN` and an
  ingest token from `PREFIXD_INGEST_TOKEN` and keeps both off curl's command
  line, and the FRR interop lab mints its tokens with `prefixdctl`.
- Alert destinations and the editor offer only the events prefixd sends:
  `mitigation.created`, `mitigation.withdrawn` and `mitigation.expired`.
  `config.reloaded` and `guardrail.rejected` remain accepted in stored filters
  and notification mutes, but neither is offered any more and the unused
  configuration-reload alert constructor is gone. A `config.reloaded` mute
  still suppresses the dashboard's websocket resync toast.
- A test alert is sent as event type `test` to every configured destination,
  whatever its event filter, and each test result gains `index`, the
  destination's position in the running configuration. A generic webhook
  consumer that identified the test payload by `mitigation.created` should
  match `test` instead. The dashboard keys results by `index`, so a filtered
  destination no longer shifts a result onto the wrong card, and in the
  editor a result stays on the saved destination it belongs to after cards are
  removed or added.
- Alert delivery no longer retries 4xx failures other than 429. A connection
  failure, a 5xx or a 429 is still retried twice; any other rejection, and a
  secret whose environment variable is unset or empty, fails on the first
  attempt for every destination type, so it no longer holds an alert worker
  for about 6 seconds or delays later destinations.
- Slack `channel` is legacy-only. An app's incoming webhook always posts to the
  channel it was created for; the editor labels the field accordingly. The
  payload still carries the key for older custom integrations.
- Unknown configuration keys are reported with their full key path, including
  alert destination keys such as `alerting.destinations[0].chanel` and webhook
  adapter `auth` and `transforms` keys, and ignored
  in this release; the next release refuses them. Startup and reload log an
  `unknown configuration key ignored; the next release refuses it` warning with
  `file` and `key` fields. Only key paths are reported, never values.
- A startup refused while loading configuration reports every load error, one
  per line, instead of the first.
- Startup applies only the migrations the database has not recorded, each in
  its own transaction under a PostgreSQL advisory lock. A second controller
  waits instead of racing the first through the same DDL, and an up-to-date
  database runs no DDL at all. Each attempt waits at most 2 seconds for its
  table locks, so queries queued behind its `ACCESS EXCLUSIVE` request wait a
  bounded time; a migration still blocked after 5 attempts with backoff, about
  20 seconds, rolls back and fails the start with its version, name and a
  `pg_locks` query to find the blocker. A database that predates
  version tracking replays migrations 1-3, whose statements are all
  `IF NOT EXISTS`. A database migrated by a newer release refuses to start
  rather than running an older binary against a newer schema.
- Health detail `speaker.lease` adds `renew_until` and `renewal_stopped`, and
  its `state`, like `prefixd_injection_lease_state`, adds `standby`. `expired`
  also covers a renewal that stopped at the TTL bound one lease ago.
- The shipped `configs/playbooks.yaml` gives every playbook one step. The three
  police playbooks carried a later discard step with confidence and persistence
  thresholds that the controller accepted and validated but never ran, so
  `udp_flood_police_first` read as "discard after 120 s" while it policed at the
  same rate for the whole attack. Each now has the single police step that
  actually ran, with the same `rate_bps` and `ttl_seconds`. Startup, playbook
  reload and `PUT /v1/config/playbooks` log a warning for every playbook with
  more than one step, naming the playbook and stating that later steps are not
  executed, and the dashboard playbook editor marks steps after the first as
  not executed. Existing files with extra steps still load unchanged;
  validation rules are unchanged.
- `PUT /v1/config/playbooks` logs the unreachable `scope: prefix` playbook
  warning that startup and reload already logged.
- Requests that hold the lifecycle mutex make one speaker attempt bounded by a
  fixed three-second deadline. A speaker that needs longer per mutation now gets
  `202` with `"announcement_outcome": "unconfirmed"` on create, and withdrawal
  returns the documented `500` while the delete stays pending. Reconciliation
  completes both. See
  [troubleshooting](docs/how-to/troubleshooting.md#create-returns-announcement_outcome-unconfirmed).
- Live mitigation intent is `active` and legacy `escalated` in every check.
  A stored `pending` row, which no release has written, used to count toward
  quotas, conflicts and route ownership and could be withdrawn, while expiry,
  reconciliation, lease renewal, export evidence and lifetime extension skipped
  it. Such a row, for example one inserted by hand, is no longer live intent:
  every check ignores it, withdrawal returns `400`, and the dashboard shows its
  status without a countdown or withdrawal control. `pending` still parses in
  responses and exact status filters.
- `GET /v1/mitigations` documents `status` as the statuses this version writes
  (`active`, `expired` and `withdrawn`), and the CLI help and the dashboard
  status filter offer the same set. Legacy `pending`, `escalated` and `rejected`
  are still accepted and match stored rows. `rejected` is no longer produced
  since 0.20.0; rows stored by 0.19 and earlier remain, and still cannot be
  acknowledged.
- The WebSocket feed no longer defines an `event_ingested` frame. No sender
  existed, so the frame was never broadcast; event lists keep their API
  refresh. The dashboard message type union and alert-event mapping drop it.
- The architecture and upgrade documents describe `flowspec_announcements` as a
  legacy table this version never writes, rather than a live announcement
  schema.

### Fixed

- FastNetMon troubleshooting uses delivery logs and response status instead of
  recommending shell tracing, which can expose the ingest token.

- Skip unrelated live-mitigation inventory for an unban with no targets while
  preserving its durable empty replay record.

- Keep an unapplied detector ban retryable while withdrawal is pending, including
  when an earlier rule has a permanent refusal. Alertmanager and generic
  webhooks return `503` for ban-side server failures and deduplicate successful
  items with stable event IDs when a notification is resent.

- Alertmanager can mitigate a new firing after the same alert resolves.
  Resends still deduplicate within one firing, and delayed or replayed resolves
  cannot withdraw a rule created or extended by a newer episode. An older
  resolved alert also leaves a rule another source extended in place.

- A ban interrupted after storing its event can resume safely. Creation and
  detector extension retain their event association atomically, and a final
  outcome write cannot erase it. Completed retries return their stored outcome
  with `409`; they never re-announce or re-extend withdrawn intent, including
  a partial multi-rule admission.

- Interactive `prefixdctl operators create`, including the first Compose Admin,
  now asks for hidden password confirmation. A mismatch asks again, and
  cancellation creates no operator. Explicit `--password` automation is unchanged.
- Detailed health degrades on injection lease renewal failure, expiry or overdue
  renewal, with standby retaining precedence. It adds controller `mode`, an
  approximate monotonic `speaker.lease.remaining_seconds` and `renewal_overdue`,
  sampled even when the renewal task stalls. The dashboard shows one top-bar
  warning for standby, dry-run or lease failure/expiry/overdue renewal. Failed
  or stale health reads replace the old countdown with an explicit warning.
  A confirmed empty owned leased-intent inventory suppresses historical lease
  alarms; `has_leased_intent` keeps empty, unknown and failed reads distinct.

- The API and upgrade guides distinguish an isolated session-store failure
  from a database outage. Scoped-token requests need a current database read
  and return `503` when it fails, including on `/v1/health/detail`; a stale
  cookie does not change that response.
- Detector floods without destination ports no longer target unrelated
  service ports, missing attacks outside that list. The FastNetMon interop
  lane now checks that the generated rule covers its synthetic flood's port.
  Detector police events also cannot prolong a saved protocol-only UDP/TCP
  discard.

- Releases require the latest CI and Interop push runs to pass on the exact
  release commit before tagging or publishing. A missing, pending or failed
  Interop run, including the FastNetMon lane, blocks publication even when CI
  passes. The FastNetMon lab now catches API refusals written only to stderr,
  including during readiness, instead of accepting their zero exit status.

- `prefixdctl` works in the Compose controller. Both controller services set
  `PREFIXD_API=http://127.0.0.1:8080`, so `docker compose exec` runs no longer
  fail against the CLI's default port 80.
- The deployment guide's FastNetMon setup put the API token in
  `notify_script_args`, where the process list shows it, and said the bundled
  script needs an operator token. It now points to the FastNetMon guide, whose
  script needs only an ingest token from a file. The FastNetMon guide notes
  that the Compose stack does not publish the controller's port 8080.
- One victim sent in different spellings is now one victim. FastNetMon sends
  IPv6 zero-padded (`2001:0db8:0113::0010`) while other detectors send the
  canonical form, so the two never correlated toward `min_sources`, the
  `victim_ip` filter missed the mitigation, and the bundled FastNetMon unban
  could not find a mitigation created in canonical form. Every ingest route,
  the batch route and every signal adapter now parse the victim and store its
  canonical form, and the filters canonicalize their input.
- Opsgenie withdrawn and expired alerts close the mitigation's alert by alias
  through Opsgenie's close API instead of creating a second alert. Lifecycle
  creates and closes trust Opsgenie's HTTP 202, so closing an alert already
  closed by hand succeeds. Only the test alert polls request status, confirming its create before
  closing and then confirming the close.
- PagerDuty and Opsgenie test alerts clean up their incidents: prefixd
  resolves the PagerDuty incident and closes the Opsgenie alert
  after confirming creation, using unique test invocation IDs. Failed cleanup
  is reported and may require manual cleanup.
- Alerts for dry-run mitigations are marked as simulations. The title starts
  with `Dry Run: `, the message ends with `— dry run, not announced`, generic
  webhook JSON and PagerDuty custom details add `dry_run: true`, Slack, Discord,
  Teams and Telegram payloads carry a mode field, and Opsgenie tags the alert
  `dry-run`.
- Platform HTTP failure bodies are omitted from logs and test results;
  Opsgenie confirmation JSON is bounded to 16 KiB and never echoed on failure.
- Leased FlowSpec rules and leased blackholes are no longer renewed
  indefinitely during a PostgreSQL outage. Renewal stays independent of the
  database and the fence, but it now stops one margin after the latest leased
  `expires_at`, and rustbgpd removes the routes within one more lease. The
  read at the start of every reconciliation pass sets that bound, and each
  leased admission and TTL extension raises it at once, so a row added after
  the last read keeps renewing until its own expiry. A refreshed bound renews
  at once and never re-adds an expired row. A standby reads leased intent on
  the reconciliation interval, so its renewal follows the same bound and a
  failover keeps live leased routes live. A stop at the bound is reported as
  `renewal_stopped: "ttl_bound"`, not as a failed renewal.
- A speaker that accepts a connection and never answers no longer stalls the
  controller for minutes. Admission, manual creation, operator withdrawal,
  detector unban and safelist withdrawal hold the lifecycle mutex and now make
  one bounded speaker attempt, including through the controller fence that
  wraps every backend; reconciliation keeps the three-attempt, 30-second budget
  and repairs the durable intent. A timed-out add returns an unconfirmed outcome
  and a timed-out delete stays pending with its recorded actor, reason and
  operation ID. The unleased blackhole admission pre-read shares the deadline
  and refuses the admission when the read fails or does not answer. After one
  failed delete, a safelist addition records the remaining withdrawals for
  reconciliation instead of calling the speaker again.
- A safelist withdrawal that reconciliation completes now counts in
  `prefixd_mitigations_withdrawn_total` under `reason="safelisted"`, as an
  immediate one does, instead of `operator`.
- Completing a withdrawal reads its own pending request by operation ID instead
  of loading every pending request to find one.
- The release workflow stages its assets in `release-assets/` instead of
  `dist/`. The checkout tracks `dist/systemd/`, so the v0.27.0 run tagged the
  release and pushed both images but failed to create the GitHub Release when
  it tried to upload that directory as an asset. A new step, which also runs in
  dispatch dry runs, checks the exact asset set, requires each asset to be a
  regular file and verifies `SHA256SUMS` before publishing.
- Release notes link to repository files at the release tag. CHANGELOG.md
  keeps relative links such as `docs/how-to/upgrading.md`, which broke on the
  GitHub Release page; the release body now points them at
  `https://github.com/<repo>/blob/vX.Y.Z/<path>`.
- The Administration page no longer shows Reload configuration to viewers and
  operators; the server already refused them with 403.
- Refresh the separate fuzz lockfile for the controller's new `getrandom`
  dependency. The CI Lint job now checks that lockfile on every pull request
  and main push; the Quality smoke workflow, which failed on the stale
  lockfile, is path-filtered, skips main pushes and is separate from CI.

## [0.27.0] - 2026-11-15

prefixd 0.27.0 is a safety and correctness release. Withdrawals require a
reason; startup refuses `${...}` placeholders, unknown playbook keys and alert
destinations that are not https on a public host; and rate limits apply per
request class and client, so a detector flood cannot block withdrawals. The
shipped rustbgpd configuration now leases FlowSpec rules, so rustbgpd withdraws
them when prefixd stays down longer than one lease. Detector events can create
guarded prefix mitigations behind an opt-in, each stored event records its
outcome, and the dashboard adds a per-mitigation audit timeline, a
data-freshness indicator and read-only scrubber views. It requires rustbgpd
v0.83.0 and applies migration 020.

### Upgrade notes

- Follow [v0.26.0 → 0.27.0](docs/how-to/upgrading.md#v0260--0270) for the
  order: check the configuration first, upgrade rustbgpd while the 0.26.0
  controller runs, wait for it to restore the speaker's rules, then replace
  the controller and dashboard.
- The shipped `configs/prefixd.yaml`, which the rustbgpd Compose profile
  bind-mounts from the checkout, now sets `bgp.rustbgpd.leased_flowspec: true`.
  After `git pull`, new enforced FlowSpec rules are added under the
  controller's rustbgpd injection lease. A controller outage longer than one
  lease (`blackhole.lease_seconds`, 60 by default) now removes active
  mitigations from rustbgpd, by design, while the database still holds them;
  the restarted controller re-adds the ones still active. A controller
  replacement must finish before the old controller's lease runs out, which
  can be as little as two thirds of a lease after it stops, since renewal runs
  about every `lease_seconds / 3`. To keep rules announced through a controller
  outage, set `leased_flowspec: false` before the first leased rule is added.
  Afterwards, startup refuses `false` while any leased rule is active or
  awaiting withdrawal. A refused controller renews nothing, so rustbgpd
  withdraws those rules within one lease while the database still holds them.
  To opt out later, withdraw or let expire every leased FlowSpec mitigation,
  confirm no withdrawal is pending, then set `false`. Rules added
  before the change stay unleased until they are withdrawn or expire, and
  startup accepts the mix. With the setting on, startup also refuses when the
  lease probe or the speaker's FlowSpec read fails, and when rustbgpd holds
  rules under this controller's owner that the database cannot explain. The
  code default, the GoBGP profile and configurations that omit the key stay
  unleased. See [leased FlowSpec](docs/reference/configuration.md#leased-flowspec).
- Withdrawals now require a reason. `POST /v1/mitigations/{id}/withdraw` and
  `POST /v1/mitigations/withdraw` return `400` for an empty or whitespace-only
  `reason`. `POST /v1/diversions/{id}/withdraw` requires a JSON body with a
  nonblank `reason` and no longer records `operator withdrawal by <user>`: a
  blank reason returns `400`, `{}` returns `422`, a bare POST with no
  `Content-Type: application/json` returns `415`, and an empty JSON body `400`.
  An older `prefixdctl diversions withdraw ID` without `--reason` sends `{}`
  and gets `422`. Update scripts and clients that withdraw without a reason;
  see [withdrawal reasons are required](docs/how-to/upgrading.md#withdrawal-reasons-are-required). `prefixdctl mitigations withdraw` and
  `prefixdctl diversions withdraw` refuse a blank `--reason`, and `diversions
  withdraw` now requires one. The dashboard withdrawal dialogs require a reason
  and count its UTF-8 bytes against the 1,024-byte limit. Detector unbans and
  the bundled FastNetMon script are unaffected.
- `http.rate_limit.events_per_second` and `burst` now size one bucket per
  request class and per client instead of one bucket for the whole listener.
  Total admitted load can reach the number of classes times the number of
  clients times the old cap. If you set a low cap to protect PostgreSQL or the
  speaker, re-evaluate it; see
  [per-class rate limits](docs/how-to/upgrading.md#per-class-rate-limits).
- A scrubber profile with a VPN `scope` must use only that scope's address
  family. 0.26.0 started with a scoped profile that also listed destinations or
  a target of the other family; startup now refuses it and names the profile
  and field. Split each such profile into one profile per family, for example
  `scope: TRANSIT` and `scope: TRANSIT6`, and remove the other family's target
  and destinations from each. Startup also refuses a `redirect_route_target`
  equal to one of the scope's `route_targets`; choose the scrubbing VRF's own
  route target. Changing a profile requires draining its outstanding
  diversions with the 0.26.0 controller first; see
  [scoped scrubber profiles](docs/how-to/upgrading.md#scoped-scrubber-profiles-use-one-family).
- Before upgrading, rename `correlation_override:` to `correlation:` in
  `playbooks.yaml`. ADR 022 and the 0.18.0 entry below documented the wrong
  key, which earlier releases ignored. Delete `match.source`, `match.protocol`,
  `default_playbook` and any other key not in the configuration reference.
  Otherwise startup fails and reload is refused, naming the key. See
  [unknown playbook keys](docs/how-to/upgrading.md#unknown-playbook-keys).
- Before upgrading, search the uncommented values of `prefixd.yaml` and
  `alerting.yaml` for `${`; v0.26.0's shipped `prefixd.yaml` has some only in
  commented examples. prefixd never expanded these placeholders, which earlier
  examples showed, and now refuses them at startup and reload, naming the key. Replace an alert
  secret with its `*_env` key, and delete
  `storage.connection_string: "${DATABASE_URL}"` while keeping `DATABASE_URL`
  set. See
  [configuration placeholders](docs/how-to/upgrading.md#configuration-placeholders).
- **Breaking:** startup and reload now refuse an alerting destination that
  only the alerting editor refused before: a URL that is not `https://`, or
  whose host is `localhost` or a literal private, loopback, link-local or other
  non-public address, in a Slack, Discord or Teams `webhook_url`, PagerDuty
  `events_url` or generic `url`. Startup and reload check `alerting.yaml` or,
  without it, the `alerting` section of `prefixd.yaml`.
  0.26.0 accepted such a destination. Before upgrading, check that each
  alerting destination uses https and a public host. The error names the file
  and the key, never the URL; see
  [alert destination URLs](docs/reference/configuration.md#alert-destination-urls).
  A malformed `alerting.yaml` now stops startup before PostgreSQL and the
  speaker are contacted.
- **Breaking:** prefixd now requires rustbgpd v0.83.0 or later and refuses to
  start against v0.82.x or older with `rustbgpd 0.82.0 is older than the
  minimum 0.83.0; upgrade the speaker first`. Upgrade rustbgpd before prefixd.
  rustbgpd v0.83.0 refuses a config that sets the gRPC listener `access_mode`
  key; the shipped `configs/rustbgpd.toml` does not set it. See
  [rustbgpd v0.83](docs/how-to/upgrading.md#rustbgpd-v083).

### Known limitations

- The client key is the TCP peer address, and prefixd does not read forwarded
  headers. The default Compose stack doesn't publish port 8080, so prefixd sees
  two clients: nginx, which carries every detector and CLI request, and the
  dashboard container, which carries every browser session. All detectors
  therefore share one `ingest` bucket, and all operators share one bucket per
  class. Class isolation is what keeps a detector flood or login storm from
  returning 429 to withdrawals in that topology.
- 429 responses keep the `retry_after_seconds` body field and send no
  `Retry-After` header.

### Security

- Parse errors for `prefixd.yaml`, `correlation.yaml` and `alerting.yaml` no
  longer quote the offending value, which could be part of a secret such as
  `storage.connection_string` or a webhook URL, in the reload log or startup
  error. They name the file, key path, line and column instead. Inventory and
  playbook errors keep their full detail.
- Alert delivery errors no longer include the request URL, which could carry a
  webhook secret or a Telegram bot token, in the controller log or the
  `POST /v1/config/alerting/test` response.
- Session cookies are now `Secure` by default unless `auth.mode` is `none`,
  including behind a TLS-terminating proxy. Previously only native `http.tls`
  set the flag. A deployment that browsers reach over plain HTTP must set
  `http.secure_cookies: false`; the shipped Compose configurations do. See
  [Secure session cookies](docs/how-to/upgrading.md#secure-session-cookies).
- **quinn-proto, quinn-udp** — Updated quinn-proto 0.11.18 → 0.11.19 and
  quinn-udp 0.5.14 → 0.5.16 in both lockfiles, which fixes a `MAX_STREAM_DATA`
  frame opening streams beyond the stream limit (RUSTSEC-2026-0523), a long
  Retry token panicking or exhausting memory in a QUIC client
  (RUSTSEC-2026-0524) and a receive loop spinning after a truncated datagram
  (RUSTSEC-2026-0538). The crates are locked only through reqwest's optional
  `http3` support, which prefixd does not enable, so no build compiles them.
  No advisory exception is added.

### Added

- An [alerting guide](docs/how-to/alerting.md) covers Slack, Discord, Teams,
  Telegram, PagerDuty, Opsgenie and generic webhook destinations: platform
  setup, `*_env` secrets for Compose and systemd, the dashboard editor,
  per-destination events, test alerts, message formats, troubleshooting and
  current limits. The README and documentation index link to it, and a unit
  test loads every example in it.
- `prefixd_http_rate_limited_total{class}` counts requests rejected with 429,
  by request class.
- The `POST /v1/config/reload` response adds `restart_required`, the dotted
  `prefixd.yaml` keys that differ from the running settings but take effect
  only after a restart. `prefixdctl reload` prints them as `Restart required:`
  and the dashboard shows them after a reload.
- Guarded detector prefix (carpet-bombing) FlowSpec admission behind
  `guardrails.allow_detector_prefix` and an exact
  `guardrails.detector_prefix_sources` allowlist of event `source` labels. The
  allowlist filters a caller-supplied label and does not authenticate a
  detector. Detector events may carry one canonical CIDR; prefix playbooks
  require `scope: prefix`. A prefix discard needs a destination port, and
  prefix police may omit the port only for `udp_flood`, an approved exception
  that rate-limits all UDP to the prefix. Whole-prefix inventory ownership, safelist overlap and the
  existing prefix bounds apply. The feature is off by default and does not add
  prefix RTBH, detector aggregation, reflection source-port matching or
  automatic escalation. See ADR 033.
- `quotas.max_active_prefix_per_customer` (default 5) caps active
  detector-created prefix rules per customer. Manual CIDRs neither check nor
  consume it; every rule still counts toward the customer, POP and global
  quotas.
- Refused detector prefix events log a warning and increment
  `prefixd_events_rejected_total{reason="guardrail"}` and
  `prefixd_guardrail_rejections_total` with `reason` `DetectorPrefixNotAllowed`,
  `DetectorPrefixSourceNotAllowed`, `PrefixOwnership`,
  `PrefixMatchRequiresPorts`, `PrefixBlackholeNotAllowed` or the existing
  guardrail reason, such as `Safelisted`, `PrefixLengthViolation` or
  `QuotaExceeded`.
- Startup and playbook reload warn when a `scope: prefix` playbook is loaded
  while `guardrails.allow_detector_prefix` is false or the destination bounds
  admit hosts only.
- Alert destinations accept `webhook_url_env`, `bot_token_env`,
  `routing_key_env`, `api_key_env`, `url_env` and `secret_env`, naming an
  environment variable read when an alert is sent. Its value is never written
  to `alerting.yaml` or returned; `GET /v1/config/alerting` returns the
  variable name. An unset or empty variable fails startup and reload, naming
  the key and the variable. Set `*_env` keys in `alerting.yaml`; the alerting
  editor keeps existing ones for an unchanged destination but cannot add or
  retarget one. On the shipped Compose stack, add the variable to the
  controller's `environment:` in `docker-compose.override.yml`.
- `storage` may be omitted when `DATABASE_URL` is set. An empty
  `DATABASE_URL` now counts as unset.
- Each stored event records its outcome: `mitigated`, `extended`, `dry_run`,
  `guardrail_rejected`, `safelisted`, `no_playbook`, `not_owned`,
  `awaiting_corroboration`, `conflict`, `failed` or `withdrawn`, with
  `outcome_reason` and `outcome_mitigation_ids`. `GET /v1/events` returns the
  three fields and filters by a comma-separated `outcome`. Events stored
  before migration 020, or by an older controller after a downgrade, report
  `not_recorded`; replay infers no outcome. An outcome describes the event at
  ingestion: `mitigated` ("Mitigation created") is not proof of speaker
  acceptance or router enforcement, and the linked mitigation's status is
  authoritative. A policy refusal after storage, such as
  `PrefixMatchRequiresPorts`, still returns 202 `accepted_no_playbook` but
  records `guardrail_rejected`. The Events page adds an outcome column and
  filter, and the event panel shows the reason and mitigations.
- A guardrail or conflict refusal of a detector event writes a `reject` audit
  entry with the event's `source`, destination, outcome, guardrail reason and
  whether it was stored. A refusal before storage, such as a detector prefix
  event outside its opt-in, still leaves no event row so the event ID stays
  retryable; the audit entry is its record.
- `GET /v1/audit` accepts exact `target_type` and `target_id` filters, applied
  before pagination, to list one target's history.
- Completed `withdraw` and `expire` audit entries add `previous_expires_at`, the
  scheduled expiry the operation cut short, and `ended_at`. Existing fields are
  unchanged, and earlier entries omit both.
- The mitigation detail timeline lists that mitigation's audit entries with
  actor, action, reason, operation ID and old and new expiry. It replaces the
  "Updated: Rule set to" line, which misdescribed lifetime extensions. If the
  audit can't load, the timeline keeps the mitigation's own timestamps and
  shows the error with a retry. Viewers, who can't read the audit, see the
  timestamps only.
- `dist/systemd/prefixd.service` ships the bare-metal unit, replacing the copy
  inline in the deployment guide, which waited on `gobgpd.service`. It starts
  after `network-online.target`, PostgreSQL and `rustbgpd.service`, and runs as
  the `rustbgpd` user so it can reach rustbgpd's owner-only socket at
  `unix:///var/lib/rustbgpd/grpc.sock`. The
  `dist/systemd/rustbgpd.service.d/prefixd.conf` drop-in for rustbgpd keeps
  that directory at mode 0700, which systemd would otherwise reset to 0755.
  `/etc/prefixd` is now its only writable path, so dashboard saves of playbooks,
  alerting and correlation work under `ProtectSystem=strict`. The
  `dist/systemd/prefixd.service.d/gobgp.conf` drop-in orders prefixd after
  `gobgpd.service` and runs it as `prefixd`. Secrets move from
  `/etc/prefixd/env` to the root-owned `/etc/default/prefixd`, so the service
  user cannot replace them. If you installed the old unit, replace it, move the
  environment file and set the owner of `/etc/prefixd` to match; see
  [Systemd Service](docs/how-to/deployment.md#systemd-service).

### Changed

- The shipped rustbgpd configuration turns on leased FlowSpec, so if prefixd
  stops while rustbgpd keeps running, rustbgpd withdraws the controller's
  FlowSpec rules within one lease instead of keeping them until prefixd
  returns ([ADR 003](docs/adr/003-fail-open-ttl.md)).
- Compose pins rustbgpd v0.83.0, and the vendored `proto/rustbgpd.proto`
  follows the v0.83.0 release. Blackhole read-back takes a route's MED only
  from `med_attr`, since v0.83.0 removes the bare `Route.med` field; a route
  with any MED is still not prefixd's. CI and `just speakers` run the speaker
  suite against v0.83.0 only, and the startup refusal check uses v0.82.0.
- The dashboard connection status now combines the realtime feed with the age
  of the last successful API response: **Live**, **Polling (Ns ago)**,
  **Stale** and **Offline**. After 15 seconds without a response it shows
  **Stale** or **Offline**, even with the feed connected, and every page shows
  a notice with the last update time. Previously **Polling** stayed on screen
  while every request failed. See
  [realtime and polling](docs/how-to/deployment.md#realtime-and-polling).
- **Breaking:** `playbooks.yaml`, `PUT /v1/config/playbooks` and the
  dashboard YAML editor refuse unknown keys at every level and name the key.
  The unimplemented `match.source`, `match.protocol` and `default_playbook`
  keys were previously ignored, so a playbook scoped to one detector applied to
  all of them. Startup errors now name the configuration file that failed.
- The configuration reference no longer documents the unimplemented inventory
  `range_end` field.
- Detector events (`/v1/events` and batch) now accept a host-length CIDR
  (`203.0.113.10/32`, `2001:db8::10/128`) and store it as the bare address.
- An invalid detector `victim_ip` now returns `invalid prefix: <value>:
  destination must be an IPv4 or IPv6 address or CIDR` instead of
  `invalid IP address: '<value>'`. The status code is unchanged.
- The dashboard's withdrawal confirmations for mitigations, bulk mitigations and
  scrubber diversions now share one dialog. Titles use sentence case, the reason
  field reads "Withdrawal reason" and is required, a pending request cannot be
  repeated or dismissed, and focus returns to the opener after Cancel or Escape
  and to the page heading or another stable control after a completed withdrawal.
- The dashboard's Scrubbers page now uses the shared page header, status pills
  for readiness, arm state and diversion status, expiry countdowns in the
  display time zone, a per-peer export table for each leg, FlowSpec rule text
  instead of raw match JSON, and loading and error states. The diversion form
  validates each field before preview and offers source ports only for UDP,
  the only protocol the controller accepts them for. Scrubbers has its own
  navigation icon.
- Viewers and Operators can open the dashboard's Scrubbers page read-only.
  Re-arm, preview, creation and withdrawal stay Administrator-only, and the
  controller still refuses them for other roles. Mitigations rows, the
  mitigation detail page and IP history show when a victim host has
  outstanding diversion intent and link to it.
- A present `prefixd.yaml` that fails to load now fails `POST
  /v1/config/reload` even when `correlation.yaml` supplies correlation.
- A failed reload returns 422 for an invalid file and 500 for an unexpected
  error, with an `error` message naming the file, instead of an empty 500.
  Loader detail is echoed only for `inventory.yaml` and `playbooks.yaml`.
  `prefixdctl reload` and the dashboard show the message.
- Reload applies the alerting editor's validation to `alerting.yaml`, so an
  empty webhook URL or missing credential fails the reload instead of
  replacing working alerting.
- `GET /v1/health/detail` probes each configured VPN family at most once per
  10 s window instead of on every request, and concurrent requests share one
  probe. Each `speaker.vpn_families` entry adds `observed_at`, when its probe
  finished, so a result can be up to 10 s old; an error or 2 s timeout is held
  for the same window. A probe finishes even if the request that started it
  disconnects. Admission pre-checks reuse a `supported` result from that
  window, and the speaker still probes before every VPN mutation. Within 10 s
  of a cached `supported`, a speaker that has just gone down no longer refuses
  a VPN mitigation up front: the intent is saved, the speaker's probe fails, and
  creation reports `"announcement_outcome": "unconfirmed"` with the intent
  retained; a scoped scrubber diversion is admitted and latched as failed. A
  failed VPN announcement or diversion clears that family's cached result.

### Fixed

- Compose gives both controller services `stop_grace_period: 35s`. Docker's
  default of 10 seconds killed prefixd partway through the 30-second
  `shutdown.drain_timeout_seconds` drain on `docker compose stop`, `restart`
  and controller replacement. Raise it if you raise the drain timeout.
- `GET /v1/health` no longer returns `500` when a request carries a session
  cookie and PostgreSQL is down. `GET /v1/ready`, `/metrics` and
  `/openapi.json` no longer read the session either, so they answer the same
  with or without a cookie. Routes that use the session, including
  `GET /v1/health/detail`, still fail closed.
- **Rate limiting no longer lets a detector flood block operators.** The single
  global token bucket is replaced by one bucket per request class (`ingest`,
  `signals`, `mutation`, `read`, `auth`) and per client address. Withdrawals
  never share a bucket with ingestion, and login and requests to unknown routes
  use `auth`, not `mutation`. `GET /v1/health`, `GET /v1/ready` and `/metrics`
  are exempt. 429 rejections log the class and client.
- The API reference no longer documents `X-RateLimit-*` headers, which were
  never sent, and shows the actual `"rate_limited"` error string.
- Documentation now matches the code on high-traffic pages. The CLI reference
  lists the exit codes `prefixdctl` returns (0, 1 for any command failure and 2
  for invalid usage) instead of six that were never implemented, and its image
  example uses a release tag instead of `latest`, which follows main. The
  configuration reference shows real validation messages. FEATURES gives the
  default port limit of 5, not 8, and lists the Scrubbers page and the full CLI.
  The deployment guide lists all five signal endpoints and says when injected
  rules carry an expiry lease. The vendor matrix no longer says redirect actions
  are unimplemented. The API versioning policy describes `/v1/` as stable within
  0.x, matching the README. The preview OpenAPI description and the backend
  reference say when preview and health run a VPN capability probe. Pages that
  said leases need rustbgpd 0.79.0 now say any supported rustbgpd, and the
  rustbgpd image references name the 0.83.0 pin.
- `/openapi.json` now documents `POST /v1/mitigations/{id}/withdraw`,
  `GET /v1/safelist` and `POST /v1/config/reload`, so a generated client can
  withdraw a single mitigation. A test now fails when a `/v1` route is missing
  from the OpenAPI document or an OpenAPI operation has no route; the WebSocket
  feed is the only exception.
- Check each VPN scrubber profile against its scope's address family and route
  targets when settings load. A family mismatch previously surfaced only when a
  diversion was created, and an action route target equal to a scope route
  target redirected into the VRF that imports the rule. An unknown profile
  scope, which 0.26.0 already refused at startup, is now reported with the
  profile ID.
- `POST /v1/config/reload` loads and validates inventory, playbooks,
  `prefixd.yaml`, correlation and alerting before publishing any of them. A
  failed playbook check previously left the new inventory live. A reload
  canceled mid-publish can no longer leave only some sections published, and
  a concurrent correlation edit can no longer be overwritten by the file it
  replaced.
- A mitigation created through `POST /v1/mitigations`, which the dashboard and
  `prefixdctl` use, now sends the `mitigation.created` alert, as detector
  creations do, including in dry-run. A manual FlowSpec creation also now
  broadcasts the `mitigation_created` WebSocket message. A refused creation
  sends neither.
- `prefixdctl mitigations withdraw` and `prefixdctl safelist add` no longer
  require `--operator`. The option defaulted from `USER`, which the container
  image leaves unset, so both commands failed there before sending a request.
  The server already took the actor from the authenticated identity and
  ignored the value. `--operator` is still accepted, ignored and no longer
  sent. The API reference no longer marks `operator_id` as required for bulk
  withdraw and bulk acknowledge, which ignore it too.
- `prefixdctl` names a bare 401 or 403 response as an authentication failure
  or a permission denial instead of printing `unknown error`.
- Withdrawing from the mitigation detail page now refreshes its timeline, so the
  Withdrawn step shows the actor, reason and operation ID without a reload.
- The dashboard no longer requests data the signed-in role cannot read. A
  viewer's Overview shows recent events without the audit and no longer reports
  "Unable to load recent activity", the Audit log page tells a viewer it needs
  the operator role instead of showing `API error 403`, and the sidebar hides
  it from viewers. The Administration page lists operator accounts only for an
  admin, and the Correlation cache tab tells non-admins it needs the admin
  role. The controller's authorization is unchanged.

## [0.26.0] - 2026-11-12

prefixd 0.26.0 adds an RFC 8955 TCP flags match to manual FlowSpec rules and an
optional symmetric return leg for scrubber diversion, which pairs the inbound
diversion with a source-matched rule for the victim's return traffic. Both are
off until configured: TCP flags need `guardrails.allow_tcp_flags_match`, and the
return leg needs a scrubber profile with `return_leg`. The release also updates
rustix for RUSTSEC-2026-0486, which only test code reaches. It applies no
migration, keeps rustbgpd v0.81.0 as the minimum, and loads a 0.25.0
configuration as it is.

### Upgrade notes

- Upgrade a v0.25.0 deployment with
  [v0.25.0 → 0.26.0](https://github.com/lance0/prefixd/blob/v0.26.0/docs/how-to/upgrading.md#v0250--0260).
  No database migration is required; migration 019 remains the latest.
- `guardrails.allow_tcp_flags_match` is no longer reserved. It now admits the
  new TCP flags match and no longer logs a startup warning. Leave it `false`
  until the receiving routers are qualified for TCP flags matches.
- Rows with `tcp_flags` fail to load on an older controller. Withdraw them
  before a downgrade; see the
  [downgrade procedure](https://github.com/lance0/prefixd/blob/v0.26.0/docs/how-to/upgrading.md#tcp-flags-matches-and-downgrade).
- Scrubber profiles accept an optional `return_leg`. No migration is required,
  and rows and profiles without one keep their JSON and wire bytes. 0.25.0 and
  earlier refuse a configuration with `return_leg`, and refuse to start while
  any outstanding diversion was admitted under a profile with `return_leg`,
  including inbound-only UDP rows, which also stops ordinary TTL expiry.
  Withdraw every such diversion and remove `return_leg` before a downgrade;
  recovery is to roll forward and drain. See the
  [downgrade procedure](https://github.com/lance0/prefixd/blob/v0.26.0/docs/how-to/upgrading.md#downgrading-with-scrubber-return-legs).
- A profile with `return_leg` needs `max_active` of at least 2, and each
  `export_community` must be unique across profiles and differ from every
  blackhole community.
- Diversion quotas now count a pair as two rules against the profile's
  `max_active` and the customer, POP and global caps, including for ordinary
  mitigation admission. Rows without a return leg still count once.

### Known limitations

- prefixd qualifies the return leg's control plane only: the exact speaker
  rule, its read-back and its community-scoped export to the return peers.
  Qualifying that the return routers forward the victim's traffic to the
  scrubber, and that the scrubber handles both directions, is the operator's
  responsibility.
- Router support for TCP flags matches varies. prefixd qualifies speaker
  encoding and read-back, not router installation or forwarding.
- The 0.25.0 known limitations otherwise still apply.

### Security

- **rustix** — Updated 1.1.4 → 1.1.6 in both lockfiles, which fixes the
  extended-attribute functions marking unwritten bytes as initialized for a
  zero-length buffer (RUSTSEC-2026-0486). prefixd uses only `rustix::process`;
  the affected `rustix::fs` functions are reached through the test-only
  `testcontainers` archive path. No advisory exception is added.

### Added

- Global IP-target scrubber profiles can add a symmetric `return_leg`
  ([ADR 030 amendment](https://github.com/lance0/prefixd/blob/v0.26.0/docs/adr/030-scrubber-diversion.md#amendment-symmetric-return-leg)).
  For a TCP diversion, the controller derives a destination-less rule with the
  victim as source, the mirrored ports as source ports, an optional SYN+ACK
  selector and a required `export_community`, under the same target, owner,
  revision, readiness and latch. Both legs are added in one pass and the row is
  `active` only when one read-back shows both; any failed, missing or
  mis-exported leg drains both. Requests without a protocol and source-selected
  TCP requests are refused for such profiles, and VPN and redirect-to-VRF
  profiles refuse `return_leg`. Readiness reports for these profiles require a
  `return_leg` object. A pair is refused while any live or pending rule has a
  source containing its victim, and such rules are refused while the pair is
  outstanding. Diversion responses, `diversion_updated`, `GET /v1/scrubbers`,
  OpenAPI, `prefixdctl` JSON, audit details and the dashboard show both legs and
  each leg's export evidence. Released fixtures on rustbgpd 0.81.0 and 0.82.0
  prove the exact return-leg add, read-back, revision-fenced delete and
  community-scoped export to the return peers only; router forwarding remains
  unqualified.

- Manual discard, police and VPN mark rules accept an RFC 8955 type 9 `tcp_flags` match,
  for example `{"set": ["syn"], "not_set": ["ack"]}`. It requires protocol TCP
  and `guardrails.allow_tcp_flags_match`, has one canonical form and rule
  identity, and is encoded and read back exactly by rustbgpd 0.81.0 and 0.82.0
  and GoBGP. A local speaker rule with type 9 in any other form fails the
  inventory read rather than being treated as a prefixd rule. API, OpenAPI,
  WebSocket messages, `prefixdctl` (`--tcp-flags-set`, `--tcp-flags-not-set`
  and match summaries), dashboard displays, the `flowspec_match.tcp_flags`
  capability and the `flowspec_tcp_flags` capability metric expose it. A
  refusal without the flag counts as
  `prefixd_guardrail_rejections_total{reason="TcpFlagsMatchNotAllowed"}`.
  Scrubber diversions refuse request-supplied TCP flags. Router support varies;
  qualify receivers before enabling the flag.

### Changed

- The rustbgpd guarded inventory read no longer fails on a local FlowSpec rule
  without a destination component that another guarded owner holds or that has
  no owner. Such a rule previously latched every scrubber profile; it now
  occupies its key, refuses diversion for every victim of its family, or of
  both families when it has no prefix component, and is never deleted. The
  ordinary reconciler's local read still fails on an unowned rule it cannot
  decode.

### Documentation

- The API reference lists the source and amplification matches that VPN mark
  rules already accept, and FEATURES describes VPN FlowSpec.
- ADR 030 records that a new profile `revision` for a `return_leg` change is an
  operator procedure, not a check the controller enforces.

## [0.25.0] - 2026-11-10

### Upgrade notes

- Upgrade a v0.24.0 deployment with
  [v0.24.0 → 0.25.0](https://github.com/lance0/prefixd/blob/v0.25.0/docs/how-to/upgrading.md#v0240--0250).
  No database migration is required; migration 019 remains the latest.
- Copy the updated `scripts/prefixd-fastnetmon.sh` to every FastNetMon host. It
  sends explicit `0.9` confidence and logs `NO_MITIGATION` when a 2xx response
  has no `mitigation_id`. A ban that an older script recorded without confidence
  can now meet the shipped correlation threshold and create a mitigation. It
  also sources `/etc/default/prefixd` and requires `curl`.
- The shipped `prefixd.yaml` and `prefixd-gobgp.yaml` no longer contain a
  `correlation` section; `correlation.yaml` is the only source for those Compose
  configurations. An inline section still applies when no `correlation.yaml`
  exists. If you relied on the inline section with no standalone file, create
  one before switching to the new shipped main config: with neither,
  correlation is disabled.
- Existing `prefixd-config` volumes keep their inventory, playbook and
  correlation files. Merge the new `ack_flood` playbook into
  `/etc/prefixd/playbooks.yaml`; checkout edits do not reach the volume.
- Compose pins rustbgpd 0.82.0 and exposes `PREFIXD_RUSTBGPD_IMAGE`. VPN
  FlowSpec also needs `l3vpn_ipv4_flowspec`/`l3vpn_ipv6_flowspec` on the
  rustbgpd neighbor and the receiver. A v0.24.0 controller has no VPN code and
  silently ignores `bgp.vpn_scopes`.

### Known limitations

- VPN FlowSpec qualifies controller intent, speaker export and, in fixtures, a
  software peer's received routes. Router installation, VRF import and
  forwarding remain separate platform qualification, including for redirect
  actions.
- The FastNetMon Community notify script authenticates with a bearer token
  only; `credentials` auth mode rejects it.
- GoBGP refuses VPN requests; only the rustbgpd 0.82.0 controller paths are
  qualified for scoped admission.
- The 0.24.0 known limitations otherwise still apply, including
  controller-dependent TTL expiry and the administrator-only Scrubbers page.

### Added

- Manual VPN destination rules can mark DSCP 0–63 through rustbgpd, with exact
  action read-back, immutable withdrawal, repair and restart recovery. API and
  CSV expose the exact DSCP; CLI and dashboard require an exact marking preview. Global, source-only and automatic
  marking and marking lifetime extension remain refused; router packet marking
  requires separate platform qualification.
- Opt-in VPNv4 and VPNv6 FlowSpec scopes on rustbgpd 0.82.0, with immutable
  RD/RT identity through admission, withdrawal and recovery. Manual and automatic
  family defaults preserve global behavior when omitted; GoBGP refuses VPN.
- Manual source-only VPN discard/police with explicit whole-VRF authorization,
  source protection, short TTL and scoped quotas. CLI/dashboard previews show
  destination any and require confirmation. Guarded target-IP diversion can use
  a configured VPN scope.
- Profile-configured guarded redirect-to-VRF for VPNv4 and VPNv6. The controller
  preserves the action route target separately from scope RTs, retains existing
  readiness/re-arm checks and freezes the action through withdrawal retries.
  Receiver installation and forwarding require separate qualification.

### Changed

- Record [VPNv4/v6 five-action software-peer and recovery qualification](https://github.com/lance0/prefixd/blob/v0.25.0/docs/reference/qualification/vpn-flowspec-actions-2026-11-08.md), including exact receiver attributes and independent withdrawal. Router installation and traffic enforcement remain separate qualification.

- Vendor the rustbgpd v0.82.0 controller schema and test the existing global
  lifecycle against its pinned image as well as v0.81.0. The global daemon
  minimum remains v0.81.0; VPN support requires a successful family probe.
- Unknown keys under `bgp` now fail configuration loading instead of being
  ignored. Check a 0.24.0 `prefixd.yaml` for misspelled BGP keys before
  upgrading.

- Pin Compose to rustbgpd 0.82.0 and expose `PREFIXD_RUSTBGPD_IMAGE` so VPN
  deployments are not silently recreated on 0.81.0.
- Remove the duplicate `correlation` block from the shipped `prefixd.yaml` and
  `prefixd-gobgp.yaml`; `correlation.yaml` is the only source for those Compose
  configurations, because it already replaced that block whenever it existed.
  The inline fallback still applies when no standalone file exists. Existing
  `prefixd-config` volumes keep their copies: merge the new `ack_flood`
  playbook into `/etc/prefixd/playbooks.yaml` before relying on it.

### Fixed

- Send explicit ban confidence (`0.9`) from the FastNetMon Community notify
  script, with or without jq, so bans meet the shipped correlation threshold.
  Existing installations must copy the updated script to the FastNetMon host.
- Refresh the separate fuzz lockfile after the controller's tower-http 0.7
  upgrade so locked fuzz builds and release preparation use a consistent graph.
- Ignore `RUSTSEC-2026-0459` (`libsqlite3-sys`) in both full-lock audits.
  SQLite is an optional, never-compiled sqlx driver (postgres only), and
  `sqlx-sqlite` 0.8.6 requires `^0.30.1` while 0.9.0 still caps below the
  patched 0.39.0. Remove the exception when sqlx accepts 0.39.
- Log `NO_MITIGATION` with the response status instead of `SUCCESS` when the
  FastNetMon notify script receives a 2xx event response without a
  `mitigation_id`, so an unowned victim, unmet correlation or missing playbook
  is visible in the script log.
- Ship an `ack_flood` playbook, so every vector the FastNetMon notify script
  can emit has a port-independent default instead of returning
  `accepted_no_playbook`.
- Keep signal-group corroboration sticky after it is first met, matching ADR 022
  and the API docs, even when decay later drops derived confidence below the
  threshold.
- Source `/etc/default/prefixd` from the FastNetMon notify script, as its
  documentation already described, instead of silently using only the process
  environment.
- Fail the FastNetMon notify script with an explicit `curl is required` error
  instead of an opaque shell error when the host lacks curl.
- Log and retry FastNetMon unban delivery when curl fails instead of exiting
  silently under `set -e`, and remove GNU-only `head -n -1`/`date -Iseconds`
  from the notify script.

## [0.24.0] - 2026-11-02

prefixd 0.24.0 adds manual scrubber diversion through rustbgpd's guarded
FlowSpec contract. It is disabled by default and needs an administrator, a
configured profile and fresh readiness. The release also reports per-peer
FlowSpec export on rustbgpd, searches and pages the complete mitigation and
event history on the server, and, with opt-in leasing, detects a rustbgpd
restart before the next lease renewal. It requires rustbgpd v0.81.0, which
must be upgraded first, and migration 019 adds the scrubber diversion table on
startup.

### Upgrade notes

- Follow
  [v0.23.1 → 0.24.0](https://github.com/lance0/prefixd/blob/v0.24.0/docs/how-to/upgrading.md#v0231--0240)
  in the upgrade guide: upgrade rustbgpd to v0.81.0, then replace the
  controller and dashboard, then copy `grafana/prometheus-alerts.yml`.
  prefixd refuses to start against v0.80.x with "upgrade the speaker first".
  See [rustbgpd v0.81](https://github.com/lance0/prefixd/blob/v0.24.0/docs/how-to/upgrading.md#rustbgpd-v081).
- Migration 019 applies on startup. It adds the `scrubber_diversions` table,
  creates no rows and changes no existing mitigation; no adoption step runs.
- Scrubber diversion stays off unless `scrubber.enabled` is set; the only new
  configuration keys are under `scrubber`, and a 0.23.1 `prefixd.yaml` loads
  as it is. Enable diversion in a separate restart, and drain every diversion
  before disabling it or downgrading; see
  [scrubber diversion and downgrade](https://github.com/lance0/prefixd/blob/v0.24.0/docs/how-to/upgrading.md#scrubber-diversion-and-downgrade).
- On rustbgpd, health is now `degraded` when an active FlowSpec rule reaches
  no Established peer or its export read fails, and a local FlowSpec rule that
  prefixd cannot represent fails the whole speaker read; remove such foreign
  rules before upgrading. Existing password hashes keep working, and the new
  history search parameters leave existing API clients unaffected. The guide
  lists the other API changes.

### Known limitations

- TTL expiry needs the running controller. Unleased FlowSpec rules and
  blackholes stay announced if prefixd stops while the speaker stays up; the
  leased modes, which bound that to one lease, are opt-in and rustbgpd-only.
- prefixd qualifies control-plane receipts only: local speaker intent,
  per-peer export and, in fixtures, a peer's received routes. Router
  forwarding and scrubber behavior are not qualified. A scrubber profile's
  `qualification_receipt` is an operator reference that prefixd does not
  verify.
- A diversion withdrawal that meets another owner's rule at its match stays
  outstanding. prefixd never deletes a foreign rule, and there is no
  break-glass override yet.
- The dashboard's Scrubbers page is shown only to administrators, although
  `GET /v1/scrubbers` and `GET /v1/diversions` allow any authenticated user.
- prefixd now reads rustbgpd's per-peer FlowSpec export, but still uses
  neither its batch reads nor replay-complete signaling. Do not list prefixd
  in `global.gr_eor_replay_owners`.
- The 0.23.0 known limitations otherwise still apply.

### Security

- Update the build-time Markdown parser `pulldown-cmark` to 0.13.6 in both
  lockfiles for RUSTSEC-2026-0414 and RUSTSEC-2026-0433. It is used by
  protobuf code generation; no advisory exception or runtime behavior change
  is introduced.

### Added

- Add disabled-by-default manual scrubber diversion through rustbgpd's guarded
  FlowSpec contract: immutable persisted profile/action snapshots, independent
  owners, authenticated bounded readiness, withdrawal latching and explicit
  re-arm. API/OpenAPI, CLI and dashboard controls preserve full host matches and
  require target confirmation. Dry-run sends no speaker mutation; pending
  withdrawal retains victim exclusion through the authorization barrier and
  final revision-checked local absence. Router forwarding requires a separate
  qualified profile receipt. Requires rustbgpd v0.81.0; migration 019 adds the
  `scrubber_diversions` table. See the upgrade guide before disabling profiles
  or downgrading with outstanding diversions.
- Every `/v1/scrubbers` and `/v1/diversions` endpoint requires authentication;
  arm, preview, create and withdraw also require Admin. Unknown profiles and
  diversions return `404`, disabled scrubbers `409`, and an unconfirmed outcome
  `500`. Withdrawal takes an optional `reason`, also through `prefixdctl
  diversions withdraw --reason`, and the dashboard confirms withdrawal with a
  warning that attack traffic returns to ordinary routing. Create and withdraw
  finish and record their outcome even if the client disconnects.
- Each scrubber lifecycle pass reads the guarded inventory once, renews each
  profile owner once with a window that outlives the next renewal, and bounds
  rotating export reads. A slow export read marks evidence historical rather
  than latching; steady passes write no diversion or audit rows. Draining
  intent admitted by another controller process waits rustbgpd's 120-second
  window cap. Saved withdrawals cannot return to `active` or change their first
  reason or requester. A profile target inside its own destinations is refused.

- Add a separate guarded FlowSpec speaker boundary for direct target-IP
  diversion, with exact IPv4/IPv6 action read-back, independent owner windows
  and revision-fenced deletion. All guarded mutations require the controller
  fence and use no legacy fallback.
  Another owner's guarded rule is an occupied key in the guarded inventory,
  never prefixd intent, and is never deleted. Definitive guarded refusals, such
  as a window that is not live or a revision mismatch, are named in logs and
  errors; other failures remain unconfirmed until read back.

- CI runs the authenticated browser withdrawal smoke against disposable
  PostgreSQL and pinned rustbgpd, reusing the candidate controller binaries and
  production dashboard build. It checks pending confirmation, persisted/rendered
  audit and fresh local speaker intent before and after withdrawal, retains
  protected failure evidence, and removes its owned stack. No router enforcement
  qualification is implied.

- Per-peer FlowSpec export evidence on rustbgpd, keyed by the full canonical
  match and shown on mitigation detail, authenticated health and the dashboard.
  Separate bounded FlowSpec metrics preserve the existing blackhole metrics.
  Both kinds share one fair, rotating 10-second observation budget. Failed and
  historical reads remain distinct from empty or unsupported observation;
  committed means the peer's Adj-RIB-Out, not router enforcement. No configuration
  or schema migration is required, and the existing blackhole alert stays scoped
  to blackholes.

- An optional `docker-compose.inventory.yml` overlay reads
  `configs/inventory.yaml` directly from the host for either speaker profile.
  Existing volume-managed inventories remain the default. The quickstart covers
  switching workflows, reloading edits and recreating stale file mounts.

### Changed

- Require and pin rustbgpd v0.81.0 for Compose, labs and fixtures, and vendor
  its unmodified release proto. CI qualifies v0.81.0 and checks that startup
  refuses the released v0.80.1 image.

- On rustbgpd v0.81.0, replayed blackholes and FlowSpec rules are selected
  immediately after a speaker restart instead of waiting for Graceful Restart
  selection deferral. The 0.23.1 advice to set `graceful_restart = false` on
  neighbors that never come up only mattered on v0.80.x. `selection_deferred`
  remains a decoded export reason; the `PrefixdBlackholeNotExported` hint for
  it and its operator message no longer describe the old hold.

- prefixd refuses to read a local FlowSpec rule it cannot represent on its
  rustbgpd speaker, such as one with IPv6 extended communities or an unguarded
  redirect-to-IP action that another tool injected. The whole read fails rather
  than dropping the row: reconciliation fails, startup is refused when
  `bgp.rustbgpd.leased_flowspec` is set, and `GET /v1/speaker/routes` returns
  `502`. Remove the foreign rule to recover. A guarded rule of another owner is
  excluded from these reads instead; a malformed guarded rule in prefixd's own
  scrubber owner namespace still fails them.

- Update the password hashing dependency `argon2` to 0.6 and drop the unused
  direct `password-hash` 0.5 dependency. New operator hashes keep the same
  Argon2id parameters and PHC format; existing stored password hashes are
  unchanged and still authenticate.

- rustbgpd export evidence includes configured addressed peers without an
  Established session even when the separate peer-session read fails. These
  peers stay outside Established-peer disposition counts; an all-down roster
  still warns `no_established_peer`. Their `state`
  is now nullable when no matching FSM observation is available; the dashboard
  shows that state as unobserved. Unbound interface-only neighbors still use the
  optional session snapshot. No speaker minimum or metric label changes.

- The event dashboard now uses 20-row server cursor navigation, literal search
  across IP and event UUID, and exact source/vector filters. Ordering
  is fixed by ingestion time. CSV export traverses every matching page and
  refuses incomplete, duplicate or nonadvancing results. Exports are live and
  retained in browser memory; large-history memory qualification remains open.
  `GET /v1/events` accepts bounded `q`, `source` and `vector` parameters while
  preserving unfiltered behavior and the existing tuple cursor format.
- Dashboard CSV exports now quote carriage returns inside fields, preserving
  detector and audit text as one field instead of creating extra CSV records.

- The dashboard mitigation list now uses complete server cursor navigation and
  server-side search, customer, POP and status filters instead of filtering only
  the newest 100 rows. Pages stay in newest-first order; column sorting of a
  bounded subset is removed. Selection is page-scoped, and CSV export walks all
  matching pages, refusing a partial download on failure. Exports are live
  traversals and retain matching rows in browser memory. Only one page is
  rendered at a time; standard SWR caching retains visited pages for the app
  lifetime, and large-history memory qualification remains open. Search drafts
  that exceed the UTF-8 byte limit or contain null characters retain the last
  valid results without submitting the invalid query. Empty filter choices are
  omitted and identifiers named `All` remain selectable.
- `GET /v1/mitigations` accepts bounded literal substring search through `q`,
  covering target, vector, customer ID and mitigation UUID before pagination.
- rustbgpd ownership refusals now distinguish `owner_mismatch` from
  `key_unowned` in admission `409` bodies, retirement audit reasons and
  operational logs. Missing, malformed, conflicting or unrecognized rich-status
  details use `unspecified`; prefixd still changes no speaker route and never
  falls back to an unleased add. Refused lease renewals still trigger a full
  leased re-add and retain the existing `not_live` health result, with a typed
  `generation_not_live` diagnostic when the speaker supplies it.

### Fixed

- With opt-in rustbgpd leasing, an independent two-second liveness probe now
  detects a changed daemon incarnation and wakes full leased FlowSpec and
  blackhole recovery before the next renewal or inventory poll. Failed or
  unsupported probes do not change lease health, and late probe or renewal
  replies cannot invalidate or restore a superseded generation. Re-adds retain
  the existing fence and guardrails; probe cadence is not a recovery SLA or
  proof of router enforcement.

- A controller running in dry-run continues to observe export for active
  FlowSpec rules retained from an earlier run, while excluding rows recorded
  as dry-run. Observation sends no announcement, withdrawal or lease renewal,
  and never infers an unknown legacy admission mode.

- Export metric scrapes now exclude peer dispositions and unexported warnings
  from before the controller lost ownership, including during standby and after
  regain before the next observation pass. Read-error metrics still describe
  attempted reads; ownership loss alone does not count as a failed RPC.

### Documentation

- FastNetMon guidance distinguishes its source-build native rustbgpd RTBH
  action from the prefixd notify path, and explains the exclusive speaker-target
  requirement and leased/unleased route conflicts.
- The IPv6 customer prefix in the configuration reference's inventory
  example is now `2001:db8:ac00::/48`. The previous `2001:db8:acme::/48` is not
  a valid prefix, and inventory load rejects it.

## [0.23.1] - 2026-10-26

prefixd 0.23.1 makes planned rustbgpd restarts clearer and shorter. A
blackhole that the speaker holds from selection after its restart now reports
the unexported reason `selection_deferred`, and the example rustbgpd
configuration disables Graceful Restart on its placeholder neighbor, so in
the Compose quickstart replayed rules are selected as soon as reconciliation
re-adds them instead of after the 120-second restart window. There is no migration and no
configuration change; copy the updated alert rules.

### Upgrade notes

- Follow
  [v0.23.0 → 0.23.1](https://github.com/lance0/prefixd/blob/v0.23.1/docs/how-to/upgrading.md#v0230--0231)
  in the upgrade guide: replace the controller and dashboard, then copy
  `grafana/prometheus-alerts.yml`. No migration, adoption step or
  configuration change is required, and rustbgpd stays at 0.80.1.

- `selection_deferred` is a new value of the `reason` label on
  `prefixd_blackhole_unexported` and of the blackhole export warning. Check
  your own queries and silences that match `reason="pending"`.

- If you based your rustbgpd configuration on the shipped example, set
  `graceful_restart = false` on any neighbor that never comes up, or remove
  that neighbor. See
  [speaker upgrade notes](https://github.com/lance0/prefixd/blob/v0.23.1/docs/how-to/upgrading.md#rustbgpd-v080).

### Known limitations

- After a planned speaker restart, rustbgpd v0.80.x holds injected routes,
  blackholes included, from selection while any Graceful Restart peer is
  down, until that peer sends End-of-RIB or `gr_restart_time` expires (120
  seconds by default). `MarkReplayComplete` does not end the hold. Disable
  Graceful Restart on peers that never come up. The example configuration
  change removes only its placeholder neighbor's hold. prefixd reports a held
  blackhole as `selection_deferred` and cannot end the hold.
- The 0.23.0 known limitations otherwise still apply.

### Changed

- A blackhole that every Established peer reports as pending with rustbgpd's
  `selection_deferred` reason now carries the unexported reason
  `selection_deferred` instead of `pending`, in detail, health and
  `prefixd_blackhole_unexported{reason}`. The speaker accepted the route but
  holds route selection after its restart until Graceful Restart peers send
  End-of-RIB or the restart window expires. Health stays `degraded` while the
  route is exported to no peer. A mix of pending reasons stays `pending`.
  `PrefixdBlackholeNotExported` adds a hint for the new reason and keeps its
  five-minute window, which outlasts the default 120-second hold.

### Fixed

- The example `configs/rustbgpd.toml` disables Graceful Restart on its
  placeholder neighbor. That neighbor never connects, so after each planned
  rustbgpd restart in the Compose quickstart, replayed FlowSpec rules were
  held from selection until the restart window (`gr_restart_time`, 120
  seconds by default) expired. They are now selected as soon as
  reconciliation re-adds them. Enable Graceful Restart on real peers that
  support it.

## [0.23.0] - 2026-10-26

prefixd 0.23.0 lets manual FlowSpec rules target guarded destination CIDRs
and same-family source prefixes, previews manual admission without side
effects, and extends an active rule's lifetime with an audit trail, optionally
bounded by a new total lifetime cap. The Inventory page,
`prefixdctl speaker list-routes` and `GET /v1/speaker/routes` show the
speaker's local FlowSpec routes. rustbgpd v0.80.0 or later is now required:
upgrade it before prefixd. There is no migration; check the destination prefix
bounds and `inventory.yaml` before upgrading.

### Upgrade notes

- Follow
  [v0.22.1 → 0.23.0](https://github.com/lance0/prefixd/blob/v0.23.0/docs/how-to/upgrading.md#v0221--0230)
  in the upgrade guide: upgrade rustbgpd first, then replace the controller
  and dashboard. No migration or adoption step runs, and
  `grafana/prometheus-alerts.yml` is unchanged.

- prefixd now requires rustbgpd v0.80.0 or later and refuses to start against
  an older daemon; upgrade the speaker first. Compose and the default speaker
  fixture pin v0.80.1. Scoped peer observations preserve their interface, and
  interface-only peers report discovery without aliasing another neighbor.
  Exact peer metric labels can change. See
  [speaker upgrade notes](https://github.com/lance0/prefixd/blob/v0.23.0/docs/how-to/upgrading.md#rustbgpd-v080).

- Check `guardrails.dst_prefix_minlen` and `dst_prefix_minlen_v6` before
  upgrading. Earlier releases ignored values below 32 and 128; this release
  admits manual destination CIDRs down to those lengths. Set them to 32 and 128
  first if you do not want CIDRs. See
  [manual destination CIDRs and downgrade](https://github.com/lance0/prefixd/blob/v0.23.0/docs/how-to/upgrading.md#manual-destination-cidrs-and-downgrade).

- Inventory load and reload now reject an unparseable customer prefix or asset
  IP. Startup fails on one, and a failed reload keeps the previous inventory;
  validate `inventory.yaml` before upgrading.

### Known limitations

- TTL expiry needs the running controller. Unleased FlowSpec rules and
  blackholes stay announced if prefixd stops while the speaker stays up; the
  leased modes, which bound that to one lease, are opt-in and rustbgpd-only.
- `guardrails.max_lifetime_seconds` bounds ordinary FlowSpec intent in prefixd.
  It does not cap blackholes or set a deadline on the speaker, and a
  controller downgrade removes it.
- Admission preview reserves no capacity, and creation rechecks it. Preview,
  the local route view and lifetime extension observe neither export nor
  router enforcement.
- prefixd does not yet use rustbgpd v0.80's FlowSpec and batch export reads or
  replay-complete signaling. Do not list prefixd in
  `global.gr_eor_replay_owners`.
- Leave `guardrails.allow_src_prefix_match` false until the receiving routers
  are qualified for source-prefix matches.
- The 0.21.0 known limitations otherwise still apply, except that
  `allow_src_prefix_match` is no longer reserved; `allow_tcp_flags_match`
  still is.

### Security

- **ctutils** — Updated 0.4.2 → 0.4.4, which removes secret-dependent branches
  from constant-time mask generation and `u128` comparisons
  (RUSTSEC-2026-0385). The crate reaches the HMAC signing and verification
  used for signal webhooks and alert delivery through `hmac` and `sha2`.
- **tokio** — Updated 1.52.3 → 1.53.3, which deprecates the `AsyncFd`
  constructors that let safe code register file descriptors it does not own
  (RUSTSEC-2026-0386). prefixd does not call `AsyncFd` directly.

### Added

- Optional nonzero `guardrails.max_lifetime_seconds` caps each ordinary FlowSpec
  rule's lifetime from original creation across admission, detector refreshes and
  operator extensions. Over-cap requests are refused without changing expiry or
  extension audit; unset preserves existing behavior. Existing rows are never
  retroactively shortened. Blackhole policy is separate.

- Authenticated `POST /v1/mitigations/preview` and the manual rule form's optional
  **Check admission** action evaluate the same FlowSpec preparation and safety
  policy as creation without saving intent or calling the speaker. Results show
  the complete candidate, owner attribution, requested lifetime, mode and check
  time, distinguish refusal from unavailable reads, and clear on edits. Capacity
  is not reserved; creation rechecks. Speaker-side state and router enforcement
  remain unobserved. Blackhole preview is unavailable.
  Preview does not take the lifecycle mutex, so it never delays detector ingest,
  expiry or withdrawal. Its preparation and safety reads have a five-second
  deadline; timeout returns an unavailable result without saving intent,
  preserving the prepared candidate when available. Each preview database read
  runs in a read-only transaction with a transaction-local server deadline,
  releasing blocked queries and returning its connection to the pool.

- Operators can extend an active enforced FlowSpec rule from its detail page or
  `POST /v1/mitigations/{id}/extend`, with a required reason and atomic old/new
  expiry audit. Remaining lifetime stays bounded and never shortens the saved
  horizon; an unchanged horizon writes no revision or audit. Fresh ownership,
  safelist, binding and match-policy checks protect the exact existing rule,
  without creating another mitigation, consuming a quota slot or mutating the
  speaker. Blackholes, simulations, pending and expired intent are refused.
  Each read-only preparation read runs in a read-only transaction with a
  transaction-local server deadline, so timed-out checks release blocked queries
  and return their connections to the shared database pool.

- `prefixdctl mitigations extend` requests a guarded FlowSpec lifetime extension
  with a required TTL and reason. Table and JSON output distinguish a saved
  extension from an unchanged horizon and include the previous and saved expiry.

- Manual FlowSpec discard and police rules accept aligned IPv4/IPv6 destination
  CIDRs in `victim_ip` when operators deliberately relax existing prefix bounds.
  Whole-prefix customer ownership, all safelist overlaps and fresh repair checks
  protect admission; new safelist entries withdraw affected owned rules in full.
  The dashboard previews the complete match and expiry, keeps CIDRs on their
  mitigation detail pages, and generates exact-target reports without implying
  host aggregation. Defaults, detectors, playbooks and RTBH remain host-only.

- The Inventory page shows the selected speaker's local IPv4/IPv6 FlowSpec
  routes, complete matches, actions and injection owners. Observation scope
  distinguishes rustbgpd retained intent from GoBGP accepted local RIB;
  unsupported or failed reads stay unknown and never appear as an empty table.
  Customer inventory remains independently available. This view does not prove
  export or router enforcement and does not include blackholes.

- Nightly and manually triggered smoke checks execute the existing benchmark
  bodies once and run both parser fuzz targets with bounded input, time and
  memory budgets. Logs and fuzz artifacts are retained after failures; these
  checks make no performance claim. Release preparation keeps the fuzz
  lockfile's package version aligned with the controller.

- `prefixd_speaker_capability{backend,capability}` exposes the selected speaker's
  runtime capabilities without probing on scrape. An unprobed lease is
  unconfirmed, distinct from current health or router installation.

- `prefixdctl speaker list-routes` and authenticated `GET /v1/speaker/routes`
  expose the selected speaker's complete local IPv4/IPv6 FlowSpec inventory,
  including match, action, rate and injection owner. Backend and observation
  scope distinguish rustbgpd retained intent from GoBGP accepted local RIB.
  Unsupported and failed observations return errors, never an empty inventory.
  These reads also work in dry-run and standby; they do not list blackholes or
  prove router enforcement.

- Manual FlowSpec discard and police rules accept a same-family `src_prefix`
  CIDR through the API and dashboard. Both speakers encode and read IPv4 and
  offset-zero IPv6 source prefixes; list/detail, CLI and rule previews show the
  source scope. `speaker.capabilities.flowspec_match` adds `source_prefix`.

### Changed

- `prefixd_blackhole_replaced_total{pop}` and the `PrefixdBlackholeReplaced`
  alert now count unleased blackhole reconciliation repairs that replaced a
  different local route at the prefix, as well as admissions. The repair also
  logs an error. Leased adds still do not increment the counter.

- Announcement counters, announcement latency histograms and BGP session gauges
  add a bounded `backend` label. The operations dashboard identifies backend and
  peer, preserves backend latency groups and shows capability availability.

- `guardrails.allow_src_prefix_match` now enables manual source-prefix matches
  instead of logging that it has no effect. It still defaults to false. Rules
  without a source prefix keep their existing identity and JSON storage. Before
  downgrading, drain source-prefix rules and their pending withdrawals as
  described in the upgrade guide. No database migration is required.

- A blackhole export read that rustbgpd aborts because the route, its
  Established peers or their export settings changed between pages now
  restarts once from the first page. A second abort is an observation error.

### Removed

- The HTTP load helper and its report-parser regression suite. Local verification
  and CI no longer require `hey`.

- The obsolete GoBGP-only lab helper and standalone FRR topology. Use
  `just interop-frr` for maintained rustbgpd and GoBGP router receipt tests with
  isolated fixtures and dated results. The Juniper topologies remain available.

### Fixed

- Operator configuration forms connect visible labels to their controls, keep
  quiet-hour selections named, and expose webhook field hints and validation
  errors to assistive technology.

- Unfocused text inputs, text areas, selects and checkboxes have a boundary of
  at least 3:1 against page, card, muted and dialog surfaces in light and dark
  themes. The "Using global events" hint is no longer dimmed. Per-destination
  event, match dimension and playbook step controls are named groups.
  Correlation and playbook validation errors are announced, and correlation
  errors describe the field they concern.

- Events, mitigations and audit log filters return to the first matching page.
  Refreshed events keep pagination within the available pages instead of falsely
  showing an empty list.

- The event detail panel is a modal dialog named "Event details". Opening it
  moves focus to its close button and keeps Tab inside the panel. Escape closes
  it and returns focus to the button that opened it. The panel closes when its
  event leaves the live list. Without a remaining opener, such as after a direct
  link, focus returns to the events list.

- Routine PostgreSQL NOTICE messages are quiet by default in native, Compose
  and systemd deployments. Warnings, errors and controller INFO remain enabled;
  custom logging filters retain their chosen levels and can restore notice
  diagnostics.

- GoBGP FlowSpec paths now carry their injection timestamp, so route age starts
  at announcement instead of Unix epoch.

- The separate fuzz lockfile now follows the current controller dependencies
  and includes compatible fixes for its outdated vulnerable dependencies.
  Local and CI advisory checks now audit both locked graphs.

- A successful complete peer observation retires deleted-peer metrics, including
  after an empty inventory, while keeping retained peers registered during
  scrapes. Failed or unsupported reads retain prior samples; malformed GoBGP
  peer rows fail the whole observation instead of appearing empty or inventing
  an Idle state.

- The operator menu now waits for authentication and health to resolve before
  showing controls, avoiding a flash of anonymous browser preferences for
  signed-in operators. Browser preferences remain available when health fails,
  and a retry keeps the signed-in dashboard and open preferences mounted.

### Documentation

- Historical benchmark claims state their missing qualification and distinguish
  HTTP request throughput from mitigation enforcement.

- The dry-run rollout cookbook and upgrade guide describe Compose recovery
  after enforced startup refuses remaining dry-run intent, keeping PostgreSQL
  and the original speaker running.

- ADR 029 accepts the provider-scoped upstream blackholing decisions, and
  ADR 030 with its speaker contract proposes guarded diversion to an external
  scrubber. Both are designs only; neither ships in this release.

## [0.22.1] - 2026-10-22

prefixd 0.22.1 makes `PrefixdBlackholeReplaced` clear an hour after the last
replacement instead of latching until prefixd restarts, and exports the
pre-registered metric series at zero from startup, as the metrics reference
already described. It adds no migration, keeps rustbgpd 0.79.0 and loads an
unchanged 0.22.0 configuration.

### Upgrade notes

- Follow
  [v0.22.0 → 0.22.1](https://github.com/lance0/prefixd/blob/v0.22.1/docs/how-to/upgrading.md#v0220--0221)
  in the upgrade guide: replace the controller and dashboard, then copy the
  new `grafana/prometheus-alerts.yml` to your Prometheus or recreate the
  Compose Prometheus. No migration or adoption step runs, the configuration is
  unchanged and rustbgpd stays at 0.79.0.

### Known limitations

- TTL expiry needs the running controller. Unleased FlowSpec rules and
  blackholes stay announced if prefixd stops while the speaker stays up; the
  leased modes, which bound that to one lease, are opt-in and rustbgpd-only.
- The replacement counter is local to the process. A restart resets it
  without firing or clearing a replacement still inside the alert's hour, and
  a replacement before Prometheus first scrapes the process is not alerted.
- The 0.22.0 known limitations otherwise still apply, except that
  `PrefixdBlackholeReplaced` no longer latches.

### Changed

- `PrefixdBlackholeReplaced` no longer latches until prefixd restarts. It fires
  on a replacement within the last hour and clears an hour after the last
  one. prefixd exports `prefixd_blackhole_replaced_total{pop}` for its
  configured POP at zero from startup, so the first replacement fires the
  alert. Copy the new `grafana/prometheus-alerts.yml` to your Prometheus.

### Fixed

- The controller now exports the pre-registered metric series, such as lease
  renewal and state, export disposition, unexported reason and reconciliation
  status, at zero from startup, as the metrics reference already described.
  Before, each series appeared only at its first event.

## [0.22.0] - 2026-10-22

prefixd 0.22.0 lets operators choose the dashboard's display timezone, counts
and alerts on unleased blackhole admissions that replaced an untracked local
route, and marks blackhole export evidence retained from before a lost
controller fence as historical so health, metrics and the interface no longer
present it as current. It adds no migration, keeps rustbgpd 0.79.0 and loads an
unchanged 0.21.0 configuration.

### Upgrade notes

- Follow
  [v0.21.0 → 0.22.0](https://github.com/lance0/prefixd/blob/v0.22.0/docs/how-to/upgrading.md#v0210--0220)
  in the upgrade guide: replace the controller and dashboard. No migration or
  adoption step runs, the configuration is unchanged and rustbgpd stays at
  0.79.0.
- Copy the new `grafana/prometheus-alerts.yml` to your Prometheus, or recreate
  the Compose Prometheus. It adds `PrefixdBlackholeReplaced` on the new
  `prefixd_blackhole_replaced_total{pop}` counter and rewords the
  `export_policy` text of `PrefixdBlackholeNotExported`.
- With rustbgpd, mitigation `export_evidence` and health detail's
  `speaker.blackhole_exports` add `historical`. After the controller loses and
  regains its fence, `GET /v1/health/detail` reports `degraded` until a fresh
  complete read replaces each retained blackhole's evidence. Automation that
  treats `degraded` as a database or speaker fault should read
  `speaker.blackhole_exports.historical`. `/v1/ready` is unchanged.

### Known limitations

- TTL expiry needs the running controller. Unleased FlowSpec rules and
  blackholes stay announced if prefixd stops while the speaker stays up; the
  leased modes, which bound that to one lease, are opt-in and rustbgpd-only.
- `PrefixdBlackholeReplaced` latches: the counter is local to the process, so
  the alert keeps firing until prefixd restarts or the alert is silenced. It
  records a past replacement, not an active conflict.
- The 0.21.0 known limitations otherwise still apply.

### Added

- Choose a dashboard display timezone in Preferences. The browser-local choice
  updates absolute times, charts and tooltips; UTC remains the default, and API
  timestamps, exports, TTLs and notification quiet hours stay unchanged.
- Count unleased blackhole admissions that replace an untracked local route
  with `prefixd_blackhole_replaced_total{pop}` and alert with
  `PrefixdBlackholeReplaced`. The alert latches historical replacement
  evidence until the process counter resets; admission and leased ownership
  behavior are unchanged.

### Changed

- Check the Prometheus alert rules and run their promtool unit tests with
  pinned Prometheus v3.15.0 in `just alerts`, `just gate` and a CI job. Nightly
  and main-push Interop runs no longer cancel each other; a newer PR commit
  still cancels its superseded Interop run.
- Run the FRR blackhole scenario with rustbgpd and amplification scenarios with
  both speakers in Interop CI alongside FlowSpec, retaining separate receipts
  for each speaker, scenario and workflow attempt, including failed runs.

### Fixed

- Retained blackhole export evidence is explicitly historical after controller
  ownership is lost, including after ownership returns until a fresh complete
  read. Mitigation `export_evidence` and `speaker.blackhole_exports` report it
  with `historical: true`, and health detail is `degraded` while it remains
  after ownership returns. Detail preserves historical peer rows and their
  timestamp on a failed refresh; health and the interface no longer present
  them as current export. An observation that spans an ownership loss is
  discarded.
- Historical blackhole export evidence no longer feeds
  `prefixd_blackhole_export_peers` or `prefixd_blackhole_unexported`, so a
  failed refresh after ownership returns cannot report the previous owner's
  committed peers or keep `PrefixdBlackholeNotExported` firing; it counts as a
  read error until a fresh complete read.
- Rotate blackhole export reads between reconciliation passes so the shared
  observation budget does not repeatedly leave the same mitigations unread.
  Each pass resumes at the first read the budget cut off, so every blackhole
  is read within as many passes as it takes the budget to cover the set.
- Blackhole export-policy warnings now direct operators to the speaker's export
  policy without guessing that RPKI validation caused the denial.

## [0.21.0] - 2026-10-21

prefixd 0.21.0 adds blackhole host routes on rustbgpd, created by Admins or by
allowlisted detectors, with frozen routes, separate quotas, safelist rechecks,
per-peer export evidence and optional injection leases that let rustbgpd
remove prefixd's routes when the controller stops. It adds amplification-aware
FlowSpec matches on source ports, non-first fragments and packet length,
driven by a new `udp_amplification` vector and detector source-port reports.
A PostgreSQL advisory lock keeps a second controller for the same POP in
standby, and the new `GET /v1/ready` tells load balancers which controller
holds it. rustbgpd 0.79.0 is now required: upgrade it before prefixd.
Startup now refuses the configuration keys removed in 0.20.0, and requires
`bgp.backend` whenever `bgp.gobgp_grpc` is set.

### Upgrade notes

- Follow
  [v0.20.0 → 0.21.0](https://github.com/lance0/prefixd/blob/v0.21.0/docs/how-to/upgrading.md#v0200--0210)
  in the upgrade guide: upgrade rustbgpd first, then replace the controller.
  Migrations 016–018 apply on first start, and no adoption step is needed.
  Leased modes stay off until you set them.
- `prefixd.yaml` now fails to load if it contains a key removed in 0.20.0, or
  sets `bgp.gobgp_grpc` without `bgp.backend` (or `bgp.mode`). 0.20.0 ignored
  both with a warning. Before upgrading, delete the removed keys and add
  `bgp.backend: gobgp` where needed; see
  [removed keys](https://github.com/lance0/prefixd/blob/v0.21.0/docs/reference/configuration.md#removed-keys).
- rustbgpd 0.79.0 is now the minimum speaker version. Upgrade rustbgpd to
  0.79.0 before upgrading prefixd: with the rustbgpd backend, startup reads
  the daemon version and refuses an older or unreadable one ("upgrade the
  speaker first"). CI and `just speakers` test only 0.79.0. GoBGP is
  unchanged. See
  [rustbgpd minimum version](https://github.com/lance0/prefixd/blob/v0.21.0/docs/how-to/upgrading.md#rustbgpd-minimum-version).
- With rustbgpd, `GET /v1/health/detail` now also reports `degraded` while an
  active blackhole is committed to no Established peer, including when the
  speaker has no Established peer at all. Automation that treats `degraded`
  as a database or speaker fault should read `speaker.blackhole_exports`.
  `/v1/ready` and the fence are unchanged. A failed export read keeps the
  last complete read's result, so it neither raises nor clears `degraded`.
- `blackhole.leased: true` is now accepted with rustbgpd 0.79.0 or later.
  New enforced blackholes are then added under the controller's owner-scoped
  injection lease, and rustbgpd removes them within `blackhole.lease_seconds`
  if prefixd stops. Blackholes added before the change stay unleased until
  they are withdrawn or expire. Once leased blackholes exist, startup refuses
  `blackhole.leased: false` until they are withdrawn or expire. The vendored
  rustbgpd proto is now the 0.79.0 release.
- The default and shipped `quotas.max_active_per_customer` rise from 5 to 20;
  explicit configured limits are preserved. Active customer/POP/global quotas
  now count only FlowSpec rules. Blackholes use their independent POP/global
  caps, while `max_new_per_minute` remains shared by both route kinds.
- Multi-rule event results now follow admission priority: the chunk containing
  the detector's highest-ranked source port, fragment coverage, remaining
  chunks by rank, then other static rules in their relative playbook order.
  Chunk contents and rule identities are unchanged. Event outcomes include
  canonical scopes and quota names for refusals, backed by `reject_rule`
  audits and `prefixd_event_rule_quota_rejections_total` metrics.
- A second controller for the same POP and speaker target that shares the
  database now starts in standby instead of mutating the speaker. The
  database connection must be direct or through a session-mode pooler:
  PgBouncer transaction pooling breaks the session advisory lock. Point load
  balancers and detector routing at `GET /v1/ready`, not `GET /v1/health`.
  `--adopt-legacy-speaker` and `--retire-dry-run-intent` now refuse while a
  controller for the POP holds the fence; stop it first. See
  [controller fence and rolling deploys](https://github.com/lance0/prefixd/blob/v0.21.0/docs/how-to/upgrading.md#controller-fence-and-rolling-deploys).
- With the rustbgpd backend, a `guardrails.max_ports` above 8, the encoder's
  per-list limit, now fails configuration load at startup and names both
  values. Before, rules over 8 ports were saved and then refused at
  announcement. Lower `max_ports` to 8 or less before upgrading. Shipped
  configurations use 5, and GoBGP is unaffected.
- The `guardrails.max_ports` default drops from 8 to 5, and the shipped
  configurations now set 5. FRR 10.7.1 accepts at most five values in one
  FlowSpec component and resets the whole session on a rule with more,
  dropping every route on it; see the
  [FRR amplification receipt](https://github.com/lance0/prefixd/blob/v0.21.0/docs/reference/qualification/amplification-frr-2026-10-19.md).
  Where `max_ports` is unset, manual and API requests with six to eight ports
  in one list now return `422`, and a detector's `from_event` source ports
  split into rules of at most five: a 20-port amplification report becomes
  four source-port rules instead of three, each counting toward quotas. A
  configuration that sets `max_ports: 8`, as earlier shipped files did, keeps
  it. Raise it only for routers known to accept longer lists. Existing rules
  are unaffected: the cap applies only to new admissions, so stored rules with
  six to eight ports stay announced, are repaired after a speaker restart,
  expire and are withdrawn as before. A detector re-report after the upgrade
  splits at five, so it creates new rules instead of extending the stored
  ones, which leave at their TTL.
- Migration 016 adds `withdrawal_requests.rule_kind`, `flowspec` or
  `blackhole`. Existing requests become `flowspec`, which every earlier
  request was; replay rewrites no mitigation row.
- Migration 017 adds the nullable `events.top_src_ports_json` column. Replay
  leaves every existing event's value `NULL` and rewrites no other row.
- Migration 018 replaces the `events` constraint
  `UNIQUE(source, external_event_id)` with a unique index over ban events
  only, so an unban can share its ban's external ID. Existing rows already
  satisfy the index, and replay rewrites no row. Earlier releases run with the
  index and do not restore the constraint.
- Earlier releases refuse a playbooks.yaml with a `udp_amplification`
  playbook or a multi-rule step, by design: a release that ignored the step
  would widen the rule. Before downgrading, remove such playbooks and withdraw
  every `udp_amplification` mitigation; earlier releases also refuse rows with
  that vector. The shipped `configs/playbooks.yaml` carries the new playbooks
  as commented examples only.
- Before downgrading to 0.20.0 or earlier, withdraw every rule with a
  source-port, fragment or packet-length match and drain its withdrawals.
  Those releases ignore the new keys and would withdraw with the wider rule,
  orphaning the real one on the speaker. See
  [amplification matches and downgrade](https://github.com/lance0/prefixd/blob/v0.21.0/docs/how-to/upgrading.md#amplification-matches-and-downgrade).
- Before downgrading to 0.20.0 or earlier, also withdraw every blackhole and
  every leased FlowSpec rule and drain their withdrawals. Those releases
  understand neither blackhole rows nor injection owners. See
  [downgrading to 0.20.0](https://github.com/lance0/prefixd/blob/v0.21.0/docs/how-to/upgrading.md#downgrading-to-0200).
- Before enabling blackholes, check the receiving routers' import policy. A
  `/32` or `/128` blackhole is RPKI-Invalid wherever it is validated with an
  origin AS, so a policy that drops RPKI-Invalid before it matches BLACKHOLE
  drops every blackhole silently. See
  [RPKI filters](https://github.com/lance0/prefixd/blob/v0.21.0/docs/reference/configuration.md#blackhole).
- A `PUT /v1/config/playbooks` body that does not decode now returns `400`
  with `{"errors": [reason]}` instead of an empty body.

### Known limitations

- A `201` means prefixd saved intent and the speaker accepted the local
  request. Blackhole export evidence `committed` means the peer's
  Adj-RIB-Out, not router receipt or enforcement, and FlowSpec rules have no
  export evidence. Router enforcement of a blackhole depends on the router's
  RTBH policy, which prefixd does not verify.
- TTL expiry needs the running controller. Unleased FlowSpec rules and
  blackholes stay announced if prefixd stops while the speaker stays up. The
  leased modes, which bound that to one lease, are opt-in and rustbgpd-only.
- Blackholes and injection leases need rustbgpd; GoBGP reports both as
  unsupported.
- The controller fence sees only controllers that share one database and
  needs a direct or session-mode connection. It does not stop other tools
  writing to the speaker.
- FRR 10.7.1 received the amplification rules but installed none of them as
  a filter, and accepts at most five values per FlowSpec component. Vendor
  forwarding qualification remains open.
- `guardrails.allow_src_prefix_match` and `guardrails.allow_tcp_flags_match`
  are reserved and have no effect.
- Unsupported unrelated local rules on a GoBGP speaker fail the complete
  observation and block reconciliation until an operator removes them. GoBGP
  process metadata is unsupported in health detail.
- Release binaries are Linux amd64 only.

### Security

- **rustls-webpki** — Updated 0.103.15 → 0.103.16, which rejects certificate
  paths through distrusted emSign intermediates (RUSTSEC-2026-0382).
- **webpki-roots**, **webpki-root-certs** — Updated 1.0.5 → 1.0.10, which drop
  the `emSign ECC Root CA - G3` root (RUSTSEC-2026-0381, RUSTSEC-2026-0383).

### Added

- Blackhole export evidence (rustbgpd): once per reconciliation pass, prefixd
  reads `ListPathExportDispositions` for each active enforced blackhole, to
  the last page, and joins it with `ListNeighbors`. Mitigation detail adds
  `export_evidence` (each Established peer's `committed`, `withheld` or
  `pending` disposition with `reason` and `explain_code`, plus configured
  peers that are not Established), and the dashboard shows it first on a
  blackhole's page. Health detail adds `speaker.capabilities.blackhole_export`
  and `speaker.blackhole_exports`, and reports `degraded` while an active
  blackhole is committed to no Established peer. Metrics add
  `prefixd_blackhole_export_peers{disposition}`,
  `prefixd_blackhole_unexported{reason}` and
  `prefixd_blackhole_export_read_errors`, and the shipped alerts add
  `PrefixdBlackholeNotExported`. A speaker export policy that denies the
  route shows as reason `export_policy`. `committed` means the peer's
  Adj-RIB-Out, not router receipt or enforcement. A failed or partial read is
  reported as unknown export, never as no peers. The reads mutate nothing,
  and FlowSpec rules have no export evidence. See
  [export evidence](https://github.com/lance0/prefixd/blob/v0.21.0/docs/reference/speaker-backends.md#export-evidence).
- Leased FlowSpec (ADR 027 amendment): with `bgp.rustbgpd.leased_flowspec`
  (off by default, rustbgpd 0.79.0 or later), new enforced FlowSpec rules use
  `AddLeasedFlowSpec` under the same injection owner, lease and renewal as
  leased blackholes, so rustbgpd removes them within one lease if prefixd
  stops. The owner is recorded per rule, deletes pass it, read-back matches
  it, and a failed leased add never falls back to `AddFlowSpec`. Existing
  unleased rules stay unleased. Startup refuses the setting without the
  speaker's lease, refuses turning it off while leased rules are outstanding,
  and refuses owned rules the database cannot explain. Unleased rules are
  stored and sent exactly as before. When the speaker refuses a new rule
  because another owner, or none, holds its match, the rule gets `409` and
  its row is withdrawn locally with the audit reason `untracked local route
  at admission`, as for blackholes; nothing is deleted.
- Leased blackholes (ADR 027): with `blackhole.leased`, enforced manual and
  detector blackholes use `AddLeasedPath` under the controller's injection
  owner and never fall back to `AddPath`. A renewal task sends `RenewLease`
  about every `lease_seconds / 3`. A refused renewal, a changed lease
  generation or an expired row triggers an immediate full leased re-add, and a
  restarted prefixd adopts the live lease through `ListInjectionLeases`.
  Deletes pass the recorded owner. A route held by another owner, or by none,
  returns `409` and the new row is withdrawn locally with the audit reason
  `untracked local route at admission`. Health detail adds `speaker.lease`,
  and metrics add `prefixd_injection_lease_renewals_total{result}` and
  `prefixd_injection_lease_state{state}`. Startup refuses routes under this
  controller's owner that the database neither desires nor is withdrawing.
  Renewal needs neither the database nor the controller fence, so a
  PostgreSQL outage does not drop leased blackholes; a dry-run controller
  never renews, so its health reports `not_renewing` and leased routes from
  an enforced run lapse within one lease. A refused withdrawal of a key
  another owner holds stays pending until an operator resolves it.
- `POST /v1/mitigations` accepts optional `src_ports`, `fragment` and
  `packet_length` for discard and police rules (ADR 028). They pass the same
  invariants, `max_ports`, `allow_fragment_match` and
  `allow_packet_length_match` guardrails and speaker capability check as
  playbook rules. Refusals return `422` with the reason, or `400` when the
  speaker cannot encode a component. Every mitigation response and WebSocket
  message now includes `src_ports` (`[]` when absent), `fragment` and
  `packet_length` (`null` when absent), in canonical form.
- The dashboard shows source ports, non-first fragments and packet length in
  the mitigation list, detail page and FlowSpec rule preview, lists the other
  rules one event produced, and shows an event's top source ports. A new Rule
  form creates a manual FlowSpec rule with these fields; its checks mirror the
  controller's and name the guardrail.
- The playbook editors support `udp_amplification` playbooks, `rules` steps
  and `blackhole` steps. The YAML view round-trips every field, including keys
  it does not know. The form shows `rules` read-only and keeps them unchanged.
  Both views show the controller's validation errors verbatim.
- `prefixdctl mitigations list` adds a `MATCH` column and `get` adds a
  `Match:` line with the protocol, source and destination ports, fragment and
  packet length. JSON output adds `protocol`, `dst_ports`, `src_ports`,
  `fragment` and `packet_length`.

- The rustbgpd adapter can inject, delete and read back unicast blackhole
  host routes (ADR 027), and health detail reports
  `speaker.capabilities.blackhole` and `blackhole_lease`. GoBGP reports the
  capability as unsupported. `blackhole_lease` is true only for rustbgpd 0.79.0
  or later with a leased mode configured, since prefixd probes the lease only
  then.
- An optional `blackhole` block in `prefixd.yaml` configures RTBH host routes
  (ADR 027): `enabled` (default `false`), `next_hop_ipv4`, `next_hop_ipv6`,
  `communities`, `large_communities`, `max_ttl_seconds` (default 3600),
  `max_active_per_pop` (default 10) and `max_active_global` (default 50).
  Every key is validated at load. Wrong-family or non-unicast next hops,
  malformed communities, `NO_EXPORT`, `NO_EXPORT_SUBCONFED`, `NO_ADVERTISE`
  and unknown keys are refused. Startup refuses `enabled: true` when the speaker backend lacks the
  blackhole capability (GoBGP) or the safelist is empty, in dry-run and
  enforced modes. Omitting the block keeps every existing configuration valid. Older binaries
  ignore the block.
- The rustbgpd and GoBGP adapters encode and strictly read back UDP source
  port, non-first fragment and packet-length FlowSpec matches in both
  families (ADR 028). Health detail reports
  `speaker.capabilities.flowspec_match` with `source_ports`, `fragment` and
  `packet_length`; all three are true for rustbgpd, GoBGP and the mock. The controller refuses a rule with a component the selected
  speaker cannot encode before persisting it or sending any RPC, in dry-run
  too.
- Blackhole lifecycle and reconciliation (ADR 027), used by the manual
  creation path below. Enforced admission freezes the
  next hop and communities into the row, returns `409` for a live owner, a
  pending withdrawal or an untracked local route at the prefix, persists, then
  adds the route. The safelist is rechecked before every add: a failed lookup
  sends nothing, and a victim safelisted since admission is withdrawn with the
  reason `safelisted after admission` and counted in
  `prefixd_mitigations_withdrawn_total{reason="safelisted"}`. Withdrawal,
  TTL expiry and repair use the frozen route; withdrawal intent records
  `rule_kind` `blackhole`. Reconciliation repairs missing blackholes in a
  stage separate from FlowSpec and reports, without touching, local routes it
  does not own in the new `prefixd_unknown_local_routes{kind}` gauge
  (`blackhole` and `flowspec`). Blackhole and FlowSpec pending withdrawals
  and read failures do not block each other.
- Admins can create manual blackholes (ADR 027) with `POST /v1/mitigations`
  and `"action": "blackhole"`, or from the dashboard's Blackhole dialog. The
  request needs the Admin role (Operator and Viewer sessions and every bearer
  token get `403`), a nonempty `reason`, and `confirm_victim_ip` exactly equal
  to `victim_ip` (`400` otherwise, with no row or audit entry). It takes no
  protocol, ports, rate or `expires_at_cap`. Manual blackholes are
  rustbgpd-only and, unless `blackhole.leased` is set, unleased: one stays on
  the speaker if prefixd stops. Router
  enforcement depends on the router's RTBH policy, which prefixd does not
  verify; FRR 10.7.1 is qualified below. Mitigation responses and WebSocket
  messages gain an optional `blackhole` object (`next_hop`, `communities`,
  `large_communities`), present only for blackholes. A manual blackhole
  broadcasts `mitigation_created`. The dashboard shows blackholes with a danger
  badge and their saved route, and asks Admins to type the victim IP twice.
  `prefixdctl mitigations list/get/withdraw` show and withdraw blackholes by
  ID; the CLI cannot create one. `action_type`-labelled metrics report
  `blackhole`, and refused manual blackholes add
  `prefixd_guardrail_rejections_total` reasons `BlackholeDisabled`,
  `BlackholeQuotaExceeded`, `BlackholeNotOwned`, `BlackholeSafelisted` and
  `InvalidBlackhole`.
- `just interop-frr-blackhole` qualifies manual blackholes at FRR 10.7.1
  through rustbgpd 0.78.0 over IPv4 and IPv6 unicast, with an import
  route-map that rewrites BLACKHOLE routes to a static discard next hop. The
  [dated receipt](https://github.com/lance0/prefixd/blob/v0.21.0/docs/reference/qualification/blackhole-frr-2026-10-19.md)
  shows receipt with the expected communities, discard installation in zebra
  and the container kernel, removal on withdrawal and TTL expiry, and return
  through prefixd repair after a speaker restart. It also records that a
  blackhole persists past its TTL while prefixd is stopped. The interop lab's
  rustbgpd peer now also negotiates unicast and sets `local_ipv6_nexthop`,
  which rustbgpd needs to send IPv6 routes over IPv4 transport.
- `just interop-frr-amplification` qualifies amplification rules at FRR
  10.7.1 through rustbgpd 0.78.0 and GoBGP 4.10.0, over IPv4 and IPv6
  FlowSpec. The
  [dated receipt](https://github.com/lance0/prefixd/blob/v0.21.0/docs/reference/qualification/amplification-frr-2026-10-19.md)
  shows FRR receiving source-port discard rules, with and without a
  packet-length range, and the IsF fragment police rule with exactly the
  expected components, then removal on detector unban and TTL expiry and
  return through prefixd repair after a speaker restart. FRR installed none of
  them as a filter. It also records that FRR accepts at most five values per
  component and resets the session on a rule with more, which the earlier
  default `guardrails.max_ports: 8` allowed. The default is now 5; see the
  upgrade notes.

- Fence duplicate controllers with a PostgreSQL session advisory lock (ADR
  027). Each controller derives an owner from its POP and registered speaker
  target and takes the lock on a dedicated connection before connecting to the
  speaker. Without it the controller stays in standby: no scheduler, expiry,
  reconciliation, announcement or withdrawal; `POST`, `PUT` and `DELETE`
  requests on authenticated API routes return `503`; `GET /v1/health` stays
  `ok`; `GET /v1/health/detail` reports `"status": "standby"`; and the new
  `prefixd_controller_fence_active` gauge is `0`. Standby retries every 5
  seconds. The holder checks its fence session every 2 seconds and, on a
  failed check, stops starting speaker mutations at once, enters standby and
  reacquires on a new connection. Rolling deploys wait in standby and take over
  when the old process exits.

- Add public `GET /v1/ready`: `200` with `{"status":"ready"}` while the
  controller holds its fence, otherwise `503` with `{"status":"standby"}`,
  or `{"status":"draining"}` from the moment a shutdown signal arrives. The
  fence stays held through the drain. Set the load balancer's readiness
  interval shorter than `shutdown.drain_timeout_seconds`.

- Fence the `--adopt-legacy-speaker` and `--retire-dry-run-intent` one-shot
  modes: each takes the controller's fence once, refuses while another process
  holds it, and releases it on exit.

- Detectors can trigger blackholes (ADR 027). A playbook step with
  `action: blackhole` (`ttl_seconds`, no `rate_bps`) creates or extends a
  blackhole through the manual path's admission, for events whose `source` is
  listed in the new `blackhole.detector_sources` (default `[]`). Other sources
  get `422` and count under `prefixd_guardrail_rejections_total` reason
  `BlackholeSourceNotAllowed`. A blackhole step carries no `rules`, a rule
  cannot use `action: blackhole`, and a blackhole step in a
  `udp_amplification` playbook is refused. A repeated ban extends the blackhole to at most
  `blackhole.max_ttl_seconds` from now, and the FastNetMon unban withdraws it.
  Startup, playbook reload and `PUT /v1/config/playbooks` refuse a blackhole
  step when `blackhole.enabled` is false or the step TTL exceeds the cap, and
  in enforced mode unless the speaker provides the rustbgpd injection lease or
  `detector_sources` is nonempty. Dry-run is not gated. Without the lease
  (`blackhole.leased`, below), enforced detector blackholes run unleased:
  startup logs a warning, health detail reports the new
  `speaker.detector_unleased` and the new `prefixd_blackhole_detector_unleased`
  gauge is `1`. If prefixd stays down while rustbgpd keeps running, these
  blackholes stay announced until prefixd returns or an operator withdraws
  them.
- `blackhole.leased` (default `false`) and `blackhole.lease_seconds`
  (default `60`, `5..=3600`) configure the injection lease described above.
  Startup refuses `leased: true` while the speaker lacks the lease, and a
  route recorded under a lease owner is never added through the unleased
  `AddPath`.
- Blackhole reconciliation, at startup and on every pass, deletes a local
  route that exactly matches the frozen route of a terminal, enforced-origin
  blackhole of this POP with no live row or pending withdrawal, and audits it
  with the reason `orphaned after controller downtime`. Every other unknown
  route is still only reported. Overdue blackholes keep expiring through the
  normal withdrawal path.
- `grafana/prometheus-alerts.yml`, loaded by the Compose Prometheus, adds
  `PrefixdDown`, `PrefixdNotReady` and `PrefixdBlackholesWhileDegraded`, with
  promtool unit tests in `grafana/prometheus-alerts.test.yml`.
  `PrefixdBlackholesWhileDegraded` carries the recovery steps: restart
  prefixd, or withdraw on the speaker and then in prefixd.

- `scripts/prefixd-fastnetmon.sh` retries a ban `POST /v1/events` with the same
  event ID on a connection error or `503`, up to `BAN_POST_ATTEMPTS` (default 3)
  attempts `BAN_POST_DELAY_SECONDS` (default 1) apart. It never retries a `4xx`.

- The `udp_amplification` vector, the `top_src_ports` event field and
  multi-rule playbook steps (ADR 028). `POST /v1/events` accepts
  `top_src_ports` (at most 64, otherwise `400`), stored as `top_src_ports_json`.
  In a `udp_amplification` playbook a step may carry `rules`, each with its own
  `match` (`src_ports`, `fragment`, `packet_length`) and action; every rule
  becomes its own mitigation for UDP to the victim, admitted on its own.
  `src_ports: from_event` matches the event's ports that are in the new
  `amplification.reflector_ports` library (20 cited ports by default,
  including 53, whose collateral the configuration reference documents),
  sorted and split into rules of at most `guardrails.max_ports` ports, so a
  repeated port set extends the same rules. With no library port, or no
  `udp_amplification` playbook, the event is handled exactly as `udp_flood`.
  Startup, reload and playbook edits refuse rules that need
  `allow_fragment_match` or `allow_packet_length_match` while it is false,
  static source-port lists over `max_ports`, and components the speaker cannot
  encode, in both modes. The `amplification` section (also
  `min_src_port_share`, default 0.2) is exposed by `GET /v1/config/settings`.
- Detector adapters report UDP reflection (ADR 028). `POST
  /v1/signals/fastnetmon` reads the optional `packet_dump_detailed` sample:
  for a UDP-dominant attack, reflector-library ports whose share of sampled UDP
  packets meets `amplification.min_src_port_share` make the event
  `udp_amplification` with those ports in `top_src_ports`.
  `scripts/prefixd-fastnetmon.sh` does the same from the Community
  `Attack traffic dump` lines, with the new `PREFIXD_SRC_PORT_MIN_SHARE`
  (default 0.2) and at most 64 ports; prefixd intersects them with the
  library. Alertmanager reads an optional `top_src_ports` annotation of
  comma-separated ports, and a malformed one fails that alert. Generic
  webhook adapters gain `fields.top_src_ports`, where a value that is not an
  array of ports fails that event. Annotations and fields are read on bans
  only. Without a sample, a qualifying port or a UDP-dominant attack, events
  are classified as before, and TCP and ICMP attacks are never
  `udp_amplification`. The generic webhook guide's example no longer maps to
  the nonexistent vectors `dns_amp` and `ntp_amp`.
- Event responses add `mitigation_ids`, every mitigation the request created,
  extended or withdrew, and `rules`, each evaluated rule's outcome (`created`,
  `extended` or `rejected` with a `reason`). `mitigation_id` stays the first of
  them. A ban returns `202` when any rule was created or extended, otherwise
  the first rule's error as before. Batch results add `mitigation_ids` when
  nonempty.

### Changed

- Reject the configuration keys removed in 0.20.0 (`escalation`,
  `http.auth.ldap`, `http.auth.radius`, `timers.correlation_window_seconds`,
  `observability.audit_log_path`, `observability.metrics_listen` and
  `shutdown.preserve_announcements`) instead of ignoring them with a warning.
  Startup and reload fail with an error that names each key present, for
  example ``remove `escalation`: configuration keys removed in 0.20.0 are no
  longer accepted``, without its value. Startup log lines with
  `rejected_in: "0.21.0"` no longer appear. Rust library users:
  `Settings::load_with_deprecations`, `ConfigDeprecation`,
  `DEPRECATED_CONFIG_REJECTED_IN` and `AppConfig::deprecations` are removed;
  use `Settings::load`.

- Require `bgp.backend` whenever `bgp.gobgp_grpc` is set. A configuration with
  `bgp.gobgp_grpc` and neither `bgp.backend` nor `bgp.mode` now fails to load
  with `bgp.backend is required when bgp.gobgp_grpc is set; add bgp.backend:
  gobgp to keep the GoBGP speaker`, instead of resolving to GoBGP with a
  warning. An empty or absent `bgp.gobgp_grpc` still resolves to rustbgpd.

- Qualify rustbgpd 0.79.0: Compose and the interop lab pin it, and it is now
  the minimum and the only version CI tests. Every controller field prefixd
  reads or writes is unchanged in 0.79.0.

- rustbgpd 0.79.0 changes for operators: it validates an injected route
  against RPKI when it is added, but prefixd's blackholes carry no AS_PATH,
  so rustbgpd rates them NotFound and its own Invalid export filters pass
  them. A router that validates them rates them Invalid with the speaker's AS
  as origin; see the
  [RPKI blackhole receipt](https://github.com/lance0/prefixd/blob/v0.21.0/docs/reference/qualification/blackhole-rpki-frr-2026-10-20.md).
  Its Prometheus series rename the `afi_safi`
  and `scope` labels to `family` (plus `stage` on max-prefix series) with no
  overlap, so update your own rustbgpd dashboards and alerts with the
  upgrade. A rustbgpd config with an `[event_history]` section no longer
  loads.

- The rustbgpd controller stubs are now generated from the unmodified
  `rustbgpd.proto` asset of the rustbgpd v0.79.0 release, pinned by its
  published sha256, instead of an unversioned copy. `just proto`, part of
  `just gate` and CI lint, checks the file offline.

- Blackholes adopt rustbgpd 0.79.0's unicast injection contract. `DeletePath`
  sets `allow_missing`, so `NOT_PRESENT` completes a withdrawal that a retry,
  a controller restart or a speaker restart already overtook, with its
  original actor, reason and operation ID; `NOT_FOUND` from the speaker is now
  an error instead of absence. Each accepted `AddPath` or `AddLeasedPath`
  logs the speaker's outcome (`created`, `replaced`, `unchanged`, or `unknown`
  when none is reported) and, unless it is `unchanged`, writes an `announce`
  audit entry with it, so a leased re-add of routes the speaker still holds,
  as after a controller restart or on each retry of a partial re-add, adds no
  audit entries. A `replaced` outcome on an unleased admission is logged as an
  error. `0.0.0.0` and `::`, which rustbgpd now reads as next-hop self, stay
  refused as blackhole next hops.

- `POST /v1/safelist` now withdraws every live blackhole on this POP whose
  victim falls inside the new entry, under the lifecycle mutex, with the
  audited system reason `safelisted after admission`. Dry-run blackholes are
  retired locally without a speaker call, and foreign-POP rows are untouched.
  The `201` response gains a JSON body listing `withdrawn_mitigation_ids`,
  plus `withdrawal_error` when the covered blackholes could not be found or
  withdrawn; the entry is stored either way. Each reconciliation pass also
  withdraws present, owned, live blackholes that the safelist now covers, so
  entries seeded from configuration or written to the database converge. A
  failed safelist lookup withdraws nothing. FlowSpec rules are unchanged.

- A detector unban by `event_id` withdraws every live mitigation the original
  ban created, not one of them. Bans before multi-rule steps created one, so
  their unbans behave as before.

- Guardrails enforce the ADR 028 match settings before a rule is saved, in
  dry-run and enforced modes. `guardrails.allow_fragment_match` and
  `guardrails.allow_packet_length_match` now admit or refuse rules with a
  fragment or packet-length match, `max_ports` caps the source-port list as
  well as the destination-port list, and rules with these components must meet
  the ADR 028 rule invariants. Refusals return `422` with the new
  `prefixd_guardrail_rejections_total` reasons `FragmentMatchNotAllowed`,
  `PacketLengthMatchNotAllowed`, `InvalidMatch` and `TooManySourcePorts`.
  `guardrails.allow_src_prefix_match` and `guardrails.allow_tcp_flags_match`
  are reserved: setting either to `true` logs a startup warning and has no
  effect. Rules without these components and shipped configurations behave
  as before.

- Releases publish themselves. Once `ci.yml` passes on the `main` commit that
  sets a new Cargo.toml version with a dated CHANGELOG section, the release
  workflow tags that commit `vX.Y.Z` and publishes the GitHub Release, which
  is no longer a draft. The body is the CHANGELOG section, the artifacts and
  a compare link to the previous release. `just release-prepare X.Y.Z`
  prepares the release PR. A manually pushed tag still releases, and a
  dispatch is still a dry run.

### Fixed

- The dashboard labels an unavailable realtime feed as **Polling**, explains
  the same-origin WebSocket proxy requirement and the limits of HTTP fallback,
  and keeps the update mode visible on small screens. Next.js development,
  production and standalone servers retain polling without claiming that live
  event toasts work. Stalled handshakes time out, retries retire stale sockets,
  and paginated signal groups now refresh every five seconds like other live
  lists. The supplied nginx deployment continues to provide the live feed.
- `scripts/prefixd-fastnetmon.sh` now takes the vector from FastNetMon's own
  `Attack protocol:` line (the protocol with the most packets) before looking
  for tokens. `udp` gives `udp_flood`, then the amplification refinement;
  `icmp` gives `icmp_flood`; `tcp` keeps the SYN and ACK checks, and is
  `unknown` without either. Before, a nonzero SYN counter or a TCP ACK sample
  in the dump sent a UDP flood as `syn_flood` or `ack_flood`, so the
  mitigation was a TCP rule that missed the attack. Without a usable
  protocol line, the script infers the vector from tokens as before.
- A detector unban is now stored in event history as its own `unban` event,
  with the ban's source and external event ID. Before, every unban from any
  source logged `failed to insert unban event` and was dropped, although the
  withdrawal succeeded. A repeated identical ban is still rejected with
  `409 DuplicateEvent`.

### Documentation

- The FastNetMon guide drops `notify_script_pass_details`, which FastNetMon
  Community does not have: `notify_script_path` is its only notify-script
  setting, and the script must exist when FastNetMon starts.
- ADR 027 (blackhole mitigations and the controller fence) and ADR 028
  (amplification matches) record the design behind this release. ADR 029
  proposes provider-scoped upstream blackholing; nothing implements it yet.

## [0.20.0] - 2026-10-19

### Upgrade notes

- Upgrading from v0.19.1 is one maintenance step: back up PostgreSQL, keep
  `pop`, `mode` and the GoBGP endpoint unchanged, run
  `prefixd --adopt-legacy-speaker` once, then start normally. Migrations
  013–015 apply on first start. Follow
  [v0.19.1 → 0.20.0](https://github.com/lance0/prefixd/blob/v0.20.0/docs/how-to/upgrading.md#v0191--0200),
  which includes a route that keeps the v0.19.1 Compose layout and pins the
  0.20.0 images.
- An unchanged v0.19.1 `prefixd.yaml` loads and stays on GoBGP. Its removed
  keys are ignored with one warning each; 0.21.0 rejects them, so delete them
  during the upgrade. See Removed below.
- Switching a POP from `mode: dry-run` to `enforced` now needs
  `prefixd --retire-dry-run-intent` first while unexpired dry-run mitigations
  remain. Enforced startup refuses to run until they are retired.
- Review Breaking below before upgrading: API and detector clients see
  new `202`, `400`, `409` and `422` responses, saved pagination cursors stop
  working, and Compose commands need a speaker profile.
- Source builds need Rust 1.89 or later.

### Known limitations

- A `201` means prefixd saved intent and the speaker accepted the local
  request. It doesn't prove export or that a router installed the rule. GoBGP
  read-back is its accepted local RIB after import policy, not retained intent,
  and peer health alone doesn't prove a mitigation is installed.
- TTL expiry needs the running controller. If prefixd stops while the speaker
  stays up, rules stay announced.
- Run one controller per POP and speaker target. The lifecycle lock doesn't
  fence controllers in other processes.
- Unsupported unrelated local rules on a GoBGP speaker fail the complete
  observation and block reconciliation until an operator removes them.
- GoBGP process metadata is unsupported in health detail.
- Vendor forwarding qualification and a desired/acknowledged announcement
  ledger remain open; write-only speaker backends, ExaBGP, an HTTP shim, exec
  transport and runtime plugins aren't supported.
- Downgrading to v0.19.1 removes dry-run origin protection and ignores pending
  withdrawal cleanup. Retire dry-run intent and drain cleanup first.
- Release binaries are Linux amd64 only.

### Breaking

- Make rustbgpd the default speaker. `bgp.backend` selects `rustbgpd` or
  `gobgp`; `bgp.mode: sidecar` remains a GoBGP spelling. When `bgp.backend` is
  unset, a configuration with only `bgp.gobgp_grpc` resolves to GoBGP and
  warns, one with both `bgp.gobgp_grpc` and `bgp.rustbgpd` fails to load until
  `bgp.backend` is set, and one without `bgp.gobgp_grpc` resolves to rustbgpd.
  Shipped configurations set `bgp.backend` explicitly. 0.21.0 will require
  `bgp.backend` whenever `bgp.gobgp_grpc` is set.

- Bind each POP to an immutable, credential-free speaker target before
  connecting. Migration 014 adds the targets and retains target IDs on
  withdrawal requests; lifecycle guards reject missing or mismatched ownership,
  and startup rejects a target that differs from the bound one. A database with
  v0.19.1 speaker history needs the one-shot `prefixd --adopt-legacy-speaker`,
  which binds the configured target, audits the adoption and exits without
  connecting to the speaker. Credential rotation preserves the binding;
  changing speakers needs the drained target transfer in the upgrade guide.

- Refuse enforced startup while the POP has unexpired dry-run mitigations, and
  return `409` without storing the event when a detector event would extend
  one in enforced mode. Retire them with `prefixd --retire-dry-run-intent`.
  See Security below.

- Reject ban events from `mode: corroborating` sources on `/v1/events/batch`
  and the Alertmanager, FastNetMon and generic webhook adapters, as `/v1/events`
  already did. See Security below.

- Return accepted intent with a request-local
  `announcement_outcome: "unconfirmed"` and mitigation ID after speaker errors,
  including batch and signal wrappers. Manual creation uses HTTP `202` for this
  case; ordinary success and dry-run keep `201`. The dashboard warns that
  announcement is unconfirmed and opens the saved intent.

- Enforce the documented `quotas.max_new_per_minute` limit, which was parsed
  but never applied. Admission now rejects a new mitigation with `422` when the
  POP already has that many mitigations created in the trailing 60 seconds,
  checked in the same serialised transaction as the active quotas, so
  controllers sharing the database cannot both take the last slot. A rejected
  request saves nothing, announces nothing and uses no quota slot, and
  increments `prefixd_guardrail_rejections_total{reason="NewMitigationRateExceeded"}`.
  Dry-run creations count; TTL extensions by repeat events do not. `0` admits no
  new mitigations, as for the active quotas. The shipped configs set 30, so a
  burst above 30 new mitigations a minute at one POP is now rejected; raise the
  limit before upgrading if you rely on larger bursts.

- Reject duplicate map keys in YAML configuration, which the previous parser
  could silently replace with the later value. Unknown keys in `observability`
  and `shutdown` other than the removed keys listed below now fail loading.

- Return structured `400` errors instead of silently dropping or ignoring
  input: malformed or empty date filters on event, audit, mitigation and
  signal-group listings; invalid mitigation and signal-group status tokens;
  empty or NUL POP filters; and malformed, oversized, wrong-endpoint or
  superseded pagination cursors.

- Reject `http.auth.mode: mtls` at startup without native TLS and nonempty
  server certificate, key and client-CA paths. See Security below.

- Replace the Compose layout. `docker-compose.yml` now has `rustbgpd` and
  `gobgp` profiles in one controller image, named volumes seeded from image
  defaults, and prebuilt `main` images, in place of `build: .` and the
  `./configs` bind mount. Every Compose command selects a profile. The
  controller runs as UID 999, and Prometheus and Grafana publish on host
  loopback only.

- Require Rust 1.89 or later to build.

- Rust library users: `RustBgpdConfig` literals need the new optional identity
  fields or `..Default::default()`. Removed library items are listed under
  Removed.

### Removed

- Remove the ineffective configuration keys `escalation`, `http.auth.ldap`,
  `http.auth.radius`, `timers.correlation_window_seconds`,
  `observability.audit_log_path`, `observability.metrics_listen` and
  `shutdown.preserve_announcements`. 0.20.0 still loads them, ignores them and
  logs one warning per key with `rejected_in: "0.21.0"`; 0.21.0 rejects them.
  Settings JSON drops `escalation`, `timers.correlation_window_seconds` and
  `shutdown.preserve_announcements`, and the shutdown log drops its
  preserve-announcements attribute. Playbooks select their first step,
  credentials authentication uses PostgreSQL operators, the correlation engine
  uses `correlation.window_seconds`, metrics stay on the private API listener
  and shutdown still leaves speaker rules in place.

- Remove timestamp-only pagination cursors. Mitigation listings use versioned
  opaque cursors ordered by creation time and mitigation ID; event, audit and
  signal-group listings use endpoint-specific `e1`, `a1` and `s1` cursors with
  timestamp/UUID continuation, so timestamp ties no longer omit rows. Cursors
  saved from v0.19.1 return `400`; restart from the first page. Filters and
  response fields are unchanged. Undecodable stored rows fail the whole page,
  including lookahead, rather than silently truncating results or
  manufacturing audit actors or group dimensions; signal-group detail,
  open/expired reads and existing-group insert results use the same fallible
  conversion.

- Hide the escalated mitigation state and the `mitigation.escalated` alert
  event; no code path produces either. The dashboard drops the Escalated status
  filter, command-palette shortcut and alert/notification options, and the
  references stop listing them. Stored `escalated` rows, the `status=escalated`
  API filter and saved alert filters or notification mutes that name
  `mitigation.escalated` still parse. Dashboard toasts for TTL extensions
  (`mitigation_updated`) now follow the `mitigation.created` mute instead of the
  hidden escalated one.

- Retire dashboard mock mode, unused legacy toast and CSS files, unused UI
  scaffolding with its 23 exclusive direct dependencies, the stale npm lock and
  the obsolete `next lint` command. Real API behavior and Sonner notifications
  are unchanged.

- Remove from the Rust library: `RepositoryTrait::find_active_by_victim` and
  its PostgreSQL and mock implementations; `Settings.escalation`,
  `AuthConfig.ldap` and `AuthConfig.radius`; the types `EscalationConfig`,
  `EscalationEvaluator`, `EscalationDecision`, `LdapConfig` and `RadiusConfig`;
  `Playbooks::get_escalation_step`; and the unused policy correlation
  prototype. Historical escalated state and the playbook step schema are
  retained.

### Security

- Keep dry-run mitigations local after a switch to `mode: enforced`. Before
  this fix, the first enforced reconciliation after a restart announced every
  unexpired dry-run mitigation. Migration 015 records each mitigation's
  admitting mode. Reconciliation never announces a dry-run mitigation, and its
  withdrawal or TTL expiry never deletes speaker state. In enforced mode, a
  detector event no longer extends one; it returns `409` without storing the
  event. Enforced startup now refuses to run while the POP has unexpired dry-run
  mitigations. The new one-shot `prefixd --retire-dry-run-intent` withdraws
  them locally, writes an audit entry for each and exits without contacting the
  speaker. On first start, live rows from before the migration take the
  configured mode, with one system audit entry, so upgrade without changing
  `mode`. Downgrading removes this protection; retire dry-run intent first.

- Reject ban events from `mode: corroborating` sources on `/v1/events/batch`
  and the Alertmanager, FastNetMon and generic webhook adapters, as single
  `/v1/events` already did, so such a source can no longer create a mitigation
  alone. Batch rejects only the offending item; adapter unban and resolved
  alerts still reach withdrawal.

- Reject `http.auth.mode: mtls` without native TLS and nonempty server
  certificate, key and client-CA paths before database, speaker or listener
  startup. Programmatic application-state construction enforces the same
  validation. Configure all three TLS paths, or use bearer/credentials
  authentication when a proxy forwards plaintext to prefixd; forwarded identity
  headers do not authenticate mTLS clients.

- Reject local and documentation IPv6 literals in alert destination URL edits,
  including IPv4-mapped forms of blocked IPv4 addresses, and reject absolute
  `localhost.` names and their subdomains. Rejected saves preserve
  the running configuration and saved secrets; DNS and redirect targets are not
  checked by this literal-address validation.

- Return controlled database decode errors for PostgreSQL timestamps outside
  Chrono's supported finite range, including infinity, instead of unwinding
  application-owned reads. Preserve ordinary timestamp precision and nullability.

- Reject non-finite or out-of-range signal confidence before primary event or
  corroborator ingestion changes state. Preserve optional confidence, inclusive
  zero/one boundaries and corrected retries with the same external event ID.

- Preserve exact policing rates through both speaker encoders, including 1–7 bps
  instead of turning them into discard. Reject missing, zero or inexact police
  rates and rates on discard before saving or extending intent, and when loading
  or editing playbooks. Keep historical malformed actions withdrawable by their
  exact local match.

- Hide interactive operator-password entry in `prefixdctl` and restore terminal
  echo after input. Fail explicitly when a controlling terminal is unavailable.

- Check backend dependency licenses, sources and advisories with cargo-deny in
  the existing security job. Reject unapproved licenses, sources and wildcard
  requirements while retaining duplicate warnings and the separate full-lock
  audit's explicit RSA exception.

- Refresh the audit baseline: `rustls` 0.23.46, `quinn-proto` 0.11.18, `h2`
  0.4.19 and non-yanked `chacha20` 0.10.2 address current lockfile findings.
  Patch both `rand` branches to 0.8.6/0.9.3 and remove the now-obsolete
  RUSTSEC-2026-0097 exception. Replace unmaintained `rustls-pemfile` with
  `rustls-pki-types` for certificate, CA and private-key loading, removing its
  exception while preserving mandatory mTLS client verification. The
  maintained YAML parser (see Changed) removes the former YAML
  maintenance warning. The only remaining vulnerability exception is `rsa`
  (RUSTSEC-2023-0071), present through sqlx's optional, uncompiled MySQL driver
  with no patched release.

- Raise dashboard dependencies to Next.js 16.4.2 and Undici 8.12.2, and patch
  affected frontend transitive dependencies including sharp, source-map-js,
  js-yaml, Vitest and nanoid. `bun audit` reports no vulnerabilities.

### Added

- Include the rustbgpd speaker adapter in normal builds through the default
  `bgp-rustbgpd` feature, with authenticated gRPC, local-rule read-back and
  IPv4/IPv6 discard and policing support. Connect through an owner-only Unix
  socket or verified native client-certificate mTLS; loopback bearer and
  verified HTTPS configurations remain supported. Unix reconnects validate
  ownership and permissions, and certificate and token rotation keep the same
  speaker target identity. Reject non-root HTTP endpoint paths, because gRPC
  does not use those prefixes to distinguish speaker targets. Bound initial
  connections and TLS handshakes to ten seconds.

- Add `rustbgpd` and `gobgp` Compose profiles in one controller image, with
  private owner-authenticated speaker management and persistent writable
  configuration seeding that preserves operator edits. The quickstart leads
  with the prebuilt `main` controller and dashboard images and keeps a local
  source-build option. Docker copy-up no longer resets private empty-volume
  ownership or modes, and unused GoBGP profiling and metrics HTTP listeners are
  disabled.

- Add `origin_mode` (`dry-run`, `enforced` or `null` when unknown) to
  mitigation API responses and WebSocket mitigation messages. The dashboard
  marks dry-run-origin mitigations with a neutral "Simulation" tag on the
  Overview, list and detail pages; the detail page shows "Origin unknown" for
  rows that predate origin tracking.

- Audit mitigation creation. Each admitted mitigation writes one `create`
  audit entry in the same transaction as its row, from manual creation, single
  and batch events and the Alertmanager, FastNetMon and generic webhook
  adapters. The entry records the operator, or the detector source and event
  ID, plus the POP, scope, action and parameters, TTL, origin mode and the
  mitigation ID as `target_id`. TTL extensions by repeat events and rejected
  admissions write no entry. The audit log page and its action filter show the
  new action.

- Show authenticated rustbgpd daemon version, process uptime, readiness and
  observation time in health detail, CLI status and the existing speaker strip.
  Keep controller metadata separate and failed, stale or unsupported observations
  explicit; GoBGP process metadata remains unsupported.

- Add an optional `expires_at_cap` to manual mitigation creation for maintenance
  recreation without extending the original deadline. Existing TTL guardrails
  apply to remaining lifetime. Expired intent is not announced after a database
  wait, including reconciliation's final pending-cleanup check.

- Split required speaker writes from optional rule and peer observation while
  retaining the selected-speaker facade. Health reports backend and
  availability; CLI and dashboard distinguish unsupported, failed and empty
  peer reads. All existing adapters retain both observations. Write-only
  reconciliation skips repairs while preserving desired counts, TTL expiry and
  pending cleanup; production write-only backends remain gated on a durable
  announcement ledger.

- Add reconciliation repair outcome counters and operator recovery and alert
  guidance.

- Add `prefixd --version`. `/openapi.json` now reports the package version as
  `info.version` instead of a fixed `1.0.0`.

- Publish releases through a tag-triggered workflow: version-tagged controller
  and dashboard images, a Linux amd64 tarball with `prefixd` and `prefixdctl`,
  a CycloneDX SBOM, `SHA256SUMS` and image digests in a draft GitHub Release,
  followed by an install-contract check of the published assets. `ci.yml` no
  longer runs on version tags; it keeps publishing `main`, `latest` and
  commit images.

- Qualify the speakers in CI with isolated, pinned fixtures: shared
  readable-speaker lifecycle checks across Mock, rustbgpd and GoBGP;
  digest-pinned rustbgpd 0.76.0 and 0.77.0 coverage for local lifecycle, TTL
  withdrawal and recovery through the same client after a speaker restart;
  GoBGP API, peer and restart qualification; and a rustbgpd↔GoBGP FlowSpec peer
  test for exact dual-family receipt, withdrawal and re-announcement and
  retained nonselected local intent. Backend fixture logs are retained.

- Add an FRR FlowSpec interop workflow and `just interop-frr`. Each leg drives
  prefixd's HTTP API with rustbgpd 0.78.0 or GoBGP 4.10.0 peered to FRR 10.7.1
  in containerlab. It asserts the exact rules in FRR's received IPv4 and IPv6
  FlowSpec tables through discard, police, detector, withdrawal, TTL expiry
  and speaker-restart steps, and uploads a dated receipt. This is control-plane
  evidence only. An SR Linux 25.10.1 probe found no FlowSpec support there.

### Changed

- Qualify rustbgpd 0.78.0: Compose and the interop lab pin it; CI tests 0.76.0
  (minimum), 0.77.0 and 0.78.0.

- rustbgpd 0.78.0 changes for operators: `bgp_outbound_route_drops_total` now
  counts FlowSpec writer-channel deferrals, a new
  `bgp_outbound_commit_refusals_total` metric exists, the
  `BgpOutboundRouteDrops` alert drops from critical to warning, and rustls
  0.23.46 security fixes cover its gRPC TLS listener.

- Put active mitigation intent, signal evidence, expiry and honest router-observation
  limits first in the operator workspace. Refresh the light/dark theme, Geist
  typography and navigation; preserve user zoom and remove decorative pulses,
  hardcoded quota caps and sampled action totals presented as global counts.

- Give dashboard status its own colour scale, separate from the interaction accent:
  active mitigations and healthy services are green, pending and degraded states
  amber, and escalated or failed states red. Keep one dashboard shell mounted
  across navigation, tighten card spacing, lift dialogs and menus above page
  surfaces in dark mode, and match the browser theme colour to each theme.
  Bandwidth labels drop trailing zeros, such as "5 Mbps".

- Adopt the prefixd brand palette: neutral grey surfaces and text with the
  brand green as the single accent for actions, focus and links, replacing the
  teal accent. Success states share the green hue; each theme keeps 4.5:1 text
  contrast for status colours and primary buttons.

- Remove the Severity column from the mitigations list; it was derived from
  status and action and repeated them. Every dashboard page now has one titled
  header, shared tables, status pills and empty, loading and error states, with
  sentence-case labels, UTC timestamps and monospace only for identifiers. On
  narrow screens, mitigation and event rows stack so target, action, expiry and
  Withdraw stay visible. The audit log search placeholder is now "Search target
  or details…".

- Chart the overview activity in UTC hours to match the top-bar clock, with UTC
  tooltips, 12px ticks and an inset last tick; the chart now stays inside its
  column. Mitigation, corroborator-cache and signal-group expiry show the
  absolute UTC deadline beside the countdown. Correlation source weights use a
  neutral ramp with a matching legend. Configuration editors, Administration and
  notification preferences use the shared empty, loading and error states, and
  each failed read offers Retry. The Configuration, Administration and
  Correlation tabs are kept in `?tab=`, so links and refresh reopen the same tab.

- Replace unmaintained backend YAML parsing with `serde-saphyr` 2.0.0. Keep
  strict booleans, unexpanded merge keys and snippet-free parse errors;
  duplicate map keys are now rejected (see Breaking).

- Refresh the dashboard toolchain to Bun 1.4.3, native Node.js 26.12.0 tests,
  React 19.3.1 and current Radix and test dependencies, with frozen Bun lock
  installs in CI and containers. Enforce TypeScript errors in production
  dashboard builds and add a standalone type check. Update the playbook YAML
  editor to js-yaml 5 with bundled TypeScript declarations while preserving
  YAML merge keys.

- Enforce the vendored anti-slop Oxlint rules on the dashboard: `bun run lint`
  now runs in `just frontend`, and so in `just gate` and the CI Frontend job.
  Dashboard tests drive components through a scripted controller behind the
  real fetch path instead of module mocks. The playbook YAML editor now reports
  an unknown step action as a parse error.

- `prefixd_reconciliation_active_count` now carries the controller's
  configured POP as its `pop` label instead of a hard-coded `pop="local"`.
  Update any queries that select `pop="local"`.

- Development and CI: add a sequential `just gate` verification bar and focused
  recipes, with optional non-mutating commit and push hooks; check Rust 1.89
  and locked Linux builds for production binaries with rustbgpd, all
  targets/features and no default features; forbid unsafe code in the library,
  both binaries and the integration-test crate, and require explained lint
  exemptions; isolate integration-test HMAC secrets in bounded child processes;
  run pull-request CI for stacked topic branches; build both Docker images on
  pull requests without publishing; tolerate Docker cache export failures; and
  refresh compatible Rust patches (futures 0.3.33, prost 0.14.4, serde_json
  1.0.151, async-trait 0.1.92, base64 0.23.1 with only its standard-library
  feature).

### Fixed

- Admit new mitigations atomically against shared PostgreSQL customer, POP and
  global quotas. Competing controllers cannot consume the same last slot; quota
  rejection or a bounded database admission failure sends no announcement from that
  request. The 5-second admission deadline covers only the work before COMMIT,
  so a slow COMMIT can no longer return `500` for a mitigation it stored.

- Persist new detector and manual mitigation intent before speaker announcement,
  preventing a failed insert or interrupted request from leaving an unowned rule.
  Retain committed intent after speaker errors so readable reconciliation and
  TTL/withdrawal cleanup can recover it.

- Persist withdrawal intent before speaker RPCs (migration 013) so ambiguous
  replies and database failures cannot restore a requested deletion. Retry
  across controller restarts, preserve the original actor/reason in an atomic
  audit transaction, and reject foreign-POP, shared-owner and stale-operation
  deletions. New mutations conflicting with pending cleanup return `409`. Drain
  cleanup before changing speaker targets or downgrading to a binary that
  ignores the queue.

- Keep expired mitigations eligible for withdrawal retry when the speaker call
  fails. Successful expiry state and notifications now require a confirmed
  withdrawal; other expired mitigations are still processed during a failure.

- Detector unban and bulk withdrawal now report speaker failures and preserve
  active state instead of reporting successful removal. Operators can retry.

- Preserve enforced-mode withdrawal requests across dry-run restarts. Reject
  canonical duplicate creation before RPC, extend a single canonical detector
  owner, and let expired legacy duplicate owners complete TTL cleanup once no
  live owner remains.

- Repair discard/policing action drift as well as missing FlowSpec matches on
  exclusively administered speaker targets. Reject ambiguous owners and invalid
  observed inventories, preserve unknown rules, and recheck lifecycle state before
  each upsert. Converged polls do not repeat announcements; this adds no fence
  against another controller writing the same local match.

- Recover every eligible desired rule when creation timestamps tie. Reconciliation
  reads a strict complete owner inventory scoped to the controller's POP; pending
  creation rows remain excluded from repairs and active-status gauges.

- Isolate expiry inventory to the controller's POP before decoding and fail on
  corrupt owned rows instead of silently skipping them. Durable withdrawal
  retries and independent reconciliation stages continue after enumeration fails.

- Failed announcement repairs now make reconciliation fail while other repairs
  continue. Continue independent reconciliation housekeeping and peer
  observations after mutation failures, and release the lifecycle lock between
  scheduler rules. Startup performs one immediate pass, then waits for the
  interval.

- Require complete dual-family GoBGP local read-back. Received paths are excluded;
  malformed or unsupported local rules and stream failures fail observation.
  Bound full inventory and peer streams to 30 seconds, and reject lossy action
  decoding instead of inventing discard or truncating policing rates.

- Bound complete GoBGP and rustbgpd mutation responses, including stalled bodies
  and trailers, to 30 seconds per attempt with at most three attempts.

- Select the Rustls crypto provider before TLS startup.

- Canonicalize prefix spelling when computing FlowSpec rule identity so
  equivalent IPv6 addresses do not trigger repeated reconciliation injections.

- Keep pending or failed-expiry rows in status-active mitigation gauges. Use
  rustbgpd peer addresses for unique session names and skip unnecessary locked
  database reads for already-observed announcement candidates.

- Grafana reconciliation runs and configuration reloads now group and label
  the actual `status` series.

- Preserve host scope for automatic IPv6 mitigations with canonical `/128`
  destinations, including when prefix guardrails are relaxed. Use ICMPv6 protocol
  58 in IPv6 event metadata and policy intent; IPv4 retains `/32` and ICMP protocol
  1, with TCP/UDP behavior unchanged.

- Accept explicit `icmpv6` in manual mitigation requests as IPv6 protocol 58.
  Keep `icmp` as IPv4 protocol 1 and reject cross-family ICMP choices before
  saving intent or calling the speaker.

- Reject disjoint detector/service destination-port selections before they become
  protocol-wide FlowSpec rules or extend an existing wildcard owner. Intentional
  unconstrained port matches remain supported.

- Apply concrete POP filters before mitigation pagination and match identifiers
  exactly, preserving omitted/`all` global listings.

- Fail IP history and incident reports when a selected mitigation cannot be decoded,
  instead of returning successful partial history. Preserve existing IP filters
  and SQL limits.

- Count successful entries in bulk acknowledgement responses so duplicate IDs
  agree with the ordered per-entry results while each stored row is updated once.

- Saturate large timeseries day/hour conversions before applying the existing
  range maximum and bucket minimum, preserving invalid-input defaults.

- Report string-length validation limits in bytes, matching the existing UTF-8
  byte checks, including playbook names and alert destinations in both
  dashboard editors; document reason limits without changing accepted input
  lengths.

- Preserve exact untransformed webhook `bps` and `pps` integers and reject
  nonfinite or out-of-range floating-point results instead of rounding or
  saturating them. Fractional rates still truncate toward zero; floating-point
  endpoints are rejected because JSON parsing can lose the original range.

- Avoid overflow when classifying FastNetMon SYN percentages from large valid
  integer counters, preserving the existing integer threshold and protocol rules.

- **FastNetMon SYN floods labelled `udp_flood`.** Vector detection matched the
  first protocol word anywhere in the attack details, so an idle line such as
  `outgoing udp traffic: 0 mbps` won over `syn_flood`. Zero-metric lines,
  including `0 packets per second`, are ignored; TCP flag vectors are matched
  before `udp`; and protocol token boundaries keep `ack` out of `packets` and
  `Attack_type`.

- Reject non-finite correlation confidence thresholds and source/default weights
  on YAML loading and API edits, including numeric overflow.
  Preserve the active correlation configuration after a rejected reload or edit.

- Load saved standalone `correlation.yaml` at startup so correlation editor
  changes survive restart. Reject invalid or unreadable files instead of silently
  reverting to inline settings.

- Keep disabled authentication consistently anonymous: reject named login with
  HTTP 403, ignore retained operator sessions before request tracing, and hide
  named dashboard controls. Logout still deletes retained sessions. Wait for a
  known authentication mode before presenting the login form.

- Fix `prefixdctl operators list` against the shipped operator schema while
  preserving its JSON fields, table output and exclusion of password hashes.

- **Safelist removal from the dashboard returned 404.** The Next.js API proxy
  joins percent-decoded route segments, so `DELETE /v1/safelist/8.9.8.9%2F32`
  reached the backend as `/v1/safelist/8.9.8.9/32` and missed the
  single-segment route. The proxy now re-encodes each segment, and the route
  accepts a literal slash form (`{*prefix}`) for proxies that decode `%2F`.

- **Dashboard had no sign-out (and no role-based permissions).**
  `/v1/auth/login` and `/v1/auth/me` return a flat operator (`operator_id`), but
  the client read `data.operator`, leaving `operator` as `undefined`. The user
  menu (and therefore sign-out) never rendered, and role checks denied admin
  actions to authenticated admins. Auth responses are now mapped to the client
  `Operator` shape and `isAuthenticated` is a strict boolean.

- **Copy buttons failed silently on plain-HTTP deployments.**
  `navigator.clipboard` only exists in secure contexts, so the incident report,
  FlowSpec rule, and webhook endpoint copy actions threw and reported nothing
  when the dashboard was served over HTTP. The copy helper now falls back to a
  hidden textarea, checks `clipboard-write` permission, and surfaces a "Copy
  failed — clipboard unavailable" toast instead of claiming success. Chrome
  ignores clipboard writes entirely for plain-HTTP origins (other than
  `localhost`), so production dashboards need HTTPS for clipboard actions —
  documented in `docs/how-to/deployment.md`.

- Stop the Playbooks form showing "Unsaved changes" on load. The form dropped
  each playbook's `correlation` field, so it never matched the loaded playbooks,
  and saving from either playbook editor erased per-playbook correlation
  overrides. Both editors now keep them, and Correlation shows each override.

- Show a failed request as a retryable error, not as "not found" or as default
  values, on the mitigation and signal-group detail pages and in notification
  preferences, where saving the defaults would have overwritten stored settings.

- Show a healthy controller as healthy on the Administration page. The daemon
  status pill treated the reported `healthy` value as an error and `degraded` as
  normal.

- Display confidence fractions consistently as percentages across event, mitigation
  and correlation views. Preserve zero, distinguish missing and invalid values, and
  avoid implying that confidence confirms mitigation or router installation.

- Keep withdrawal confirmations open during requests and failures, preserve
  failed bulk selections and reasons for retry, and report local completion
  without claiming downstream router convergence.

- Restore dashboard live cache refresh and notification muting by matching the
  server's WebSocket event names. Label ordinary updates and feed resynchronization
  accurately.

- Restore immediate dashboard retries after failed GET requests while continuing
  to share requests that are still pending, and stop handled failed GET requests
  from also producing unhandled browser rejections during cache cleanup.

- The command palette finds mitigations and events by ID, and rows that load
  while a search is already typed are no longer hidden.

### Documentation

- Add the [v0.19.1 → 0.20.0 upgrade guide](https://github.com/lance0/prefixd/blob/v0.20.0/docs/how-to/upgrading.md#v0191--0200)
  and a [release checklist](https://github.com/lance0/prefixd/blob/v0.20.0/docs/project/release-checklist.md).

- Publish the [speaker profile qualification record](https://github.com/lance0/prefixd/blob/v0.20.0/docs/reference/qualification/speaker-profiles-2026-10-18.md)
  for both Compose profiles, and refresh the operator guides and example
  dashboard image against it.

- Rebuild the README around reader paths, the rustbgpd profile and the
  guardrails that run before any speaker call. Move setup next steps into the
  quickstart, add cookbook recipes for manual mitigation and dry-run rollout,
  and route the documentation index by task.

- Organize guides, references, explanations and historical evidence with a
  documentation index and local-stack tutorial; retain ADR identifiers.

- Replace the historical roadmap checklist with current remaining work and
  reconcile speaker/framework decisions with shipped defaults, transports and
  durable intent. Remove the unusable duplicate PostgreSQL example; use the
  maintained rustbgpd or GoBGP configuration instead.

- Record the rustbgpd-first, pluggable-speaker rollout while retaining GoBGP.
  Correct the controller-crash claim: a separate BGP daemon can keep advertising
  while prefixd is down; TTL enforcement requires running reconciliation.

- Refresh the security support policy and the authentication and audit
  guidance. Correct the documented history-pruning transaction to retire
  completed withdrawals safely and retain pending cleanup, recent history and
  referenced detector/correlation events; audit records are preserved and
  vacuum runs separately.

- The local development guide notes that the dashboard dev server can't serve
  the live feed; use the nginx origin to test it.

- `prefixdctl mitigations list` help and the CLI reference now say it lists
  every status, newest first, unless `--status` is given. The dry-run cookbook
  covers both no-mitigation cases: an event for an address no customer owns
  returns `202` `accepted_no_mitigation`, and an owned, safelisted address
  returns `422`.

## [0.19.1] - 2026-08-06

### Changed
- **Next.js upgraded 16.1.7 → 16.3.0.** Fixes Docker build failure with Turbopack catch-all route page data collection.
- **Bun Docker image upgraded 1.3.10 → 1.3.14.** Resolves Turbopack runtime module loading issue in Docker builds.

### Fixed
- **Docker dashboard build.** Frontend Dockerfile now uses Bun 1.3.14 (compatible with Next.js 16.3 Turbopack). The `force-dynamic` export added to the catch-all API proxy route prevents build-time page data collection errors.
- **Docker Compose port conflict.** Nginx port mapped to 8088 to avoid conflict with host nginx on port 80.

### Security

- **Rate limiting middleware activated.** The `RateLimiter` implementation (previously dead code) is now wired into the router via `common_layers`. All API endpoints are rate-limited using a global token bucket (configurable via `http.rate_limit.events_per_second` and `burst`, always-on with defaults).
- **Login timing attack mitigated.** `AuthBackend::authenticate()` now runs a dummy Argon2 password verification when the operator is not found, eliminating the timing side-channel that enabled username enumeration.
- **Operator ID IDOR fixed.** Five mutation handlers (`create_mitigation`, `withdraw_mitigation`, `bulk_withdraw`, `bulk_acknowledge`, `add_safelist`) now derive `operator_id` from the authenticated session (`operator.username`) instead of trusting the client-supplied request body field. The `operator_id` field remains in request structs with `#[serde(default)]` for backward compatibility but is ignored.
- **Safelist operations require Admin role.** `add_safelist` and `remove_safelist` now use `require_role(Admin)` instead of `require_auth()`. Viewers can no longer disable DDoS protection for arbitrary IPs.
- **`reload_config` requires Admin role.** Any authenticated user could previously trigger a config reload from disk.
- **`list_audit` requires Operator role.** Audit logs are no longer accessible to Viewer-role users.
- **`change_password` verifies current password for self-change.** Admin resets of other users' passwords skip the check, preserving the admin password-reset flow. Frontend updated to send `current_password` for self-change.
- **CORS invalid-origin handling.** Invalid `cors_origin` config no longer panics; instead disables CORS with an error log (previously panicked via `.expect()`, then regressed to a wildcard+credentials panic, now graceful).
- **Generic alerting URL redacted.** `DestinationConfig::Generic` redacted view now masks the webhook URL (same as Slack/Discord/Teams).
- **Correlation HMAC `secret_env` redacted.** The env var name is no longer exposed in the redacted correlation config API response.
- **Dead auth middleware removed.** `auth_middleware`, `hybrid_auth_middleware`, and `validate_bearer_token` (never wired into the router) have been removed. All auth flows through `require_auth()` / `require_role()`.

### Fixed

- **`doFetch()` empty-body crash.** The frontend API client unconditionally called `res.json()` on all responses, causing `SyntaxError` on 201/204 empty-body responses from safelist, password, and notification mutations. Now uses `res.text()` + conditional `JSON.parse`.
- **TOCTOU race in `handle_ban`.** `find_active_by_scope` + `insert_mitigation` were non-atomic; concurrent ban events for the same victim created duplicate FlowSpec announcements. Added `mitigation_lock: Mutex<()>` to serialize the find+insert critical section. Lock is dropped before the BGP announce call to avoid blocking.
- **Safelist check fail-open.** `is_safelisted()` used `.unwrap_or(false)`, allowing mitigations for safelisted IPs on DB errors. Now fails closed via `.map_err(AppError)?`.
- **WebSocket permanent death after 10 reconnects.** Added `visibilitychange` listener that resets the reconnect counter and reconnects when the tab becomes visible.
- **Auth-expired redirect.** 401 events now call `router.push('/login')` instead of only clearing the operator, preventing RequireAuth from hanging on a spinner.
- **SWR thundering herd on ResyncRequired.** `mutate(() => true)` scoped to volatile keys (mitigations, events, stats, dashboard, signal-groups) and now handles both string and array SWR keys.
- **Bulk withdraw error display.** Dialog stays open on partial failure so the error message remains visible.
- **IPv6 `/32` prefix in `create_mitigation`.** Now uses `/128` for IPv6 victims (was hardcoded `/32`).
- **Silent error swallowing.** Unban event insertion and signal group resolution now log warnings on DB errors instead of silently discarding them.
- **Guardrails warning log level.** Unenforced `allow_*` flag warning changed from `warn!` to `debug!` to prevent log spam under attack load.
- **Rate limiter division by zero.** `events_per_second=0` no longer panics (guarded with `.max(1)`).

### Changed

- **Dependency bumps.** `rustls 0.23.37→0.23.40`, `regex 1.12.2→1.12.3`, `tower-http 0.6.8→0.6.10`, `tokio 1.52.1→1.52.3`, `reqwest 0.13.2→0.13.3`, `actions/checkout 6→7`, `actions/cache 5→6`, `vite 7→8.2.0`, `@vitejs/plugin-react 5→6`, `typescript 5→7.0.2`, `jsdom 28→29`, `lucide-react 0.575→1.28`.

### Added

- **22 integration tests** for previously untested API endpoints: operators CRUD (6), safelist CRUD (5), manual mitigate (5), audit log (2), stats (1), auth (2), single withdraw (2), event edge cases (3). Plus 1 admin-reset-without-password test. Total: 427 tests (250 unit + 161 integration + 16 postgres; 17 ignored requiring GoBGP/Docker).
- **Documentation.** Added API docs for `GET/PUT /v1/config/correlation`. Updated AGENTS.md endpoint list (7 missing endpoints added) and ADR count (19→22). Documented `max_escalated_duration_seconds`, guardrails `allow_*` flags, and rate limiting middleware behavior.
- **OpenAPI spec.** Registered 9 missing handlers (change_password, login, logout, get_me, create_operator, delete_operator, list_operators, add_safelist, remove_safelist) in the OpenAPI `paths()` array.

### Documentation

- Annotated 4 phantom config fields as unimplemented (`range_end`, `match.source`, `match.protocol`, `default_playbook`).
- Fixed reload response example (missing "correlation").
- Fixed playbook example vector (`dns_amplification` → `udp_flood`).
- Added `transforms` field to correlation config redacted output.
- Updated `change_password` API docs with `current_password` field and admin-reset behavior.

## [0.18.1] - 2026-05-11

### Added

- **Generic webhook adapter transforms.** Per-field transforms applied after JSONPath extraction in the generic webhook adapter (ADR 020). Three variants cover the common shapes:
  - `unit_conversion` — multiply an extracted numeric value (`bps`, `pps`, `confidence`) by a constant. Useful for `Mbps→bps`, `kpps→pps`, percentage → ratio.
  - `regex_extract` — pull a capture group out of an extracted `vector` string. Lets operators map free-form alert descriptions ("Detected: udp_flood at 250Gbps") onto prefixd vector names without writing a shim.
  - `computed` — replace a numeric field's value with `scale * Π(extract(path_i))`. Lets operators derive fields not directly present in the payload (e.g. `bps = packets × avg_size × 8`).
  - All transforms are validated at config load (regex compiles, multipliers are finite, transform shape matches field type) so misconfigurations fail fast on `POST /v1/config/reload` rather than silently producing zero events.
  - 17 new tests (14 unit + 3 end-to-end integration) covering each variant, compile-time validation, type-mismatch rejection, missing-value passthrough, and interaction with the existing `confidence_scale` clamp pipeline.

## [0.18.0] - 2026-05-11

### Added

- **Confidence decay for signal groups (ADR 022).** Exponential time decay applied to per-event confidence contributions when computing `derived_confidence`. Each event's effective weight is multiplied by `0.5 ^ (age_seconds / half_life_seconds)`, so older corroborating evidence smoothly loses influence without ever being discarded. Default is disabled (`confidence_decay_half_life_seconds: 0`); zero behavior change for existing deployments.
  - **Global config:** `correlation.confidence_decay_half_life_seconds: u32` (default 0). Validated to `0 ≤ H ≤ 10 × window_seconds`.
  - **Per-playbook override:** `correlation_override.confidence_decay_half_life_seconds: Option<u32>`. `Some(0)` explicitly disables decay for the playbook; `None` falls through to global.
  - **Reconcile loop step.** New `refresh_decayed_confidence` step iterates every open signal group each tick (default 30 s) and recomputes `derived_confidence` from current events with decay applied. No-op when decay is disabled.
  - **One-shot `corroboration_met`.** When `derived_confidence` falls below the threshold due to decay, `corroboration_met` is now sticky (`met_now || was_met`) — once a group has authorized mitigation, decay never revokes that authorization for the group's lifetime.
  - **Metric:** `prefixd_signal_group_decay_refreshes_total` counter ticks once per `refresh_decayed_confidence` invocation. Alert on "decay loop not running" by watching for the counter going flat.
  - **UI:** Group detail page surfaces "decayed, half-life Ns" next to `derived_confidence` when decay is active for the group's effective playbook.
  - 17 new tests (7 engine unit + 7 config unit + 3 integration) covering decay math, override resolution, validation, disabled paths, and one-shot stickiness.

## [0.17.1] - 2026-05-11

### Changed

- **Dependency bump bundle.** Bumps `hmac 0.12 → 0.13`, `sha2 0.10 → 0.11`, `clap 4.6.0 → 4.6.1`, `rand 0.10.0 → 0.10.1`. The `hmac`/`sha2` bumps are coupled (hmac 0.13 pulls digest 0.11, locking it to sha2 0.11) and required importing `hmac::KeyInit` explicitly in `src/correlation/webhook.rs` and `src/alerting/generic.rs` — `new_from_slice` moved off the `Mac` trait in 0.13. No runtime behavior change. Closes #106, #118, #119, #120.

### Deferred

- **`password-hash 0.5 → 0.6` (#116).** Not bumped. `argon2 0.6` is still RC (latest stable: 0.6.0-rc.8) and `argon2 0.5` (current stable) still depends on `password-hash 0.5`, so bumping `password-hash` alone would create a dual-version transitive with no security gain. Will revisit when argon2 0.6 stabilizes.

## [0.17.0] - 2026-04-29

### Added

- **Corroborating signals v2 (PR B)** — Follow-up to ADR 021's initial ship that addresses the four review-deferred items as a coordinated set:
  - **Playbook-aware late finalization.** Migration `012_signal_groups_playbook.sql` adds nullable `signal_groups.playbook_name`, populated by the daemon on the next primary event for each group via `COALESCE`. The corroborator-side aggregate recompute now re-resolves the playbook by name from live state and is allowed to flip `corroboration_met=true` using the override min_sources/threshold. Conservative fallback is preserved: a NULL or stale `playbook_name` still keeps the v0.16.0 no-flip behavior (the next primary event picks up the flag).
  - **Per-source attribution on `prefixd_corroborator_expired_total`.** The counter regains its `{source}` label set, with `delete_expired_corroborating_signals` collecting attribution in the same `DELETE … RETURNING` query that performs the delete. **Operator note:** this is a label change. PromQL queries written against the v0.16.0 unlabelled counter must add a `sum()` to recover the previous shape.
  - **New gauge `prefixd_corroborator_cache_size{source}`** updated by the reconcile loop after each sweep. Operators can alert on caches growing without bound (e.g. a source posting heavily while no matching primary event ever lands). Stale labels are explicitly zeroed when a source's cache drains between ticks.
  - **Cached-corroborators admin endpoint and dashboard panel.** `GET /v1/signals/corroborator/cache` (admin-only) returns `{ now, total, by_source[], signals[] }` filtered to unattached + unexpired rows, with optional `?source=` and `?limit=` (clamped to 1..1000). New "Cache" tab on the Correlation page renders per-source counts plus a dense table of cached signals with relative ingested/expires timestamps and dimension chips. Backed by a new `useCachedCorroborators` SWR hook (30s refresh).
  - **`CorroboratorResponse.cached` removed** in favor of the existing `status ∈ {attached, cached}` discriminator. The boolean was always `true` and added no information; status fully describes the outcome. Coordinated minor breaking change — bump to v0.17.0 — since the endpoint is new in this release line.

## [0.16.0] - 2026-04-19

### Added

- **Corroborating signals (ADR 021)** — New class of correlation signals that strengthen open signal groups without ever triggering mitigations on their own. Targets coarse telemetry (router CPU, interface utilization, per-customer NetFlow, PoP-level metrics) that shouldn't name a victim IP but is valuable alongside a real detector.
  - Configure via `mode: corroborating` + `match_dimensions: [pop, customer_id, service_id, interface]` on any entry in `correlation.yaml`'s `sources` map. Declared dimensions are **authoritative**: a source declared for `[pop]` can never attach via an undeclared `customer_id`/`service_id`/`interface`, even if those values happen to match an open group. Validator rejects misconfiguration on both `PUT /v1/config/correlation` and on YAML load — the daemon refuses to boot with invalid correlation config.
  - New endpoint `POST /v1/signals/corroborator` accepts dimension-tagged signals (no `victim_ip`). Matches open signal groups using OR-semantics **across declared dimensions only**, with an optional `vector` narrower. Unmatched signals cache for up to `window_seconds` and drain when a matching primary event arrives.
  - Engine invariant enforced in two places: (a) `check_corroboration_with_primary` requires at least one primary event before `corroboration_met` can flip true, and (b) the corroborator-side aggregate recompute refuses to promote `corroboration_met` from false→true on its own — only the primary-ingest path (which has playbook-override context) can do that.
  - `POST /v1/events` rejects corroborating-only sources at handler entry, before any ban/unban branching and before any DB writes. Nothing persists from a rejected event.
  - New `interface` field on inventory `Asset` entries feeds into `IpContext.interface`, so interface-only corroborators (a common gNMI / SNMP shape) now have a real matchable dimension.
  - Reconciliation loop sweeps expired corroborators. Three new Prometheus metrics: `prefixd_corroborator_ingested_total{source}`, `_attached_total{source}`, `_expired_total` (unlabelled — per-source attribution deferred to PR B; see ROADMAP). `_expired_total` counts only *unattached* cache misses — signals that attached and then had their cache row GC'd no longer inflate the counter. Migrations 009, 010, and 011 (the last backfills `primary_dimensions` for pre-upgrade open signal groups from their mitigations so corroborators can attach to in-flight incidents immediately after upgrade).
  - New endpoint `GET /v1/signals/corroborator/activity?minutes=N` returns per-source `(last_seen, count)` aggregated across the live cache *and* attached `signal_group_events` rows. The frontend merges this into the Signal Sources tab so `mode: corroborating` sources no longer render as "never seen" simply because they don't post to `/v1/events`.
  - Dashboard: per-source mode + dimension picker in the Correlation Config tab (switching back to `primary` auto-clears declared dimensions); corroborating badge on signal group detail's contributing-events list; null-safe `ingested_at` rendering for corroborator rows.
  - New CLI: `prefixdctl send-corroborator --source router-cpu --pop iad1 ...`.
  - See [ADR 021](docs/adr/021-corroborating-signals.md) for rationale; migrations 009 + 010 for schema; [docs/how-to/detectors/corroborating-signals.md](docs/how-to/detectors/corroborating-signals.md) for operator quickstart.

## [0.15.0] - 2026-04-18

### Added

- **Generic webhook adapter** — Integrate any detector or telemetry source that can POST JSON without writing Rust. Configure a named adapter in `correlation.yaml` with JSONPath field mappings, HMAC/bearer/none auth, optional batching via `root_path`, vector normalization, and confidence scaling. Events flow through the standard correlation and policy pipeline. New endpoint: `POST /v1/signals/webhook/{name}`. See [ADR 020](docs/adr/020-generic-webhook-adapter.md) for design rationale, [docs/how-to/detectors/generic-webhook.md](docs/how-to/detectors/generic-webhook.md) for an end-to-end walkthrough, and `docs/reference/configuration.md` / `docs/reference/api.md` for schema reference.
- **Webhook adapter config validation** — `CorrelationConfig::validate()` now rejects `confidence_scale <= 0` or non-finite, empty `auth.secret_env` / `auth.header`, and non-`sha256` HMAC algorithms. Misconfiguration surfaces as a 400 on PUT/reload instead of runtime 500s.
- **Frontend CRUD editor** for webhook adapters on the Correlation Config tab (all three auth modes, JSONPath field mapping, vector normalization, HMAC secret env-var reference, endpoint copy button).

### Fixed

- **Rust 1.95 CI compatibility** — Addressed new clippy lints (`collapsible_match`, `cloned_ref_to_slice_refs`, `field_reassign_with_default`) and match-exhaustiveness in `gobgp.rs` guard patterns.
- **Webhook `action` validation** — Invalid `action` values (e.g. `"resolved"`, typos) now produce a per-event mapping error instead of silently defaulting to `"ban"`. Missing/null still defaults to `"ban"`.

### Changed

- **Security advisory bumps** — `rustls-webpki` 0.103.10 → 0.103.12 (RUSTSEC-2026-0098/0099). `RUSTSEC-2026-0097` (`rand`) added to `cargo-audit` ignore list pending upstream fix.
- **New dependencies** — `serde_json_path 0.7` (RFC 9535 JSONPath), `subtle 2` (constant-time compare for HMAC).

## [0.14.1] - 2026-04-03

### Fixed

- **Prometheus metrics wired up** — All event, mitigation, announcement, reconciliation, guardrail, and BGP session metrics were defined but never incremented. Now properly instrumented across all handler and reconciliation paths. (contributed by @bswinnerton)
- **ANNOUNCEMENTS_TOTAL label simplified** — Dropped unused `peer` label (handlers don't have peer context); ANNOUNCEMENTS_LATENCY changed from per-peer HistogramVec to a global Histogram
- **MITIGATIONS_ACTIVE gauge accuracy** — Reconciliation loop now resets and recomputes the active mitigations gauge with correct `action_type` and `pop` labels each tick
- **BGP_SESSION_UP gauge** — Now updated each reconciliation tick from actual peer session state

### Changed

- Bump uuid 1.21.0 → 1.22.0
- Bump rustls 0.23.36 → 0.23.37
- Bump ipnet 2.11.0 → 2.12.0
- Bump @radix-ui/react-popover 1.1.4 → 1.1.15
- Bump recharts 3.7.0 → 3.8.0
- Bump picomatch 4.0.0 → 4.0.4

### Security

- **aws-lc-sys** — Updated 0.36.0 → 0.39.1 fixing CRL scope check logic error (RUSTSEC-2026-0048, high), PKCS7 signature validation bypass (RUSTSEC-2026-0047, high), PKCS7 cert chain bypass (RUSTSEC-2026-0046, high), AES-CCM timing side-channel (RUSTSEC-2026-0045, medium), X.509 name constraints bypass (RUSTSEC-2026-0044)
- **rustls-webpki** — Updated 0.103.9 → 0.103.10 fixing CRL Distribution Point matching logic (RUSTSEC-2026-0049)
- **picomatch** — Updated to 4.0.4 fixing ReDoS via extglob quantifiers (GHSA-c2c7-rcm5-vvqj, high) and method injection in POSIX character classes (GHSA-3v7f-55p6-f55p, moderate)

## [0.14.0] - 2026-03-20

### Added

- **Multi-signal correlation engine** — Time-windowed grouping of related attack events by (victim_ip, vector) from multiple detection sources. Configurable source weights, corroboration thresholds, and per-playbook overrides. When `correlation.enabled` is true, events are grouped into signal groups and mitigation only triggers when corroboration requirements are met (configurable `min_sources` and `confidence_threshold`). Single-source behavior is preserved with `min_sources=1` (backward compatible). See [ADR 018](docs/adr/018-multi-signal-correlation-engine.md).
- **Signal groups API** — `GET /v1/signal-groups` (list with cursor pagination, status/vector/date filters) and `GET /v1/signal-groups/{id}` (detail with contributing events, source weights, and confidence). Both endpoints require authentication.
- **Correlation context on mitigations** — `GET /v1/mitigations` and `GET /v1/mitigations/{id}` responses include a `correlation` field for correlated mitigations, containing signal_group_id, derived_confidence, source_count, corroboration_met, contributing_sources, and a human-readable explanation.
- **Correlation engine metrics** — `prefixd_signal_groups_total`, `prefixd_signal_group_sources`, `prefixd_correlation_confidence`, `prefixd_corroboration_met_total`, `prefixd_corroboration_timeout_total` Prometheus counters and histograms.
- **Signal group expiry** — Reconciliation loop expires open signal groups whose time window has elapsed, transitioning them to `expired` status.
- **Database migration 007** — `signal_groups` and `signal_group_events` tables, `mitigations.signal_group_id` nullable FK column with indexes.
- **Correlation configuration** — New `correlation` section in `prefixd.yaml` with `enabled`, `window_seconds`, `min_sources`, `confidence_threshold`, `sources` (per-source weight/type), and `default_weight`. Per-playbook `correlation` overrides in `playbooks.yaml`. Hot-reloadable via `POST /v1/config/reload`.
- **Alertmanager webhook adapter** — `POST /v1/signals/alertmanager` accepts Alertmanager v4 webhook payloads. Maps labels/annotations to attack event fields (vector, victim_ip, bps/pps, severity→confidence). Handles batched alerts with per-alert results, resolved alerts (→ withdraw), fingerprint dedup. Returns 400 for malformed payloads (Alertmanager won't retry 4xx). See [ADR 019](docs/adr/019-signal-adapter-architecture.md).
- **FastNetMon webhook adapter** — `POST /v1/signals/fastnetmon` accepts FastNetMon's native JSON notify payload. Classifies attack vector from traffic breakdown (UDP/SYN/ICMP/TCP), maps action type to confidence (ban=0.9, partial_block=0.7, alert=0.5, configurable), uses `attack_uuid` for dedup. Returns `EventResponse` shape for script compatibility.
- **Correlation config API** — `GET /v1/config/correlation` (secrets redacted) and `PUT /v1/config/correlation` (admin only, validates, writes YAML, hot-reloads). Correlation config reloaded alongside inventory/playbooks/alerting on `POST /v1/config/reload`.
- **Signal adapter E2E tests** — 3 end-to-end tests in `tests/integration_e2e.rs` verifying full-stack signal adapter flows through real Postgres and GoBGP: Alertmanager→signal group→mitigation, FastNetMon→signal group→mitigation, multi-source corroboration (FastNetMon + Alertmanager → same group → mitigation with FlowSpec in RIB). Marked `#[ignore]` by default (require Docker).

### Changed

- Backend unit tests increased from 126 to 179 (correlation engine, config parsing, corroboration, explainability, signal adapters)
- Integration tests increased from 44 to 99 (signal group CRUD, correlation flow, concurrent event handling, Alertmanager adapter, FastNetMon adapter, correlation config API)
- Postgres integration tests increased from 9 to 16 (signal group operations)
- Frontend tests increased from 34 to 67 (correlation dashboard, signal group detail, mitigation detail correlation)

## [0.13.0] - 2026-03-19

### Added

- **Event batching** — `POST /v1/events/batch` accepts up to 100 events in a single request. Sequential processing through the full pipeline (validation, guardrails, policy, announce) with partial success semantics. Returns per-event results with `202 Accepted` (all succeeded) or `207 Multi-Status` (mixed).
- **FlowSpec NLRI fuzz/property tests** — 8 proptest property-based tests for prefix parsing, NLRI roundtrip, and action roundtrip. Two cargo-fuzz targets (`fuzz_prefix_parse`, `fuzz_nlri_decode`) for offline fuzzing with libFuzzer.
- **Post-attack incident reports** — `GET /v1/reports/incident?mitigation_id=X` or `?ip=X` generates a markdown incident report with summary, timeline, events, mitigations, and audit trail. "Generate Report" buttons on mitigation detail and IP history pages with copy/download dialog.

### Fixed

- **WebSocket rejected all connections when auth_mode is none** — `ws_handler` checked for an authenticated session unconditionally, returning 401 for every connection in no-auth deployments. Dashboard showed "Disconnected" permanently.
- **Mitigation detail page showed "Not Found" on Next.js 16** — Dynamic route `params` became a Promise in Next.js 15+. Page was destructuring synchronously, getting `undefined` for the ID.
- **Dark mode outline button hover invisible** — Export CSV, Refresh, and other outline-variant buttons had nearly invisible hover states in dark mode (`bg-input/50` at ~11% opacity). Changed to `bg-accent/20` with accent-foreground text for visible teal-tinted hover.

## [0.12.0] - 2026-03-18

### Added

- **Cursor-based pagination** — All list endpoints (`/v1/mitigations`, `/v1/events`, `/v1/audit`) now use cursor-based pagination (`?cursor=<opaque>&limit=N`). Responses include `next_cursor` and `has_more` fields. **Breaking:** `offset` parameter removed (see ADR 016).
- **Date range filtering** — All list endpoints accept `?start=<ISO8601>&end=<ISO8601>` for time-bounded queries. Supports incident investigation workflows.
- **Bulk acknowledge** — `POST /v1/mitigations/acknowledge` marks mitigations as reviewed by an operator (sets `acknowledged_at`/`acknowledged_by`) without changing status. Filterable via `?acknowledged=true|false`. Migration 005 adds columns.
- **Per-destination event routing** — Each alerting destination can now specify its own `events` list to override the global event filter. Empty/absent inherits global. Backward-compatible (see ADR 017).
- **Notification preferences** — `GET/PUT /v1/preferences` stores per-operator toast notification settings (muted event types, quiet hours in UTC). Migration 006 adds `notification_preferences` table. Dashboard WebSocket toasts respect preferences; quiet hours suppress non-critical events only.
- **Notification preferences dialog** — User menu dropdown now includes "Notifications" item opening a preferences dialog with event toggles and quiet hours selectors.

## [0.11.0] - 2026-03-18

### Added

- **Bulk withdraw** — `POST /v1/mitigations/withdraw` accepts up to 100 mitigation IDs with partial success semantics. Frontend adds checkbox selection on active/escalated rows, select-all, selection toolbar, and confirmation dialog.
- **FlowSpec rule preview** — Mitigation detail page shows a router-style one-liner (`match destination ... protocol ... then ...`) above the structured grid. Copy Rule button for quick comparison with router CLI output.
- **CVE gate in CI** — Security audit (`cargo audit` + `bun audit`) now gates Docker publishing. CycloneDX SBOM generated on version tags.
- **Vendor capability matrix** — `docs/reference/vendors.md` with tested status for Juniper (verified), Arista (partially verified), Cisco IOS-XR, Nokia SR OS, and FRR. Reference import policies per vendor.

### Security

- **Next.js** — Updated to 16.1.7 (CSRF bypass, HTTP smuggling, disk cache DoS, postpone DoS)
- **undici** — Updated to 7.24.4 (WebSocket overflow, request smuggling, memory DoS, CRLF injection)
- **quinn-proto** — Updated to 0.11.14 (RUSTSEC-2026-0037, DoS in Quinn endpoints)
- **rollup** — Updated to 4.59.0 (GHSA-mw96-cpmx-2vgc, arbitrary file write)

### Fixed

- **Docs accuracy** — Fixed stale test counts, version strings, metrics port, SECURITY.md supported versions

## [0.10.1] - 2026-02-22

### Added

- **`victim_ip` filter on mitigations API** — `GET /v1/mitigations?victim_ip=X` filters by exact victim IP address. Supported in both single-POP and all-POPs queries. (#65)
- **FastNetMon integration guide** — New `docs/how-to/detectors/fastnetmon.md` with full setup, env vars, testing, and troubleshooting
- **Integration test** — `test_list_mitigations_filters_by_victim_ip` validates API filtering end-to-end

### Fixed

- **FastNetMon re-ban collision** — Deterministic `sha256(IP|direction)` event IDs caused permanent 409 duplicates after withdrawal. Script now uses UUID event IDs per ban occurrence, enabling re-ban and proper TTL extension. (#65)
- **FastNetMon unban flow** — Unban now queries active mitigations by `victim_ip` and withdraws directly, instead of relying on a shared event ID. Includes configurable retry window for ban/unban race timing. (#65)
- **FastNetMon withdraw missing `operator_id`** — Withdraw payload now includes `PREFIXD_OPERATOR` (default: `fastnetmon`) to satisfy API validation

## [0.10.0] - 2026-02-22

### Added

- **Playbook editor** — `PUT /v1/config/playbooks` endpoint (admin-only) with full validation, atomic YAML write with `.bak` backup, and hot-reload. Form-based editor and raw YAML editor on Config page frontend.
- **Interactive alerting config** — `PUT /v1/config/alerting` endpoint (admin-only) with validation, secret merge (`***` preserves existing secrets), atomic write to `alerting.yaml`, and hot-reload via `RwLock<Arc<AlertingService>>`. Frontend editor with type-specific forms for all 7 destination types, event filter checkboxes, save/discard controls.
- **Alerting config split** — Alerting configuration moved from `prefixd.yaml` to standalone `alerting.yaml` with backward-compatible fallback. Reloaded on `POST /v1/config/reload`.
- **Event cross-links** — Mitigation detail shows clickable triggering event and last event (TTL extend) links
- **GHCR Docker publishing** — CI publishes `prefixd` and `prefixd-dashboard` images to `ghcr.io` on push to main and version tags

### Security

- **SSRF protection** — Webhook URLs validated: HTTPS required, localhost and private/link-local IPs rejected
- **Secret merge ambiguity detection** — Errors on multiple same-type destinations instead of silent first-match
- **Atomic config writes** — Temp-file + `sync_all` + rename pattern for both playbooks and alerting; symlink targets rejected
- **Concurrent write serialization** — Both playbook and alerting PUT endpoints hold write locks across merge/validate/save/swap
- **reload_config() race fix** — Write locks held during load+swap to prevent stale overwrite from concurrent PUT
- **JSON parse rejection** — PUT endpoints return 400 on malformed JSON (not 500)
- **Event ID encoding** — All event ID query params in frontend links use `encodeURIComponent`
- **YAML boolean coercion fix** — Strict `=== true` check prevents `Boolean("false")` from being truthy
- **Stable React keys** — Playbook/step/destination editors use unique IDs instead of array indices

### Changed

- Backend unit tests: 93 → 116 (playbook validation, alerting validation, secret merge, SSRF, save/roundtrip, symlink rejection)
- Integration tests: 9 → 25 (playbook PUT, alerting PUT, SSRF rejection, hot-reload path, bearer auth)
- Frontend tests: 26 (unchanged)

## [0.9.1] - 2026-02-21

### Added

- **Webhook alerting backend** — 7 destination types: Slack (Block Kit), Discord (embeds), Microsoft Teams (Adaptive Card), Telegram (Bot API), PagerDuty (Events API v2 with auto-resolve on withdraw/expire), OpsGenie (Alert API v2), Generic webhook (HMAC-SHA256 signed). Fire-and-forget via tokio::spawn with 3 retries and exponential backoff. Configurable event type filtering. `prefixd_alerts_sent_total{destination,status}` Prometheus counter.
- **Alerting API endpoints** — `GET /v1/config/alerting` (secrets redacted) and `POST /v1/config/alerting/test` (sends test alert, returns per-destination pass/fail)
- **Chaos test suite** — `scripts/chaos-test.sh` with 17 resilience tests across 4 categories: Postgres chaos (kill during ingestion, restart recovery, state preservation), GoBGP chaos (kill during mitigations, reconciliation re-announce), prefixd chaos (restart, rapid restart, SIGKILL recovery), network chaos (nginx outage and recovery)
- **HTTP load test suite** — `scripts/load-test.sh` with 7 tests across 5 profiles (quick/default/sustained/burst/all), using `hey` for HTTP benchmarking. Baseline results: ~8,000 health req/s, ~4,700 ingestion req/s, P99 1.6ms
- **Benchmarks documentation rewrite** — `docs/perf/benchmarks.md` updated with fresh criterion micro-benchmark numbers, HTTP load test baselines, chaos test summary, bottleneck analysis, and instructions for running all three test suites

### Security

- **Login brute-force protection** — Per-username rate limiting (5 attempts per 60-second window) on `POST /v1/auth/login`, returns 429 when exceeded
- **Input validation sweep** — victim_ip validated as real IP address in `ingest_event` and `create_mitigation`; safelist prefix validated as CIDR/IP; string length limits on all user input fields (1024 general, 64 username, 256 password); username format validation (alphanumeric, dash, underscore); max password length to prevent argon2 DoS
- **Audit pagination bounded** — `list_audit` endpoint now applies `clamp_limit()` (was unbounded)
- **Request ID hardened** — `x-request-id` header capped at 128 characters with character validation, removed `.expect()` panics
- **CSV formula injection fix** — CSV export now prefixes cells starting with `=`, `+`, `-`, `@`, `\t`, `\r` with a single quote to prevent spreadsheet formula injection
- **Client token exposure removed** — Removed `NEXT_PUBLIC_PREFIXD_TOKEN` from frontend bundle (session cookies are sufficient for browser auth)
- **Login throttle race condition fixed** — Merged separate check/record into atomic `check_and_record_login_attempt` (single lock scope), added TTL pruning and 10K tracked-user cap to prevent unbounded memory growth
- **Generic webhook header redaction** — `GET /v1/config/alerting` now masks all custom header values with `***` (previously leaked raw values)
- **CIDR validation hardened** — Safelist prefix validation now uses `ipnet::IpNet` parser, rejecting invalid masks like `/999`
- **Alerting test endpoint admin-only** — `POST /v1/config/alerting/test` now requires admin role; frontend button gated behind permissions
- **CSV formula regex hardened** — Catches leading whitespace/newline before formula characters (`=`, `+`, `-`, `@`)
- **Alert queue bounded** — Semaphore caps in-flight alert tasks at 64; excess alerts logged and dropped

### Frontend

- **Alerting config UI** — New "Alerting" tab on Config page showing configured destinations (read-only, secrets redacted) with "Send Test Alert" button reporting per-destination pass/fail
- **Audit log detail expansion** — Click truncated details cells to expand full JSON inline; extracted AuditRow sub-component
- **Customer/POP filter on mitigations** — Dropdown filters using existing backend `?customer_id=` and `?pop=` query params
- **Timeseries range selector** — 1h/6h/24h/7d toggle buttons on activity chart with appropriate bucket sizes (5m/30m/1h/6h)
- **Active count badge on sidebar** — Live mitigation count badge on Mitigations nav item (collapsed and expanded modes)
- **Severity badges on mitigations** — Color-coded severity column (critical/high/medium/low) derived from status + action_type

### Changed

- Backend unit tests increased from 73 to 93 (alerting formatters, HMAC, CIDR validation, login throttle, header redaction)
- Frontend tests increased from 25 to 26 (added CSV injection regression test)
- OpenAPI spec now includes alerting endpoints
- Load/chaos test scripts support optional `PREFIXD_API_TOKEN` for authenticated environments

## [0.9.0] - 2026-02-20

### Added

- **Embedded time-series charts on overview** — 24h area chart showing mitigations and events per hour, PostgreSQL-backed with gap-filled buckets via `GET /v1/stats/timeseries`
- **IP history page** (`/ip-history?ip=X`) — Unified timeline of all events and mitigations for an IP, with customer/service context from inventory, via `GET /v1/ip/{ip}/history`
- **Clickable IPs everywhere** — All victim_ip cells in mitigations table, events table, active mitigations mini, mitigation detail, and event detail panel link to IP history
- **IP History in navigation** — Added to sidebar, command palette (`g h`), keyboard shortcuts
- **Database pool metrics** — `prefixd_db_pool_connections{state=active|idle|total}` gauge exposed to Prometheus on each `/metrics` scrape
- **Request correlation IDs** — Every request gets an `x-request-id` (UUID), preserved if client-provided, echoed in response, added to tracing span. nginx config forwards it.
- **HTTPS via nginx production example** — Full TLS termination config with HSTS, HTTP→HTTPS redirect, Let's Encrypt note
- **Reconciliation loop pagination** — Pages through all active mitigations instead of capping at 1000; adds `prefixd_reconciliation_active_count` gauge metric
- **Database migration tracking** — `schema_migrations` table records applied migrations with version, name, and timestamp; `prefixdctl migrations` command to check status
- **API versioning policy** — `docs/reference/api-versioning.md` documents backward compatibility guarantees, deprecation process, and `Sunset` header convention
- **Upgrade guide** — `docs/how-to/upgrading.md` covers Docker Compose and bare metal upgrade procedures, rollback guidance, and migration verification
- **IP validation on history endpoint** — Returns 400 on invalid IP input
- **4 new tests** — IP history rejects invalid IP, timeseries sub-hour bucket alignment, plus 2 timeseries/IP-history structure tests
- **CSV helper tests** (4 tests: headers/rows, comma escaping, quote escaping, null handling)

### Changed

- **Mitigate Now is now a modal dialog** - Opens over the mitigations list instead of navigating to a separate page; command palette and `n` shortcut open the modal directly
- **Removed `/mitigations/create` route** - Replaced by modal, no redirect needed
- **Upgraded recharts** 3.6.0 → 3.7.0
- **prefixdctl default endpoint** changed to `http://127.0.0.1` (nginx entrypoint, was `:8080`)
- **prefixdctl role validation** now includes `operator` role (was admin/viewer only)

### Fixed

- **Timeseries sub-hour bucketing** — `date_trunc('hour')` replaced with `date_bin()` for correct 5m/30m bucket alignment
- **Frontend TypeScript types** — chart.tsx recharts 3.7 tooltip/legend types, resizable.tsx API rename, badge component prop types widened to match backend values
- **CLI/docs drift** — Removed references to nonexistent `prefixdctl health` and `events` commands, fixed stale endpoint paths across all docs
- **CSV export crash on events page** - Was referencing `e.timestamp` which doesn't exist (correct field is `event_timestamp`); added null guard in CSV helper
- **Nested anchor in active-mitigations-mini** — Replaced with keyboard-accessible div+router.push wrapper
- **Activity chart loading states** — Merges buckets from both timeseries sources, shows loading/error/empty states

## [0.8.5] - 2026-02-19

### Added

- **Hook tests** - usePermissions (5 tests: auth disabled, admin, operator, viewer, deny-by-default) and useAuth (5 tests: provider guard, loading, login, logout, auth-expired event)
- **Activity feed clickable items** - Event entries link to `/events?id={id}`, mitigation-related audit entries link to `/mitigations/{id}`
- **Vector breakdown chart clickable** - Legend items link to mitigations filtered by vector
- **Inventory cross-links** - Customer IDs and asset IPs link to `/mitigations?ip={value}`
- **Mitigations search** - Now matches on vector, customer_id, and mitigation_id (was IP-only)
- **Dependency upgrades** - react-resizable-panels 2.1 → 4.6

## [0.8.4] - 2026-02-19

### Added

- **Manual mitigation creation** - "Mitigate Now" form at `/mitigations/create`
  - Fields: destination IP, attack vector, traffic metrics (bps/pps), ports, confidence slider
  - Submits `POST /v1/events` with `action: "ban"`, policy engine handles the rest
  - Permission-gated (operator + admin only), accessible from mitigations toolbar and command palette
- **Mitigation detail full-page view** - Dedicated drill-down page for mitigations (`/mitigations/{id}`) replacing the slide-over panel
  - Shows FlowSpec rule JSON preview and active configuration
  - Mitigation timeline visualizing Created → Escalated → Withdrawn/Expired events
  - Embedded Customer Context section querying the running inventory
  - Direct withdraw capabilities and status badges
- **Real-time toast notifications** - Operational events over WebSocket now surface as toast notifications in the UI:
  - Red/Error: New mitigation created
  - Yellow/Warning: Mitigation escalated
  - Green/Success: Mitigation withdrawn
  - Blue/Info: Mitigation expired or config reloaded
- **Inline withdraw button on mitigations table** - XCircle button on active/escalated rows with confirmation dialog
  - Optional reason field, permission-gated (operator + admin only)
  - Tooltips on view and withdraw action buttons
- **Per-peer BGP session detail on admin page** - Shows each peer name and session state (established/down) instead of a single boolean
- **ErrorBoundary for dashboard pages** - React class ErrorBoundary wraps all `(dashboard)/` routes; displays error message and "Try Again" button instead of blank screen
- **Admin page tabbed layout** - Refactored from long scroll to Tabs (Status, Safelist, Users); Users tab conditionally rendered for admins
- **Vitest + Testing Library** - Frontend test infrastructure with 11 tests (ErrorBoundary component, IP/port validation)
- **"Mitigate Now" in command palette** - Quick action entry to jump to manual mitigation form
- **CSV export** - Download button on mitigations, events, and audit log tables
  - Exports current filtered view as CSV (client-side, no backend)
  - Filename includes current date (e.g., `mitigations-2026-02-19.csv`)
- **Keyboard shortcuts** - `g i` (inventory), `n` (Mitigate Now), `?` toggles help modal
  - Removed phantom table navigation shortcuts (j/k/Enter) from help modal
- **Cross-entity navigation** - Wired up dead-end UI elements across dashboard:
  - Command palette mitigation search links directly to `/mitigations/{id}` (was broken `?id=` param)
  - Mitigation detail `triggering_event_id` links to events page with event auto-selected
  - Events page reads `?id=` param to auto-open detail panel
  - Mitigations page reads `?ip=` param to pre-fill search filter
  - Audit log `target_id` links to `/mitigations/{id}` when target_type is mitigation
  - Overview stat cards are clickable, linking to mitigations/events pages

### Security

- **`POST /v1/events` now requires authentication** - `ingest_event` handler was missing `require_auth()` call; direct API calls could bypass auth when enabled

### Fixed

- **Mitigation detail customer context crash** - Was accessing `inventory.inventory` instead of `inventory.customers` (correct API shape)
- **Missing `Check` icon import** on mitigation detail page caused runtime error on "Copy JSON"
- **IP validation on Mitigate Now form** - Replaced permissive regex with octet-validating function (rejects `999.1.1.1`, `256.0.0.1`)
- **ErrorBoundary no longer leaks internal error messages** - Raw `error.message` removed from UI, errors logged to console only
- **Admin health status badge** - Was checking for `"healthy"` but API returns `"ok"`, so the badge always showed destructive red
- **Dark mode hover on admin reload button** - Added explicit dark mode hover classes for proper contrast
- **Documentation sweep** - Fixed stale version strings, incorrect API field names, wrong endpoint paths, and missing changelog comparison links across api.md, deployment.md, AGENTS.md

## [0.8.3] - 2026-02-18

### Added

- **Config Page** - Read-only view of running daemon configuration
  - Settings tab with allowlist-redacted JSON view (sensitive fields never exposed)
  - Playbooks tab with escalation step visualization (action, rate, TTL, confidence thresholds)
  - Hot-reload button (triggers `POST /v1/config/reload`) with auto-clearing feedback
  - Gated behind `canReloadConfig` permission for admin users
- **Inventory Page** - Searchable customer/service/IP asset browser
  - Expandable customer cards with policy profile badges
  - Service listings with allowed port display (TCP/UDP)
  - Search covers customer ID, name, policy profile, service, IP, role, and port numbers
  - Stats bar showing total customers, services, and IPs
- **`GET /v1/health/detail`** - Authenticated health endpoint with full operational data
  - BGP session states, database status, GoBGP connectivity, uptime, active mitigations
  - Replaces the old public health endpoint for operational monitoring
- **`GET /v1/config/settings`** - Running config with allowlist redaction
- **`GET /v1/config/inventory`** - Customer/service/IP data with load timestamps
- **`GET /v1/config/playbooks`** - Playbook definitions with load timestamps
- **Auth-disabled indicator** - Sidebar shows "Auth disabled" badge when running with `auth: none`
- **Session expiry handling** - 401 responses trigger automatic redirect to login page
  - Debounced `prefixd:auth-expired` event (2s window) prevents redirect storms
  - SWR retries suppressed on 401 to avoid noisy retry loops

### Changed

- **Route guard architecture** - Auth guard moved from `DashboardLayout` component to `app/(dashboard)/layout.tsx` route group
  - All dashboard pages automatically protected; new pages added to the group are guarded by default
  - Login page remains outside the guard at `app/login/page.tsx`
- **Public health endpoint slimmed** - `GET /v1/health` now returns only `{status, version, auth_mode}`
  - No database or GoBGP calls (lightweight liveness check)
  - Reduces unauthenticated attack surface
- **Settings redaction switched to allowlist** - Only explicitly safe fields are exposed
  - Previously used denylist (new fields leaked by default)
  - Omits: TLS paths, LDAP/RADIUS configs, bearer token env vars, BGP passwords, gRPC endpoints, router ID, audit log path, safelist prefixes
- **`loaded_at` timestamps are now accurate** - Settings shows startup time, inventory/playbooks show actual load/reload time
  - Previously showed request time (`Utc::now()`) which was misleading
- **Login page redirects** - Already-authenticated users and auth:none users redirected to `/` instead of showing login form
- **prefixdctl** - `status` and `peers` commands now use `/v1/health/detail`
- **RwLock guards dropped early** - Inventory and playbooks handlers clone data and release locks before building JSON response
- **Route definitions deduplicated** - `create_router()` and `create_test_router()` now share `public_routes()`, `session_routes()`, `api_routes()`, and `common_layers()` helpers (eliminates ~80 lines of duplication)
- **OpenAPI spec updated** - All new endpoints (`health_detail`, `config/settings`, `config/inventory`, `config/playbooks`) registered with utoipa annotations and `PublicHealthResponse` schema
- **API documentation** - `docs/reference/api.md` updated with config endpoint documentation, example payloads, and health endpoint migration note
- **Integration test coverage** - 4 new tests: `health_detail` (validates full operational response), `config_settings` (verifies allowlist redaction of sensitive fields), `config_inventory`, `config_playbooks` (12 integration tests total, up from 8)

### Security

- Allowlist redaction prevents accidental exposure of new sensitive config fields
- Public health endpoint no longer exposes BGP peer IPs, database status, or mitigation counts
- Deny-by-default permission model: no permissions granted until both auth and health state resolve
- Frontend permissions derived from backend `auth_mode` field (not inferred from missing session)

## [0.8.2] - 2026-02-18

### Fixed

- **Dashboard BGP Status** - Health indicator now checks actual BGP peer session state (`established`) instead of just GoBGP gRPC connectivity (contributed by @bswinnerton)
- **Dashboard POP Selector** - POP dropdown in TopBar now loads dynamically from the backend API (contributed by @bswinnerton)
  - Replaced hardcoded POP list with `usePops()` and `useHealth()` hooks
  - Current POP from health endpoint used as default selection
- **`GET /v1/pops` Endpoint** - Current instance POP now always included in response (contributed by @bswinnerton)
  - Newly deployed POPs with no mitigations are no longer invisible to the API
- **Lab Setup** - Fixed unreliable lab networking and stale instructions
  - FRR lab now assigns deterministic IP to GoBGP (`--ip 172.30.30.10`)
  - Fixed FRR bgpd.conf peer address to match
  - Fixed stale `gobgp neighbor add` comment in cJunos lab (neighbor is pre-configured)
  - Removed orphaned `gobgp-cjunos.conf` (wrong AS/IPs, not referenced)
  - Fixed vJunos comment: works on AMD bare metal too, issue is nested virt not CPU vendor

### Added

- **Juniper cJunosEvolved FlowSpec Lab** - End-to-end verified with real Junos router
  - cJunosEvolved PTX10002-36QDD (Junos Evolved 25.4R1.13-EVO) containerlab topology
  - Full lifecycle tested: event ingestion → policy engine → GoBGP → Juniper inetflow.0
  - FlowSpec discard, rate-limit (police), multi-port rules, and TTL-based withdrawal confirmed
  - cJunos peers directly with prefixd docker-compose GoBGP (no separate lab GoBGP)
  - Documented vendor quirks: FlowSpec-only AFI-SAFI required, FXP0ADDR token, BGP license warning
  - Updated lab/README.md with cJunos quick start and troubleshooting
  - Added cJunosEvolved neighbor config to configs/gobgp.conf
- **Lab Test Script** - `lab/test-flowspec.sh` for automated end-to-end FlowSpec verification
  - Checks prefixd health, GoBGP, BGP neighbors, sends test event, verifies RIB
  - Optional `--withdraw` flag to test full announce/withdraw lifecycle
- **WebSocket Runtime URL** - WS connection now derived from `window.location` at runtime
  - No build-time env var needed; works behind any reverse proxy (nginx, caddy, etc.)
  - Removed `NEXT_PUBLIC_PREFIXD_WS` build arg from Dockerfile
- **Favicon** - Replaced Vercel placeholder with prefixd shield icon (dark/light mode PNGs + SVG)
- **Light/Dark Mode Toggle** - Dashboard now supports light mode with a theme toggle in the top bar
  - Uses `next-themes` with system preference detection
  - Defaults to dark mode, persists user preference
- **Nginx Reverse Proxy** - Single-origin deployment via nginx in docker-compose
  - All traffic (API, WebSocket, dashboard) served through port 80
  - No build-time URL configuration needed
  - WebSocket upgrade handled transparently
- **Grafana Dashboards** - Provisioned Grafana and Prometheus in docker-compose
  - Operations dashboard: active mitigations, BGP sessions, HTTP latency, reconciliation
  - Security dashboard: events by source/vector, guardrail rejections, escalations
  - Auto-provisioned datasource and dashboards on startup

### Changed

- Lab documentation rewritten to reflect cJunos as recommended Juniper test option
- vJunos-router documented as bare-metal only (cannot run in VMs per Juniper docs)
- Nokia SR Linux confirmed as lacking FlowSpec support (SR OS only)
- Removed Vercel Analytics (`@vercel/analytics`) - self-hosted tool shouldn't phone home
- Removed duplicate lowercase PR template (case collision on macOS/Windows)
- Docker Compose now uses nginx as single entrypoint (port 80) instead of exposing individual service ports
- CI security audit switched from manual `cargo-audit` install to `actions-rust-lang/audit@v1` (3 min faster)
- CORS origin is now configurable via `cors_origin` in `prefixd.yaml` (omit when behind a reverse proxy)
- Removed hardcoded `localhost:3000` CORS origin
- Architecture Decision Records (ADRs) added to `docs/adr/`

### Security

- Fixed `bytes` integer overflow in `BytesMut::reserve` (RUSTSEC-2026-0007, updated 1.11.0 → 1.11.1)
- Fixed `time` crate DoS via stack exhaustion (RUSTSEC-2026-0009, updated 0.3.45 → 0.3.47)

## [0.8.1] - 2026-02-01

### Fixed

- **Frontend API Proxy** - Dashboard now works on remote servers without hardcoded URLs
  - Added `/api/prefixd/[...path]` Next.js API route to proxy requests to backend
  - Removed `NEXT_PUBLIC_PREFIXD_API` build-time env var (was baked into bundle)
  - Added `PREFIXD_API` server-side env var for backend URL
  - Browser only talks to dashboard on port 3000, never directly to API

- **Session Table Schema** - Fixed `tower_sessions.session` table creation
  - Migration now creates correct schema/table name for `tower-sessions-sqlx-store`
  - Users no longer need to manually create the session table

- **Bun Lockfile** - Removed `--frozen-lockfile` from frontend Dockerfile
  - Fixes build failures on systems with different bun versions

- **Security** - Fixed Next.js DoS vulnerability via Image Optimizer (npm audit fix)

### Changed

- Removed obsolete `version: '3.8'` from docker-compose.yml
- Updated dependencies: tonic 0.14.3, clap 4.5.56, Radix UI components

## [0.8.0] - 2026-01-28

### Added

- **Three-Role RBAC System**
  - `viewer` role: read-only access to dashboard and API
  - `operator` role: can withdraw mitigations
  - `admin` role: full access including user management
  - `require_role()` RBAC helper with hierarchical permission checks
  - Operator CRUD API: `GET/POST /v1/operators`, `DELETE /v1/operators/{id}`, `PUT /v1/operators/{id}/password`
  - `AuthMode::Credentials` for session-based authentication
  - LDAP config placeholder struct for future implementation

- **User Management UI**
  - Admin page User Management section (admin only)
  - Create operator form with username, password, role selection
  - Delete operator with confirmation dialog (prevents self-delete)
  - Change password dialog (admin can change any, users can change own)
  - Role badges with color coding (admin=red, operator=blue, viewer=gray)
  - `usePermissions()` hook for frontend role checks
  - Admin nav link hidden for non-admin users
  - Withdraw button hidden for viewers in mitigation detail panel

- **Unified Detector Events API**
  - `POST /v1/events` now accepts `action` field: `"ban"` (default) or `"unban"`
  - Unban events find original event by `external_event_id` and withdraw mitigation
  - `raw_details` JSONB field for storing forensic data from detectors
  - Deterministic withdrawal via event correlation (no guessing by IP)

- **FastNetMon Integration**
  - `scripts/prefixd-fastnetmon.sh` notify script for FastNetMon Community
  - Computes stable `event_id` for idempotency and ban/unban matching
  - Auto-detects vector from attack details (UDP/SYN/ACK/ICMP)
  - `docs/how-to/detectors/fastnetmon.md` setup guide

- **API/Frontend Contract Fixes**
  - Health endpoint now returns `version`, `pop`, `uptime_seconds`
  - mTLS auth mode now works correctly (was returning 401)
  - Fixed `operator_id` payload names in withdraw/safelist API calls

- **Frontend Animations**
  - Detail panels slide in from right (150ms, ease-out)
  - Activity feed items with staggered entrance
  - Status badge pulse animation on active items
  - BGP status breathing animation when session UP
  - All animations respect `prefers-reduced-motion`
  - Custom webkit scrollbars matching theme

- **FRR FlowSpec Lab**
  - Containerlab topology with FRR 10.3.1 as FlowSpec receiver
  - Works on any Linux host (no nested virtualization required)
  - Full end-to-end testing: event ingestion → policy → GoBGP → FRR
  - Documented Juniper labs for Intel VMX users

- **GoBGP Connection Fix**
  - Call `connect()` on GoBGP announcer at startup
  - Fixed BGP showing "not connected" in dashboard

- **Docker Compose Integration**
  - prefixd now connects to GoBGP and PostgreSQL via service names
  - BGP mode changed from `mock` to `sidecar` for real FlowSpec

### Fixed

- `confidence` field type mismatch: changed from `f64` to `f32` to match PostgreSQL `REAL`
- Events API was returning 500 due to sqlx type deserialization error

### Changed

- Default mode changed to `enforced` for lab testing (was `dry-run`)
- Removed dual-router lab configs for simplicity
- Updated lab README with Intel VMX requirements for Juniper

---

## [0.7.0] - 2026-01-18

### Added

- **WebSocket Real-Time Updates**
  - WebSocket endpoint at `/v1/ws/feed` for live mitigation/event updates
  - Message types: MitigationCreated, MitigationUpdated, MitigationExpired, MitigationWithdrawn, EventIngested, ResyncRequired
  - Broadcast channel integration in handlers and reconciliation loop
  - Lag detection with ResyncRequired message for client cache invalidation

- **Session-Based Authentication**
  - Operators table with argon2 password hashing
  - PostgreSQL session store via tower-sessions-sqlx-store
  - Login/logout/me endpoints (`/v1/auth/login`, `/v1/auth/logout`, `/v1/auth/me`)
  - Hybrid auth model: session cookies for browser, bearer tokens for API/CLI
  - `prefixdctl operators create` command for seeding operators

- **Frontend Authentication & Real-Time**
  - Login page with form validation and error handling
  - `useAuth` hook with AuthProvider context (memoized per React best practices)
  - `useWebSocket` hook with reconnection, SWR cache invalidation
  - `RequireAuth` component for protected routes
  - `ConnectionStatus` indicator in top bar
  - `UserMenu` dropdown with logout

- **Observability**
  - `prefixd_config_reload_total` counter metric (success/error)
  - `prefixd_escalations_total` counter metric
  - `prefixd_db_row_parse_errors_total` counter metric (tracks corrupted DB rows)
  - HTTP metrics via middleware:
    - `prefixd_http_requests_total{method,route,status_class}` counter
    - `prefixd_http_request_duration_seconds{method,route,status_class}` histogram
    - `prefixd_http_in_flight_requests{method,route}` gauge
  - Database connectivity status in `/v1/health` endpoint
  - GoBGP connectivity status in `/v1/health` endpoint (now structured: `{status, error}`)
  - Health endpoint now returns `"degraded"` status on DB or GoBGP failure
  - Warning logs for FlowSpec path parse failures in reconciliation

- **Security**
  - Request body size limit (1MB) via tower-http
  - Fix SQL injection in `list_mitigations` queries (now uses parameterized queries)
  - Hybrid auth on all API routes (session OR bearer token)
  - Secure cookies configurable based on TLS presence

- **CORS Support**
  - CORS headers for dashboard cross-origin requests
  - Credentials support for session cookies

- **Reliability**
  - GoBGP gRPC timeout handling (10s connect, 30s request)
  - GoBGP retry with exponential backoff (3 retries, 100ms-400ms)

- **API Validation**
  - Reject unknown protocol values (was silently converting to None)
  - Require `rate_bps` for `police` action type
  - Improved error messages with valid options listed

- **CI/CD**
  - GitHub Actions workflow (`.github/workflows/ci.yml`)
    - Test job (unit + integration with testcontainers)
    - Lint job (cargo fmt, clippy)
    - Build job (release binary artifact)
    - Docker job (build and push to ghcr.io)
    - Security audit job (cargo-audit)

- **Testing**
  - Integration tests with testcontainers (8 tests)
    - Full event → mitigation flow
    - Mitigation withdrawal via API
    - Duplicate event TTL extension
    - Pagination queries
    - Safelist blocking
    - Migration verification
    - TTL expiry via reconciliation
    - Configuration hot-reload (inventory + playbooks)

- **DevOps**
  - Dependabot configuration for Cargo, GitHub Actions, and npm
  - Pre-commit hooks configuration (fmt, clippy, test)

- **Guardrails**
  - Max TTL enforcement via `guardrails.max_ttl_seconds` config
  - Min TTL enforcement via `guardrails.min_ttl_seconds` config

### Fixed

- **Frontend API Integration**
  - Fix API response unwrapping (mitigations/events return `{items, count}` wrapper)
  - Fix Stats type to match backend (`total_active` instead of `active_mitigations`)
  - Fix HealthResponse type to match backend (structured `bgp_sessions`, `gobgp` object)
  - Fix PopInfo type (`{pop, active_mitigations}` objects instead of strings)
  - Fix SWR cache invalidation keys in WebSocket hook
  - Fix status filter query param (comma-separated instead of repeated)

- **Startup validation** - `auth.mode=bearer` without token now fails fast at startup (was returning 500 on every request)

- IPv6 prefix validation uses proper `IpAddr` parsing (was using contains(':') heuristic)
- `compute_scope_hash()` now deduplicates ports before hashing for consistency
- Bearer token cached at startup (was reading env var on every request)
- `Mitigation::from_row` now returns `Result` with error logging (was silently defaulting on parse failures)
- List queries now skip corrupted rows instead of failing entirely (with metric + log)
- Guardrails TTL bounds now fall back to `timers.min/max_ttl_seconds` if not set in guardrails config

- IPv6 support in `is_safelisted()` - now handles both IPv4 and IPv6 prefixes
- `is_safelisted()` performance - uses PostgreSQL inet operators instead of loading all entries

### Changed

- **Pagination**
  - Added `MAX_PAGE_LIMIT` (1000) - requests for larger pages are clamped
  - `list_events` now returns `EventsListResponse` with `count` (consistency with mitigations)

- **API Response** (breaking for clients parsing `total`)
  - Renamed `total` to `count` in `MitigationsListResponse`
  - Clarifies this is page size, not total count

- **Health Response** (breaking for clients parsing `gobgp` as string)
  - `gobgp` field now returns `{status: string, error?: string}` object
  - `database` field unchanged (string) for backward compatibility

- **Code Quality**
  - Consolidated duplicate route registrations in `routes.rs`

- **PostgreSQL-only storage** (breaking change)
  - Removed SQLite support entirely (~800 lines removed)
  - Simplified `StorageConfig`: `driver` removed, `path` → `connection_string`
  - Extracted `RepositoryTrait` for testability
  - Added `MockRepository` for fast unit tests
  - Tests now use `MockRepository` instead of SQLite in-memory

### Removed

- SQLite storage driver and all related code
- `StorageDriver` enum from configuration
- `storage.driver` config option

---

## [0.6.0] - 2026-01-17

### Added

- **Security & Authentication**
  - mTLS authentication with client certificate verification (rustls 0.23)
  - Security headers: X-Content-Type-Options, X-Frame-Options, Cache-Control
  - 5 auth integration tests (bearer flows, security headers validation)

- **Documentation**
  - `docs/reference/configuration.md` - Complete YAML reference for all config options
  - `docs/how-to/deployment.md` - Docker, bare metal, GoBGP, router config, mTLS setup
  - `docs/how-to/troubleshooting.md` - Operational runbook with common issues
  - `docs/perf/benchmarks.md` - Performance analysis with optimization recommendations

- **Benchmark Suite** (criterion)
  - Inventory lookup benchmarks (hit/miss/is_owned)
  - Database operation benchmarks (insert/get/list/count)
  - Serialization benchmarks (JSON serialize/deserialize)
  - Scaling benchmarks (DB list, inventory lookup by size)
  - Results: ~6K events/sec throughput, sub-ms API queries

- **Frontend Polish**
  - Live activity feed (replaces mock data with real API)
  - Config page with system status, BGP session, quotas, safelist viewer
  - Loading states with spinners, error states with icons
  - Empty state handling throughout dashboard

- Comprehensive unit test suite (84 tests total)
  - Guardrails tests: prefix validation, TTL, port count, IPv6 detection (18 tests)
  - BGP/GoBGP tests: NLRI construction, path attributes, RFC constants (16 tests)
  - Repository tests: CRUD, queries, pagination, safelist, multi-POP (18 tests)
  - Policy engine tests: evaluation, port intersection, protocols, TTL (13 tests)
- Next.js frontend dashboard (`frontend/`)
  - Dashboard overview with live stats, BGP status, quota gauges
  - Mitigations list with filtering, sorting, pagination (live API)
  - Events list with filtering, sorting, pagination (live API)
  - Audit log viewer with filtering (live API)
  - Dark mode support, keyboard shortcuts, command palette
  - SWR for data fetching with 5s refresh interval
  - Follows Vercel React best practices (deferred analytics, parallel fetching)
- New API endpoints
  - `GET /v1/events` - list events with pagination
  - `GET /v1/audit` - list audit log entries with pagination
- Audit log database storage (in addition to file-based logging)
- Docker support for frontend
  - `frontend/Dockerfile` using oven/bun image
  - Dashboard service in docker-compose.yml (port 3000)
- Bun package manager for frontend (faster installs)

### Changed

- **2026 Stable Dependencies**
  - axum 0.7 → 0.8, tower 0.4 → 0.5, tower-http 0.5 → 0.6
  - tonic 0.11 → 0.14, prost 0.12 → 0.14
  - sqlx 0.7 → 0.8, reqwest 0.11 → 0.12
  - utoipa 4 → 5, prometheus 0.13 → 0.14, thiserror 1 → 2

### Fixed

- Security vulnerabilities: sqlx 0.7.4 (RUSTSEC-2024-0363), protobuf 2.28.0
- `list_mitigations_all_pops_sqlite` query using wrong column names

## [0.5.0] - 2026-01-16

### Added

- PostgreSQL backend support
  - Runtime-configurable storage driver (`storage.driver: postgres`)
  - PostgreSQL-specific migrations
  - Connection string support (`storage.path: "postgres://..."`)
- Docker deployment
  - Multi-stage Dockerfile for optimized builds
  - docker-compose.yml with prefixd, postgres, gobgp services
  - `configs/prefixd-postgres.yaml` example config
  - `configs/gobgp.conf` for FlowSpec BGP sidecar
  - `.dockerignore` for efficient builds

### Changed

- Repository refactored to support both SQLite and PostgreSQL
- `db::init_pool_from_config()` for runtime driver selection

## [0.4.0] - 2026-01-16

### Added

- `prefixdctl` CLI binary for controlling the daemon
  - `prefixdctl status` - show daemon health and BGP sessions
  - `prefixdctl mitigations list/get/withdraw` - manage mitigations
  - `prefixdctl safelist list/add/remove` - manage safelist
  - `prefixdctl peers` - show BGP peer status
  - `prefixdctl reload` - hot-reload configuration
  - Table and JSON output formats
  - Environment variable support (PREFIXD_API, PREFIXD_API_TOKEN)
- Configuration hot-reload via `POST /v1/config/reload`
  - Reloads inventory.yaml and playbooks.yaml without restart
  - Validates config before applying (fail-safe)
- Graceful shutdown improvements
  - Configurable drain timeout (default 30s)
  - Announcement preservation option (mitigations not withdrawn on shutdown)
  - Shutdown state tracking (new events return 503)
  - Enhanced shutdown logging with mitigation counts

### Changed

- AppState now uses RwLock for inventory and playbooks (hot-reload support)
- Event ingestion checks shutdown state before processing

## [0.3.0] - 2026-01-16

### Added

- Escalation logic for police → discard transitions
  - Persistence tracking (configurable min duration)
  - Confidence threshold checking
  - Policy profile support (strict blocks escalation)
  - Max escalated duration guard
- Event correlation engine
  - Exact scope matching for TTL extension
  - Port relationship detection (superset/subset/overlap/disjoint)
  - Smart action decisions (replace, keep, create parallel)
- Audit log writer (JSON Lines format)
  - Event ingestion logging
  - Mitigation lifecycle logging
  - Safelist change logging
  - Guardrail rejection logging
- Alerting webhooks
  - Slack integration with colored attachments
  - PagerDuty Events API v2 integration
  - Generic webhook support with custom headers
  - Alert severity levels (info, warning, critical)
- AGENTS.md for AI agent context

### Changed

- Policy module now exports escalation and correlation submodules
- Observability module includes audit and alerting

## [0.2.0] - 2026-01-16

### Added

- GoBGP gRPC client implementation
  - Full FlowSpec NLRI construction (destination prefix, protocol, ports)
  - Traffic-rate extended community for police/discard actions
  - AddPath/DeletePath for announce/withdraw
  - ListPath for active routes
  - ListPeer for session status
- Bearer token authentication middleware
  - Configurable via `PREFIXD_API_TOKEN` environment variable
  - Constant-time token comparison
- Token bucket rate limiter for API endpoints
- Prometheus metrics endpoint (`/metrics`)
  - `prefixd_events_ingested_total`
  - `prefixd_events_rejected_total`
  - `prefixd_mitigations_active`
  - `prefixd_mitigations_created_total`
  - `prefixd_mitigations_expired_total`
  - `prefixd_mitigations_withdrawn_total`
  - `prefixd_announcements_total`
  - `prefixd_announcements_latency_seconds`
  - `prefixd_bgp_session_up`
  - `prefixd_guardrail_rejections_total`
  - `prefixd_reconciliation_runs_total`

### Changed

- Health and metrics endpoints now public (no auth required)
- Protected routes require authentication when bearer mode enabled

## [0.1.0] - 2026-01-16

### Added

- Initial release of prefixd BGP FlowSpec routing policy daemon
- HTTP API for attack event ingestion (`POST /v1/events`)
- Mitigation management endpoints (`GET/POST /v1/mitigations`, withdraw)
- Safelist management (`GET/POST/DELETE /v1/safelist`)
- Health endpoint (`GET /v1/health`)
- Policy engine with YAML playbook configuration
- Support for attack vectors: `udp_flood`, `syn_flood`, `ack_flood`, `icmp_flood`, `unknown`
- Guardrails system:
  - TTL required on all mitigations
  - /32 destination prefix enforcement
  - Customer ownership validation
  - Safelist protection
  - Port count limits (max 8)
  - Quota enforcement (per-customer, per-POP, global)
- Mitigation lifecycle management:
  - States: pending, active, escalated, expired, withdrawn, rejected
  - Automatic TTL expiry
  - Scope-based deduplication
  - TTL extension on repeated events
- SQLite state store with sqlx (compile-time checked queries)
- FlowSpecAnnouncer trait abstraction:
  - MockAnnouncer for testing and dry-run mode
  - GoBgpAnnouncer stub for production (gRPC client pending)
- Reconciliation loop:
  - Periodic TTL expiry checks
  - Desired vs actual state synchronization
  - Re-announcement of missing rules
- Configuration system:
  - `prefixd.yaml` - daemon settings
  - `inventory.yaml` - customer/service/asset mapping
  - `playbooks.yaml` - vector-to-action policies
- Structured logging with tracing (JSON or pretty format)
- Dry-run mode for safe rollout
- Integration and unit tests

### Security

- No secrets logged or exposed in API responses
- Safelist prevents mitigation of protected infrastructure
- Guardrails block overly broad mitigations

[Unreleased]: https://github.com/lance0/prefixd/compare/v0.32.0...HEAD
[0.32.0]: https://github.com/lance0/prefixd/compare/v0.31.1...v0.32.0
[0.31.1]: https://github.com/lance0/prefixd/compare/v0.31.0...v0.31.1
[0.31.0]: https://github.com/lance0/prefixd/compare/v0.30.0...v0.31.0
[0.30.0]: https://github.com/lance0/prefixd/compare/v0.29.1...v0.30.0
[0.29.1]: https://github.com/lance0/prefixd/compare/v0.29.0...v0.29.1
[0.29.0]: https://github.com/lance0/prefixd/compare/v0.28.0...v0.29.0
[0.28.0]: https://github.com/lance0/prefixd/compare/v0.27.0...v0.28.0
[0.27.0]: https://github.com/lance0/prefixd/compare/v0.26.0...v0.27.0
[0.26.0]: https://github.com/lance0/prefixd/compare/v0.25.0...v0.26.0
[0.25.0]: https://github.com/lance0/prefixd/compare/v0.24.0...v0.25.0
[0.24.0]: https://github.com/lance0/prefixd/compare/v0.23.1...v0.24.0
[0.23.1]: https://github.com/lance0/prefixd/compare/v0.23.0...v0.23.1
[0.23.0]: https://github.com/lance0/prefixd/compare/v0.22.1...v0.23.0
[0.22.1]: https://github.com/lance0/prefixd/compare/v0.22.0...v0.22.1
[0.22.0]: https://github.com/lance0/prefixd/compare/v0.21.0...v0.22.0
[0.21.0]: https://github.com/lance0/prefixd/compare/v0.20.0...v0.21.0
[0.20.0]: https://github.com/lance0/prefixd/compare/v0.19.1...v0.20.0
[0.19.1]: https://github.com/lance0/prefixd/compare/v0.19.0...v0.19.1
[0.18.1]: https://github.com/lance0/prefixd/compare/v0.18.0...v0.18.1
[0.18.0]: https://github.com/lance0/prefixd/compare/v0.17.1...v0.18.0
[0.17.1]: https://github.com/lance0/prefixd/compare/v0.17.0...v0.17.1
[0.17.0]: https://github.com/lance0/prefixd/compare/v0.16.0...v0.17.0
[0.16.0]: https://github.com/lance0/prefixd/compare/v0.15.0...v0.16.0
[0.15.0]: https://github.com/lance0/prefixd/compare/v0.14.1...v0.15.0
[0.14.1]: https://github.com/lance0/prefixd/compare/v0.14.0...v0.14.1
[0.14.0]: https://github.com/lance0/prefixd/compare/v0.13.0...v0.14.0
[0.13.0]: https://github.com/lance0/prefixd/compare/v0.12.0...v0.13.0
[0.12.0]: https://github.com/lance0/prefixd/compare/v0.11.0...v0.12.0
[0.11.0]: https://github.com/lance0/prefixd/compare/v0.10.1...v0.11.0
[0.10.1]: https://github.com/lance0/prefixd/compare/v0.10.0...v0.10.1
[0.10.0]: https://github.com/lance0/prefixd/compare/v0.9.1...v0.10.0
[0.9.1]: https://github.com/lance0/prefixd/compare/v0.9.0...v0.9.1
[0.9.0]: https://github.com/lance0/prefixd/compare/v0.8.5...v0.9.0
[0.8.5]: https://github.com/lance0/prefixd/compare/v0.8.4...v0.8.5
[0.8.4]: https://github.com/lance0/prefixd/compare/v0.8.3...v0.8.4
[0.8.3]: https://github.com/lance0/prefixd/compare/v0.8.2...v0.8.3
[0.8.2]: https://github.com/lance0/prefixd/compare/v0.8.1...v0.8.2
[0.8.1]: https://github.com/lance0/prefixd/compare/v0.8.0...v0.8.1
[0.8.0]: https://github.com/lance0/prefixd/compare/v0.7.0...v0.8.0
[0.7.0]: https://github.com/lance0/prefixd/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/lance0/prefixd/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/lance0/prefixd/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/lance0/prefixd/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/lance0/prefixd/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/lance0/prefixd/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/lance0/prefixd/releases/tag/v0.1.0
