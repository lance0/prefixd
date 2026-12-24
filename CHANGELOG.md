# Changelog

All notable changes to prefixd will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Upgrade notes

- **Review sources with [`reports_end: true`](docs/reference/configuration.md#open-attacks).**
  An open attack can now keep a live detector FlowSpec rule past its initial TTL.
  Enable this only for sources that reliably send an end.
- **[Check playbook TTLs for sources that report ends](docs/how-to/upgrading.md#check-playbook-ttls-for-open-attacks).**
  Startup now refuses a reachable first `police` or `discard` step longer
  than the maximum attack age for that action, even with correlation off.
- **Review log rules for database errors.** Value-bearing database errors now
  log their SQLSTATE with table, column and constraint names instead of the
  driver message; connection, missing object, syntax, timeout, permission,
  P0001 and wrong-password or unknown-database errors keep their text.
- **[Compare times as times, not as text](docs/how-to/upgrading.md#time-text-and-input).**
  Some JSON fields now leave out trailing zeros of a fraction, for example
  `10:00:00.12Z` instead of `10:00:00.120Z`. Times after 9999-12-30 22:00 UTC
  and a few rare spellings of a report's time are refused.
- **Check notification quiet hours in dashboard preferences.** Saved hours
  keep the same numbers but now follow the display time zone in each browser,
  including daylight saving changes. Select UTC to keep the old schedule.
- **[Use a fresh detector ID for each attack](docs/how-to/upgrading.md#late-detector-reports).**
  Accept `attack_already_ended` as a successful response and event outcome.
- **[Accept `rule_kept` from an unban](docs/how-to/upgrading.md#stored-unban-decisions-and-migration-037).**
  With `reports_end` on for any source, which new installs set, an unban leaves a
  rule that another open attack still needs. Treat `rule_kept` as done, in answers
  and as an event outcome.
- **[Accept two new incident causes](docs/how-to/upgrading.md#detector-incidents-and-migration-038).**
  Health detail, the WebSocket feed and webhooks can now report
  `detector_silent` and `detector_traffic_stale`, only for sources with
  `heartbeat_interval_seconds`. `operations.reason` in health detail can be
  `detector_waiting`. Migration 038 is one-way: upgrade all
  controllers that share the database together.
- **[Migration 035 is one-way](docs/how-to/upgrading.md#open-attacks-and-migration-035).**
  It adds nullable columns and an index to `events` and the table `attack_ends`,
  and blocks `events` while the index is built. Upgrade all controllers that
  share the database together. A job with the
  [retention SQL](docs/how-to/troubleshooting.md#database-growth)
  needs its new last statement. Add `attack.unprotected` and `attack.ending` to
  explicit alert filters, and remove both from filters and mutes before
  downgrading.
- **[Move FlowSpec TTL bounds to timers](docs/how-to/upgrading.md#flowspec-ttl-bounds).**
  Move any `guardrails.min_ttl_seconds` or `guardrails.max_ttl_seconds`
  override to `timers` before upgrading. Startup, reload and `--check`
  refuse the old keys. Update settings clients and the dashboard together.
  The shipped `prefixd.yaml` replaces `prefixd.yaml.example` and defaults
  to enforced mode rather than dry-run.
- **[Remove customer policy profiles](docs/how-to/upgrading.md#customer-policy-profiles).**
  Upgrade the dashboard with the controller and update inventory and IP history
  clients that require `policy_profile`. Delete the key from `inventory.yaml`
  to clear the warning.
- **[Destination port 0 means fragments or unknown](docs/how-to/upgrading.md#destination-port-0).**
  Detector reports no longer create a rule for port 0. A report with only port
  0 now skips playbooks with `require_top_ports: true` and can match a later,
  broader playbook, including a blackhole. Before upgrading, preview a report
  without ports for every source and size limit: it shows the new result.
  Existing rules stay unchanged, and manual port 0
  rules remain allowed.
- **[Check scripts for protection loss refusals](docs/how-to/upgrading.md#review-protection-loss).**
  Broad safelist additions and large inventory losses now need confirmation.
  Handle HTTP 409 or `prefixdctl` exit 12. A refusal leaves all sections running
  unchanged but does not revert files on disk.
  Reload scripts must send an empty body, JSON `null` or a JSON object.
  The reload counter reports protection refusals as `status="refused"`.
- **[Replace the FastNetMon notify script](docs/how-to/upgrading.md#fastnetmon-restart-retries).**
  Remove `EVENT_POST_ATTEMPTS` to use the full ten-minute retry window.
- **[Check FlowSpec playbook TTLs](docs/how-to/upgrading.md#check-flowspec-playbook-ttls).**
  Run the new `prefixd --check` before upgrading. An enforced playbook whose
  first step is outside admission limits now blocks reload and save. Startup
  warns instead.
- **[Route uncovered address warnings](docs/how-to/upgrading.md#uncovered-address-warnings).**
  Add `event.not_owned` to explicit alert filters. Unfiltered destinations
  receive it automatically. Remove it from filters and mutes before downgrading.
- **[Upgrade controllers before the FastNetMon script](docs/how-to/upgrading.md#fastnetmon-outgoing-reports).**
  Check `min_bps` and `min_pps` against the new Community rates.
  Add `event.outgoing_only` to explicit alert filters. Before downgrading,
  remove it from filters and saved mutes and stop retries of skipped reports.
- **Compose keeps existing PostgreSQL 16 data.** Fresh bootstrap installs use
  18. Stage `docker-compose.postgres.yml` and `scripts/postgres-guard.sh` with
  the base file. The first full `up` recreates the database container. The move
  lists extra databases, roles, settings, extensions and schemas and stops
  before the dump; [the guide](docs/how-to/upgrading.md#postgresql-16-to-18)
  shows how to carry roles and settings before the restore. Changing the
  selector alone does not migrate data.
- **[Upgrade the controller before filtering audit exports](docs/how-to/upgrading.md#update-the-api-clients).**
  Older controllers ignore new filters.
- **[Check PostgreSQL connection limits](docs/reference/configuration.md#postgresql-connection-budget).**
  Allow four extra connections per controller for searches and observations,
  including on standby.
- **[PostgreSQL 16 minimum](docs/how-to/upgrading.md#postgresql-16-minimum).**
  PostgreSQL 16 is the minimum supported version, and 16 and 18 are tested.
  prefixd does not check the server version and still starts against 14 or 15;
  stop the controller, back up with `pg_dump`, restore into 16 or 18, compare
  the restored data, and point the controller at it.
- **[Check expiry before migration 033](docs/how-to/upgrading.md#corroboration-and-migration-033).**
  The next new report must meet the current corroboration gate. Older
  passes do not identify the policy that earned them.
- **[Stage the Compose upgrade](docs/how-to/upgrading.md#docker-compose-upgrade).**
  Keep the speaker running. Replace the controller alone, verify the rules
  at the receiver, then switch clients and reload dashboard tabs. The new
  `prefixdctl speaker list-routes` needs `read_at` from the new controller.
  An older dashboard cannot save configuration.
- **[Move rustbgpd to 0.89.1](docs/how-to/upgrading.md#move-rustbgpd-to-0891)
  after prefixd if a neighbor uses Graceful Restart.** Compose now pins it, and
  the next plain `docker compose up -d` replaces the speaker. The minimum stays
  0.88.0. A `PREFIXD_RUSTBGPD_IMAGE` line in `.env` keeps the old image.
- **[Rule reports and migration 039](docs/how-to/upgrading.md#rule-reports-and-migration-039).**
  Migration 039 adds a partial GIN index to `events` for bans that list a
  rule. It rewrites no row, but it reads the table once and blocks new reports
  while it builds. With one million bans on the test machine the build took
  about 3 to 11 seconds and the index used 45 to 69 MB. The migration is
  one-way, like the others in this release. Stop every controller that shares
  the database and upgrade them together.
- **Migrations 029–039 are one-way.** Stop inputs and all controllers sharing
  the database, including standbys, then take and verify the final backup.
  A running 0.30.0 controller ignores [automation pauses](docs/how-to/upgrading.md#schema-029-is-one-way).
  To go back, isolate detectors and restore that backup. A restore can revive
  withdrawn rules and lose pauses, consumed event IDs and token revocations.
  `prefixdctl rollback` cannot undo these migrations.
- **Budget for more rules per detector ban.** Instead of rejecting a long
  destination port list with `422`, prefixd can split the first eight distinct
  service-allowed ports across several rules and divide the police rate among
  them. Each rule uses quota. Repeats count once in new manual and detector
  rules. Existing rules keep their terms. [Review limits and alerts](docs/how-to/upgrading.md#destination-port-splitting-and-rates).
- **Check each rule in multi-rule ban responses.** Some saved rules can now
  return `unconfirmed` sooner, without an add attempt. The next successful
  reconciliation pass can install missing rules that are still eligible.
  See [Interactive speaker deadline](docs/reference/speaker-backends.md#interactive-speaker-deadline).
- **`GET /v1/config/playbooks` now returns `mode` for every playbook.** Send it
  back in the `PUT`. Without it, the save is refused while any playbook
  observes. Before going back to an older version, delete each observing
  playbook from `playbooks.yaml` and remove any other `mode` line: older
  versions refuse the field, and removing only the field makes the playbook
  [enforce](docs/how-to/upgrading.md#playbooks-that-only-observe).
- **Add configuration revisions to every config `PUT`.** `GET
  /v1/config/playbooks`, `/v1/config/alerting` and `/v1/config/correlation`
  now return an opaque top-level `revision`, and their `PUT` requests must send
  it back. Playbooks and alerting take a top-level `revision` field;
  correlation now takes `{"config": {...}, "revision": "..."}`. Missing
  revision is `400 validation_failed`; a mismatch returns `409
  conflict_config_revision` with `details.reason` `version_changed`,
  `file_changed` or `restart_required` and a fixed recovery message. Revisions
  are keyed HMAC-SHA256 over the section, inline or standalone source, and
  bytes, so a restart changes every revision, equal bytes across a source
  switch differ, and inline alerting and correlation never share one. Without
  `alerting.yaml`, reload compares inline alerting with the running copy:
  equal alerting adopts the `prefixd.yaml` revision and source, while different
  alerting blocks saves with `409 conflict_config_revision` and
  `details.reason: restart_required`. Alerting `***` secrets merge after the
  revision check and before validation. Serialized saves over 4 MiB are `400
  validation_failed`. Saves, reload, startup and `prefixd --check` refuse a
  FIFO or device in place of a configuration file instead of waiting on it.
  Saves write a `0600` temporary file, preserve an existing file's mode, keep
  new files `0600`, replace `.yaml.bak` copies through a private temporary
  file without a wider mode, and remove temporary files on failure; a save
  makes the controller's user the file owner and its primary group the group
  owner unless the directory is setgid. Update the dashboard, scripts and
  how-to clients, check existing `alerting.yaml`, `correlation.yaml` and
  `.bak` modes and group access (use `chgrp` and `chmod g+s` on the directory
  to keep operator access), and note that external edits can still race the
  check-to-rename window. Inventory has no `PUT`. See
  [configuration revisions](docs/reference/api.md#configuration-revisions),
  [configuration file access](docs/how-to/upgrading.md#keep-configuration-file-access-after-upgrading)
  and
  [update configuration writers](docs/how-to/upgrading.md#update-configuration-writers).
- **`GET /v1/config/correlation` now returns `secret_env`.** An HMAC adapter's
  `auth.secret_env` is the name of an environment variable, and the `GET` left
  it out while the `PUT` required it, so every dashboard correlation save
  failed once such an adapter existed. Every signed-in role can now read the
  name; the variable's value is never returned.
- **Rename HMAC `secret_env` variables that are not plain names.** The value
  must be `PREFIXD_WEBHOOK_` followed by one or more of `A-Z`, `0-9` or `_`,
  even on a disabled adapter. Startup, reload and `PUT` refuse anything else
  without repeating it, since it may be a secret pasted into the wrong field.
  Run `prefixd --check` first. See
  [update configuration writers](docs/how-to/upgrading.md#update-configuration-writers).
- [Update account reports](docs/how-to/upgrading.md#update-account-reports)
  for the new operator list column and directory audit actions.
- **Export warnings are one summary line per pass.** Reconciliation no longer
  logs `export read failed; export unknown` or `last complete export
  observation has no committed Established peer` for each rule. A pass with
  any export warning or read error logs one `export observation summary`
  instead, with counts by kind and reason; a clean pass logs nothing. A rule's
  `prefix` and `error` text no longer appear in logs: in
  `GET /v1/mitigations/{id}`, read the top-level `dst_prefix` and
  `export_evidence.error`. Health detail
  `speaker.blackhole_exports` and `speaker.flowspec_exports` count read errors
  and `prefixdctl doctor` reports reasons, but neither returns the error text.
  Update log alerts that match the old messages. See
  [monitoring updates](docs/how-to/upgrading.md#update-monitoring) and the
  [summary fields](docs/reference/speaker-backends.md#export-evidence).
- **[Review database timeout alerts](docs/how-to/upgrading.md#review-database-timeout-alerts).**
  More write and idle paths report `cause=client_deadline` rather than
  `cause=pool_timeout`. Outside lifecycle phases match `database work timed
  out before commit`. The message identifies a deadline, not proof that
  nothing committed.
- **Reinstall the FastNetMon script after upgrading the controller.**
  The new script needs error codes to retry HTTP failures and recognize
  recorded bans. [Update the API clients](docs/how-to/upgrading.md#update-the-api-clients).
- **Review new alerts before loading the [rules](grafana/prometheus-alerts.yml).**
  Check routing and thresholds for missing targets and fence data, stalled
  drains, withdrawals, speaker observation, reconciliation, BGP, quota,
  alert delivery, token expiry and automation pauses. Manual creation no
  longer counts storage errors as guardrail rejections. Match source-only
  refusals on `InvalidSourceOnly` instead of `unknown`.
  Zero-valued `prefixd_alerts_sent_total{status="error"}`,
  `prefixd_alerts_dropped_total`, and bounded
  `prefixd_event_rule_quota_rejections_total` series are now exported from
  startup. Every controller adds `prefixd_build_info`; active controllers add
  quota gauges.
- **Handle `503` during sign-in and session restoration.** Keep the session
  cookie and check PostgreSQL before asking the operator to sign in again.
  After `503 storage_unavailable` at sign-in, check the current session before
  retrying. See [authentication storage failures](docs/how-to/upgrading.md#handle-authentication-storage-failures).
- **API error bodies now carry `code`.** `ErrorResponse` responses add a
  required snake_case `code` (and optional `details`) alongside the existing
  `error`, `retry_after_seconds` and `event_outcome` fields. The change is
  additive for callers that already parse those fields; callers may begin
  branching on `code`. Boundary rejections such as malformed JSON, unknown
  routes, wrong methods, oversized bodies, body timeouts and rate limiting now
  return the same JSON shape instead of an empty or plain-text body.
  Read config validation lists from `details.errors`, not top-level `errors`.
  Malformed correlation fields now get field-specific errors instead of an
  empty `400`.
  See [Error Responses](docs/reference/api.md#error-responses).
- **Send detector bodies without duplicate JSON keys.** An event, batch item,
  corroborator signal or Alertmanager, FastNetMon or generic webhook payload
  that repeats a key in any object, even inside `raw_details` or an unmapped
  vendor field, is now refused instead of keeping the last value. Single events
  and corroborator signals return `422 invalid_body`, a batch rejects only that
  item with `invalid_body`, and the signal adapters return `400`. Check
  integrations that build JSON by concatenation or merge vendor data into
  `raw_details`.
- **[Check detector sources and sizes](docs/how-to/upgrading.md#check-detector-sources-and-sizes).**
  A ban with a blank source, a negative `bps` or `pps`, a NUL character or an
  adapter event ID over 1024 bytes is now refused, with `400` or as a failed
  item. Detectors don't resend it, so fix the sender first.
- **Send operator and configuration text without NUL, and use certificates in
  mTLS mode.** A NUL in a mitigation reason, withdrawal or extension reason,
  safelist prefix or reason, VPN scope, automation reason or diversion reason
  now gets `400 validation_failed` naming the field, and nothing is stored or
  sent to the speaker. NUL in the mitigation `customer_id`/`victim_ip` filters,
  signal-group `vector` or corroborator cache `source` returns `400` instead of
  `500`. Unknown action logs record a fixed classification, never submitted
  text. Stored configuration text that reaches PostgreSQL or a mitigation
  reason refuses NUL at load, reload, `--check`, saves and preview drafts. See
  [configuration text](docs/how-to/upgrading.md#check-configuration-text-for-nul),
  [operator text](docs/reference/api.md#operator-text) and
  [mTLS password login](docs/how-to/upgrading.md#password-login-is-refused-in-mtls-mode).
  `POST /v1/auth/login` now returns `403 login_disabled_mtls` in mTLS mode
  without creating a session.
- **Check inventory keys with `prefixd --check`.** `inventory.yaml` now reports
  unknown keys at startup, reload and `--check` with the same warnings as the
  other configuration files. The warning names the full path by position, such
  as `customers[0].services[0].allowed_port`, and never the value. Unknown keys
  are still ignored, and a failed inventory reload still keeps the previous
  inventory. Run `prefixd --check --config /etc/prefixd` before upgrading. See
  [inventory keys](docs/how-to/upgrading.md#check-inventory-keys).
- **Read the diversion withdrawal marker.** `POST /v1/diversions/{id}/withdraw`
  errors now include `withdrawal`: `not_saved`, `unknown` or `pending`.
  `not_saved` means the controller refused before any durable write; `unknown`
  means the write's outcome is unconfirmed; `pending` means withdrawal intent
  was saved and completion is unconfirmed. Treat a missing marker as unknown.
  See [manual scrubber diversion](docs/reference/api.md#manual-scrubber-diversion).
- **Check [withdrawal answers](docs/how-to/upgrading.md#withdrawal-answers).**
  Only `200` means complete. `202` means saved but unconfirmed. Check
  `withdrawal` on errors: `not_saved` applies to this attempt only. Check
  state before retrying `unknown`, including a lost initial commit reply
  (`503 withdrawal_unknown`) or `500 mutation_outcome_unknown`. An inactive
  mitigation returns `400 mitigation_not_active`. Inspect every bulk item:
  `failed` counts only `not_saved`, not `pending` or `unknown`.
- **[Retry an unconfirmed logout](docs/reference/api.md#logout).** A failed
  session delete could return success in 0.30.0. Expect `503 storage_unavailable`
  or `500 internal_error`. The session may still be valid. A storage failure
  loading the session or user also returns `503` without a cookie change.
- **Allow gaps in historical records.** Older events have no [port coverage](docs/how-to/upgrading.md#record-event-port-coverage).
  Older mitigations have no [recorded policy decision](docs/how-to/upgrading.md#policy-decisions-and-migration-032)
  or reconstructed explanation. New detector mitigations report correlation
  at admission, not the group's current state. WebSocket mitigation messages
  can now carry that snapshot instead of `null`.
- **[Opt in to operations alerts](docs/how-to/upgrading.md#operations-incidents-and-migration-031).**
  Existing destinations receive no incident events until you set `operations: true`.
- **Expect new safelist status codes.** A safelist delete sent to a standby
  now answers `503` and leaves the entry; before, the standby deleted it. A
  safelist add or delete now answers `500` if its audit write fails, and the
  change rolls back. See
  [Remove from Safelist](docs/reference/api.md#remove-from-safelist).
- **Accept the new ban status `paused`.** Scripts that read the status of a ban
  or the outcome of an event must treat it as received and not acted on, and must
  not resend it.
- **[Run `prefixd --check` on `playbooks.yaml`](docs/how-to/upgrading.md#check-playbook-order-and-matchers).**
  Startup now refuses a playbook that an earlier one makes unreachable and
  applies every check the playbook editor applies. The shipped ICMP discard
  warns about a missing size floor but still passes. A `udp_amplification` event
  that falls back to `udp_flood` uses the `udp_flood` playbook's correlation
  thresholds. Before a downgrade, restore the earlier file or remove the
  playbooks that use the new `match` fields. Deleting only the fields makes a
  narrow playbook match every event of its vector.
- **[Check playbook correlation overrides](docs/how-to/upgrading.md#check-playbook-correlation-overrides).**
  Startup, reload and `PUT /v1/config/playbooks` reject `min_sources: 0` and
  non-finite or out-of-range `confidence_threshold` values. Use a finite score
  from 0.0 through 1.0.
- **[Review router session health](docs/how-to/upgrading.md#review-router-session-health).**
  Active enforced controllers with active non-dry-run mitigations now report
  `degraded` when any enabled router peer is not Established. Health detail
  adds `router_sessions` and a stable `reasons` list; `prefixdctl status`
  prints the reasons.
- **[Handle exit code 9 from `prefixdctl safelist add`](docs/reference/cli.md#add-to-safelist).**
  A safelist entry can be saved while `withdrawal_error` reports that covered
  rules were not all withdrawn. The command now prints the warning on stderr,
  lists withdrawn mitigation IDs on stdout, exits 9, and with `-f json` prints
  the response body. Inspect active mitigations before treating the address as
  clear.
- **[Check configuration symlinks](docs/how-to/upgrading.md#check-configuration-symlinks).**
  Startup now refuses a dangling link instead of using inline settings.
- **[Check webhook port formats](docs/how-to/upgrading.md#check-webhook-port-formats).**
  Map each port list to a single array of JSON integers before upgrading.
- **[Update detector clients](docs/how-to/upgrading.md#handle-awaiting_corroboration-in-detector-clients).**
  Handle `awaiting_corroboration` instead of `accepted` when a ban falls
  short of the group's confidence or source minimum.
- **[Allow incomplete health checks](docs/how-to/upgrading.md#update-monitoring).**
  Health detail can return `503` after five seconds, including authentication.
  Treat `speaker.scrubbers_unavailable: true` and `active_mitigations: null`
  as unknown. Shutdown logs now
  omit `active_mitigations` when the count is unknown;
  [update log parsers](docs/how-to/upgrading.md#update-monitoring) to treat a
  missing field as unknown, not zero.
- **Replace `mitigation.escalated` filters before upgrading.** Check both
  `prefixd.yaml` and `alerting.yaml`. If this was the only event, choose
  specific events or remove the destination. Clearing the list can enable
  delivery. [Upgrade steps](docs/how-to/upgrading.md#remove-escalation-filters).
- **Group Prometheus targets by fence domain.** When monitoring several
  POPs or speaker targets, set `fence_domain` on each scrape target before
  loading the [availability rules](docs/how-to/grafana.md#availability-alerts).
- **Check speaker monitoring.** VPN family and lease capabilities now report
  backend support, not successful RPCs. [Update log filters and health
  checks](docs/how-to/upgrading.md#after-0300).
- **Check enforced blackhole playbooks.** With no detector sources, a
  blackhole step now passes startup validation on rustbgpd with
  `blackhole.leased: true`, but save and reload refuse it with only FlowSpec
  leased. With unleased blackholes enabled and detectors listed, startup
  warns and `prefixd_blackhole_detector_unleased` reports `1` even when
  FlowSpec is leased.
- **Do not retry accepted VPN requests.** Preview can pass with the speaker
  offline. Creation can save intent and return `202` for later reconciliation.
- **Compose limits container logs with `json-file` by default.** Every service
  in `docker-compose.yml` now sets `driver: json-file` (`max-size: "50m"`,
  `max-file: "4"`; ~200 MB per service, ~1.6 GB per profile). The next plain
  `docker compose up -d` after updating the checkout recreates every service,
  including PostgreSQL and the speaker, so BGP sessions drop and routers lose
  all of the speaker's rules, leased or not, until prefixd announces them
  again; plan a maintenance window. If
  `docker info --format '{{.LoggingDriver}}'` is not `json-file`, add the
  `logging: !reset null` override (Docker Compose v2.24.4+) before recreating
  containers. See
  [Compose container log limits](docs/how-to/upgrading.md#compose-container-log-limits)
  and [Log size](docs/how-to/deployment.md#log-size).
- **Update matches on the old Unix socket refusal phrase.** The `cause` log
  field and the `RPC failed: Unavailable: …` error for a refused rustbgpd Unix
  socket now name the path, the failed check and the mode or UID instead of a
  fixed phrase. See
  [Unix socket owner checks](docs/reference/speaker-backends.md#unix-socket-owner-checks).
- **[Update lease state monitors](docs/how-to/upgrading.md#update-lease-state-monitors).**
  Health and `prefixd_injection_lease_state{state}` add `estimate_lapsed`
  and `unknown`. Only a complete speaker read can confirm `expired` for
  the held generation. Watch `lease_estimate_lapsed`, `lease_unknown` and
  the independent renewal-overdue gauge too. Adoption uses the speaker's
  remaining time, rounded up, which can exceed `lease_seconds`. An unanswered
  renewal can shorten the estimate.

### Security

- **parse5** — Updated 8.0.1 → 8.1.1, which fixes a denial of service through
  incorrect low-surrogate pairing (GHSA-wp8c-jm64-5g84, high). parse5 is used
  only by jsdom for dashboard tests; the dashboard image is not affected.
  `bun audit` reports no vulnerabilities.
- **[Check the Junos release before opening a FlowSpec session](docs/how-to/juniper.md#junos-flowspec-flaws-october-2026).**
  On 2026-10-14 Juniper published FlowSpec flaws that let a BGP neighbor crash
  the routing process, or run code on Junos OS (JSA112187, CVE-2026-101990,
  CVE-2026-102178, CVE-2026-101948, CVE-2026-101949). The Juniper guide now
  names the first fixed release in each branch instead of asking only for 21.2R1
  or later. The tested vJunos-router 25.4R1.12 is affected. The
  [vendor page](docs/reference/vendors.md#before-you-open-a-flowspec-session)
  lists what to check for other routers. prefixd itself is unchanged.

### Added

- **See which reports kept a rule alive.** `GET /v1/events?mitigation_id=`
  and `prefixdctl events list --mitigation-id` list the bans whose
  `outcome_mitigation_ids` contains one rule, newest first. A rule's full
  record has a folded **Reports that kept this rule** list with time, source
  and reported rate, read only when opened. Unbans, duplicates and refused
  bans never match. A refused ban that renewed an earned smaller rule is
  therefore not listed; its `outcome_reason` names that rule.
- **WebSocket frames are in the API description.** `WsMessage` and its incident enums are components on `GET /v1/ws/feed`; the frames themselves are unchanged.
- **[See which rules end first](docs/reference/api.md#open-attacks).**
  Report details link to the first 20 live rules of an attack and show each
  action and deadline. `GET /v1/events` returns them in `attack.rules`.
- **See when protection stops by itself.** Report details and the details of a
  rule show until when prefixd extends each live rule of an open attack, or why
  it does not and what to do. A stop within 15 minutes stands out in report
  details. The alert settings offer `attack.ending`.
- **[Check when a detector last called in](docs/reference/configuration.md#detector-heartbeats).**
  Opt in per source and send `POST /v1/detectors/heartbeat` with an ingest
  token. Set the longest gap on Detectors and see the last heartbeat beside
  the last attack report. Health detail, `prefixdctl status` and `doctor`
  show receipt and traffic ages. Doctor fails on silent detectors or stale
  traffic. Prometheus counts watches by state. Missing beats do not change
  rules.
  The [FastNetMon Community timer](docs/how-to/detectors/fastnetmon.md#community-heartbeats)
  checks the collector and optionally tracks NetFlow or sFlow progress.
  [Alertmanager Watchdog](docs/how-to/detectors/alertmanager.md) checks the
  notification path without sending attack reports.
- **[Get an alert when a detector goes silent](docs/how-to/alerting.md#when-a-detector-goes-silent).**
  A watched source that misses its longest gap, or whose traffic counters stop,
  opens the operational incident of its POP. `operations.degraded` names up to
  three sources, their limits and what to check, and the dashboard links to
  Detectors. After a restart or takeover the incident stays open until every
  watched source has checked in again. Destinations need `operations: true`.
- **See what changed while the live connection was lost.** After a reconnect
  the dashboard shows one message with how many rules were added or ended
  during the gap, linked to Rules. It follows the rule notification
  preferences and quiet hours. When the answer fails or is incomplete, the
  message only says that rules may have changed.
- **See the setup steps on a new install.** Overview and Live show what is
  left to connect until a first report is stored.
- **Turn off single-key shortcuts in display preferences.** Search still
  opens with Ctrl+K or Command+K. The dashboard announces the sign-in check
  and offers a retry if the controller cannot answer.
- **Open all matching rules or reports from dashboard search.** Source-only
  rules show the source prefix instead of just `any`. Rule details explain
  why a lifetime cannot be extended. Viewers can see which actions need an
  operator, and other warnings no longer hide the authentication notice.
- **[See attacks that outlive their rule](docs/reference/configuration.md#open-attacks).**
  With `reports_end: true` for a source, an attack stays open until its detector
  ends it. The Reports page and `GET /v1/events` show open attacks and whether
  their rules are live, `prefixd_open_attacks` counts them, and the new
  `attack.unprotected` alert names attacks without a live rule, partly refused
  attacks and `unknown` attacks, independently of `attack.ending`. New installs
  have the setting for `fastnetmon` and `alertmanager`; upgrades leave it off.
  The controller renews qualifying FlowSpec rules at half TTL and counts
  confirmed renewals and failed passes separately. A final automatic renewal can
  be shorter than `timers.min_ttl_seconds` when the automatic stop is closer; the
  minimum applies to the playbook TTL, new rules and operator extensions.
- **[See when an open attack's protection will stop](docs/reference/api.md#get-event).**
  `GET /v1/events/{id}` and `prefixdctl events show` show each live rule's
  `automatic_stop_at` in UTC and `renewal_blocked_reason` when renewal is
  blocked. The new `attack.ending` warning gives the stop in UTC, any reason
  renewal is blocked, and the action that works for the rule. It is due when at
  most 15 minutes remain to the automatic stop and at least half of the interval
  from the rule's start has passed. When the rule can still be extended, the
  text names its mitigation ID and says to extend the live enforced FlowSpec
  rule by ID; the attack age does not cap an operator extension. A rule at
  `guardrails.max_lifetime_seconds`, a blackhole and a dry-run simulation cannot
  be extended, so their text says what can be done after the rule stops. Each
  pass queues unprotected summaries first, then up to eight endings, earliest
  first. `attack.unprotected` is independent: it reports an attack with no live
  rule, a partly refused attack and an `unknown` attack once for that state,
  whether or not an ending warning applies or any destination subscribes to
  endings. A detector
  that still sees an attack after it closes must report it under a fresh ID, or
  a person creates a new rule after the rule stops. Add `attack.unprotected` and
  `attack.ending` to explicit alert `events` lists.
- **[Import inventory from NetBox 4.7](docs/how-to/netbox.md).**
  `prefixdctl inventory import netbox` previews tagged customers, prefixes,
  services and assets. `--output` publishes the file. Timers can reload
  additions, but removals require review and exit 13 until approved.
- **Download the systemd units with the binaries.** The `prefixd-linux-*.tar.gz`
  tarballs now carry `systemd/` with `prefixd.service` and the GoBGP and
  rustbgpd drop-ins. Releases through v0.30.0 do not include the units. The
  install contract checks that a newer tarball's units equal those at the tag,
  and the deployment guide directs local unit changes to drop-ins.
- **[Check whether a rule was exported to peers](docs/reference/cli.md#get-mitigation).**
  `prefixdctl mitigations get` prints the detail API's `export_evidence` in
  words: when it was read, how many Established sessions have the rule in their
  outgoing table, and each session that does not with its reason. No evidence
  yet, historical evidence and a speaker that does not report export have
  separate texts. `-f json` keeps the field as sent, including values this CLI
  does not recognize.
- **[Walk an attack from report to review](docs/cookbook/attack-to-review.md).**
  The new cookbook recipe follows one detector report through the rule, speaker
  and peer export evidence, extension, confirmed withdrawal, audit, address
  history, incident report, pending withdrawal and speaker-down recovery. Its
  [dated receipt](docs/reference/qualification/attack-to-review-2026-12-23.md)
  records the run on the rustbgpd profile with an FRR lab peer.
- **Protection loss review.** Reload reports addresses and customers gained
  and lost by family. Startup, health detail and `--check` warn about empty
  inventory and customers fully covered by the safelist.
- **[Find gaps in customer inventory](docs/reference/cli.md#inventory-coverage).**
  `prefixdctl inventory coverage --prefixes FILE` lists uncovered parts of
  announced IPv4 and IPv6 prefixes. The new `prefixd_events_not_owned_total`
  counter and [Prometheus warning](docs/how-to/grafana.md#bans-outside-customer-inventory)
  flag bans that matched no customer and created no rule.
  Chat and pager destinations now receive `event.not_owned` for these bans,
  grouped by detector and IPv4 /24 or IPv6 /48 for one hour.
- **[See who created or ended a mitigation](docs/how-to/alerting.md#who-created-or-ended-a-mitigation).**
  Chat shows who acted, for example `By alice (operator)`. Webhooks and
  incident details include `actor_type` and `actor_id` with searchable names.
  A retried withdrawal keeps the original requester.
- **[Search the full audit log](docs/reference/api.md#list-audit-entries).**
  `GET /v1/audit` and `prefixdctl audit list` filter by action, actor,
  recorded operation ID and victim address, and accept literal searches.
  Address searches include actions linked through the mitigation, such as
  withdrawal and expiry. Request `include_actions=true` for recorded actions.
  Searches wait up to the five-second read deadline, then return `503`.
  A rule's own audit trail doesn't wait for a search slot.
- **Review configuration changes before saving.** Playbook, alerting and
  correlation editors in the dashboard open one review dialog before sending a
  save. It names playbook mode, action, addition, removal and order changes;
  alerting destination, operational incident and event-filter changes; and
  correlation enabled state, thresholds, sources and adapter changes. Below
  that, it diffs the version the draft started from against the exact request
  body with three context lines and a **Show all lines** control. Secret values
  never appear: changed alerting secrets read `changed`, and headers and
  correlation HMAC `secret_env` values are masked. A playbook switch to
  observe runs its controller check first and shows the takeover confirmations
  in the same dialog. Editing, a reload or a new revision closes the dialog and
  keeps the draft; a save with no changes sends nothing and says so. See the
  [configuration guide](docs/reference/configuration.md#correlation).
- **[Observe a playbook before enforcing it](docs/reference/configuration.md#observe-a-playbook-before-enforcing-it).**
  Set `mode: observe` on a playbook to keep it out of every real decision.
  Before a switch to observe, prefixd names the playbooks that may take over,
  or that nothing may match, and lists the live rules that stay. A save needs a
  confirmation when a discard or blackhole playbook may take over, and moves
  one playbook at a time without other changes to enforced ones. The event
  preview shows what an observing playbook would send.
- **See what an observing playbook would have done with real attacks.**
  [`GET /v1/playbooks/observations/rules`](docs/reference/api.md#list-observed-rules)
  lists each rule it would have created or extended, or why it would have been
  refused, next to what prefixd really did. A background worker records this, so
  it cannot delay, change or refuse a real rule. prefixd keeps up to 200,000 rows
  and 30 days for each POP, up to about 400 MB. See the
  [connection budget](docs/reference/configuration.md#postgresql-connection-budget).
  New metrics: `prefixd_observed_rules_total`,
  `prefixd_observations_dropped_total` and `prefixd_observation_queue_length`.
- **[Compare observing playbooks with real decisions](docs/reference/api.md#observed-playbook-totals).**
  `GET /v1/playbooks/observations` shows which events each policy would have
  acted on by outcome, why it refused others, and how many new rules it would
  have added and for how long. The default window is seven days.
- **[Read reported attack rates over time](docs/reference/api.md#reported-attack-rates).**
  `GET /v1/events/rates` gives the `bps` and `pps` that detectors reported for
  the last 15, 30 or 60 minutes in 60 steps: the eight highest attacks, the rest
  added up and the total. A report counts until the next one, an unban or 15
  minutes. These are detector reports, not measured traffic.
- **Choose observe or enforce for a playbook in the dashboard.** In
  **Playbooks**, Admins choose **Mode** per playbook; new
  playbooks start at `observe` and every save sends `mode`. Operators and
  Viewers see the mode but cannot change it. The page counts observing
  playbooks, and the details of one show what it would have done.
  The YAML editor requires an explicit mode on every edited entry and warns
  when YAML promotes an observer or adds an enforced playbook. **Mitigate now**
  skips observing playbooks and says when only an observer matches, clears
  unedited playbook defaults when the match changes, and requires choosing an
  action when none is supplied. A confirmed save failure stays visible and a
  retry checks the switch again.
  A save that makes a second switch or changes another playbook is refused by
  the controller, and the dashboard shows that message and keeps the draft.
  The switch checks the takeover list first, shows what may take over, whether
  nothing may match, and the active rules recorded under the name with their
  expiry, and asks for a confirmation for each discard or blackhole takeover.
  A `takeover_unconfirmed` reply shows the new list and asks again; edits,
  reloads and new revisions clear the confirmation, and a check-time conflict
  keeps the draft with the save-conflict recovery. Switching to enforce explains
  that new reports only apply and shows the controller's coverage refusal. The
  sample preview lists observing playbooks separately after the real result; it
  marks a trial too large only when its rules exceed the 256-rule preview limit,
  and shows other refusals with their reason. The Administration **Status** tab
  lists observing playbooks; reload status reports observe switches and an
  incomplete switch list, and the correlation settings label observing
  overrides.
- **Test playbooks before you save them.** In **Playbooks**,
  Admins can [test a sample attack](docs/reference/configuration.md#test-playbooks-before-you-save-them)
  against their draft or the loaded playbooks. The panel shows the winning
  playbook, its rules and why the others didn't win. Operators can test the
  loaded playbooks. Nothing is saved or sent, and ingest checks again.
- The dashboard's playbook, alerting and correlation editors no longer
  overwrite another person's save. After a conflict, or when a newer version
  arrives during an edit, saving stays off and the newer version is shown
  beside the draft, which can be copied before the newer version replaces it.
  Editors lock while a save runs, and the dashboard asks before its own links,
  shortcuts or sign-out drop unsaved changes.
- **[Connect Kentik with a Custom Webhook](docs/how-to/detectors/kentik.md).**
  The recipe maps one incoming destination-IP host alarm through the generic
  webhook adapter with a bearer header, filters active alarms only so a cleared
  alarm cannot become a ban, and starts in dry-run.
- Pipe `prefixdctl mitigations list --router-check` into
  [`prefixd-router-check --rules -`](docs/reference/cli.md#prefixd-router-check)
  to check live intent in the controller's POP by mitigation ID. Incomplete
  pages and stale lists fail without a router verdict.
- [Check Junos installation](docs/how-to/juniper.md#check-udp-discard-with-prefixd-router-check)
  with the standalone `prefixd-router-check` binary. It compares exact UDP
  host discard rules with read-only route and filter observations on
  vJunos-router 25.4R1.12. It [counts disjoint rules](docs/reference/cli.md#prefixd-router-check)
  from the same peer, including shipped ICMP discards and police rates.
  Only UDP discards get installation verdicts. Overlapping active rules
  give `unknown`.
- **[Connect Wanguard 9 with a signed webhook](docs/how-to/detectors/wanguard.md).**
  The recipe uses the generic webhook adapter for one incoming victim host in
  dry-run, documents the Wanguard action settings and a signed sample request,
  and explains the ban-only, TTL-only scope and the confidence threshold.
- **[Try prefixd with FastNetMon Community on one machine](docs/tutorials/fastnetmon-starter.md).**
  `docker-compose.fastnetmon.yml` adds FastNetMon Community to the local stack
  in dry-run, with no router. `scripts/fastnetmon-demo.sh` sends a synthetic
  flood and shows the event, the rule and FastNetMon's own unban withdrawing
  it. The normal stack is unchanged unless you select the file.
- A `possible late add` warning names the matching withdrawal when an
  unknown leased rustbgpd FlowSpec rule matches a completed withdrawal or
  expiry. The rule stays in the unknown count. See
  [how to check it before manual removal](docs/how-to/troubleshooting.md#possible-late-flowspec-add).
- Operators and Admins can [preview a detector event](docs/reference/api.md#preview-an-attack-event)
  against the loaded playbooks, or
  [a draft before saving it](docs/reference/configuration.md#test-playbooks-before-you-save-them),
  with `POST /v1/events/preview` or `prefixdctl events preview`. A draft gets the
  same checks as a save. Nothing is saved or announced. Policy and current checks
  only. Ingest checks again. The report's `disallowed_dst_ports` and
  `disallowed_protocol`, the dashboard and `prefixdctl` list the sample's
  destination ports that the service's allowed UDP or TCP ports in the inventory
  leave out. The dashboard and `prefixdctl` explain a sample refused because none
  are allowed.
- In **Playbooks**, edit [match criteria](docs/reference/configuration.md#match-criteria)
  and move playbooks up or down. The first match wins. Switching between the
  form and YAML keeps unsaved values.
- **Choose playbooks by detector, customer and attack size.** `match` accepts
  `source`, `customer_id`, `service_id`, `min_pps` and `min_bps`. Every field
  set must match, and the [first match in file order](docs/reference/configuration.md#match-criteria)
  wins. Customer and service come from the inventory, never from detector
  labels. An event without a measurement never reaches a floor. A larger event
  does not change the action or rate of an active rule with the same match; a
  blackhole is added as a separate rule. The recorded
  decision and `prefixdctl mitigations get` show the matched values. Startup,
  reload, `--check` and `PUT` warn about a `discard` or `blackhole` playbook
  that answers any size of attack, and about customers and services the
  inventory does not contain. Mitigate now skips playbooks that set these
  fields and prefills from the first general one.
- **Read events, the audit log and signal groups from the CLI.**
  `prefixdctl events list`, `audit list`, `signal-groups list` and
  `signal-groups show` print tables or JSON with the filters the API has.
  They and `mitigations list` accept `--cursor` to continue from a page and
  `--all` to read every page. Each page is checked before it prints and must
  arrive within 120 seconds, including for a plain `mitigations list`. If a
  later page fails, `--all` exits nonzero and says the output is incomplete. See
  [CLI history](docs/reference/cli.md#history).
- **[API token expiry alerts](docs/how-to/grafana.md#api-token-expiry-alerts)**
  warn 14 days before expiry and flag recently used ingest tokens that have
  expired. A separate warning covers missing or stale samples. The counts
  expose no credential identifiers.
- **See API tokens that are about to expire.** Administration → API tokens
  labels tokens that expire within 14 days, and expired tokens that were
  recently used, with the exact expiry and last use. Expired ingest tokens in
  recent use come first, since their detector may be locked out. A count above
  the table ignores the creator filter. The table refreshes every minute, and a
  failed refresh marks the list stale. The setup commands in the dashboard and
  docs no longer overwrite an existing token file. See
  [API tokens in the dashboard](docs/how-to/deployment.md#create-api-tokens).
- **Watch a FlowSpec rule reach FRR on the local Compose stack.**
  `docker-compose.lab.yml` adds one FRR peer to either quickstart profile
  without editing the shipped configs or publishing BGP on the host. See
  [the FRR lab overlay](docs/how-to/frr-lab.md). This is control-plane
  evidence only; FRR receiving a rule does not prove traffic is filtered.
- **The Overview health strip expands per-peer BGP session state for every
  operator role.** The new authenticated `GET /v1/health/peers` projection
  reports peer address, FSM state, administrative state and optional session age,
  while keeping observation unsupported, observation error, a successful empty
  list and stale data distinct. Peer session health is not mitigation
  enforcement evidence. See
  [peer sessions](docs/reference/api.md#peer-sessions-authenticated).
- **The dashboard shows why the policy engine chose an action.** Hover over
  or focus **View mitigation details** in the list for the reason. The
  **Decision** card shows the selected playbook, step, rule, fallback and
  correlation evidence at admission. It distinguishes an unreadable record
  from an older mitigation with only current signal group data.
- **[Rotate an API token](docs/reference/api.md#rotate-api-token)** with an
  Admin session. The replacement keeps the same scope, source and POP. Save
  its secret when issued and revoke the original after switching clients.
  The original expiry still applies. In **Settings → Access → API tokens**,
  choose **Rotate** to review the bindings, name and replacement expiry.
  The dialog shows the new secret once and never revokes the original.
- **See why a detector mitigation took its action.** [Mitigation detail](docs/reference/api.md#get-mitigation)
  and `prefixdctl mitigations get` show the original playbook, rule, port
  group, fallback and correlation evidence, even after withdrawal. List rows
  and WebSocket mitigation messages carry a `policy_decision` summary. An event
  that extends a mitigation under another playbook names both playbooks. A
  decision this controller cannot read has `status: "unreadable"` and never
  blocks expiry, withdrawal or reconciliation.
- **See who created a local account.** Admin → Users and `prefixdctl operators
  list` show the recorded creator or **Not recorded**. The audit log now
  records when directory sign-in creates an account or restores one after
  deletion. [Reset passwords when removing access](docs/how-to/oidc.md#remove-access)
  even if the audit log shows no password change.
- **Tell main and release builds apart.** `prefixdctl status`, the dashboard
  and authenticated health detail show the controller's build channel, short
  commit and dirty state when known. `prefixdctl version` describes the local
  CLI. [Identify the running build](docs/how-to/upgrading.md#identify-the-running-build)
  before reporting a problem.
- **See why a router peer is disabled or held down.** Health detail, doctor,
  `prefixdctl status`, `prefixdctl peers` and the dashboard distinguish a
  rustbgpd operator disable from a configuration disable and identify prefix
  and crash latches. [Administrative state](docs/reference/api.md#health-detail-authenticated)
  is separate from the BGP session state. Doctor exit codes are unchanged.
- **Check FlowSpec bring-up without announcing a route.** `prefixdctl doctor`
  and `GET /v1/doctor` report controller ownership, lease health, peer sessions,
  family negotiation and export evidence. Use `--expect-peer` to catch missing
  peers. Exit 10 means a failed check; 11 means incomplete evidence without a
  failure. [Doctor](docs/reference/cli.md#doctor) does not prove enforcement.
- `GET /v1/speaker/routes` and `prefixdctl --format json speaker list-routes`
  now include `read_at`, the controller time when the speaker read began.
- **Monitor delivery, BGP sessions and quota headroom.** `prefixd_build_info`
  reports the running package version on active and standby scrapes. Active
  controllers publish `prefixd_quota_usage` and `prefixd_quota_limit` for
  FlowSpec and blackhole POP/global budgets, plus `prefixd_quota_read_ok` and
  `prefixd_quota_last_success_timestamp_seconds`, from one bounded concurrent
  read every 15 seconds using admission's predicates. The shipped rules add
  webhook delivery failures and drops, BGP session down on an active enforced
  controller with a fresh error-free observation, quota near-limit warnings
  and event-rule quota refusals. See
  [metrics](docs/reference/api.md#self-observability-and-quota-series) and
  [alert rules](docs/how-to/grafana.md#operational-alerts).
- **Operational incidents in health, the dashboard and the WebSocket feed.**
  The active enforced controller records one durable incident per POP for
  withdrawal, speaker observation and reconciliation degradation, with
  hysteresis and failover adoption. Health detail adds `operations`, the
  WebSocket feed adds `operations_incident`, the dashboard shows the active
  causes in the controller banner and Admin Status, and notification
  preferences accept `operations.degraded`/`operations.recovered` mutes.
- **[Send operational incidents to alert destinations](docs/how-to/alerting.md#send-operational-incidents).**
  A destination with `operations: true` receives `operations.degraded`
  (warning) when an incident opens or its causes change and
  `operations.recovered` (info) when it resolves. PagerDuty and Opsgenie key
  both on the incident ID, so recovery resolves the incident that degradation
  opened. The generic webhook adds `incident_id`, `causes`, `causes_text`,
  `opened_at` and `resolved_at`. Event filters don't select these events and
  refuse their names. The dashboard editor has an **Operational incidents**
  checkbox. Delivery is at most once.
- **See gaps in destination port coverage.** `GET /v1/events`, IP history
  and the duplicate ban's `409` `event_outcome` now include `port_coverage`.
  The dashboard flags partial admissions and admission errors. Event details
  list `omitted`, `refused` and `unknown` ports in detector order.
- **[Verify a signed upgrade before changing the host](docs/how-to/upgrading.md#verify-before-upgrading).**
  `prefixdctl update verify` checks a release online or offline with cosign
  3.1.6 and reports the signed path, image digests and local Compose evidence.
  It prints manual steps without replacing containers.
- **Pause automatic mitigations at one POP.** When a detector sends bad data, an
  Admin can [stop new automatic mitigations](docs/reference/api.md#automation-pause)
  through `POST /v1/automation/pause` without a restart. Detector bans on every
  route are stored with the outcome `paused` and create or extend nothing.
  Unbans, expiry, reconciliation and manual actions continue. The pause needs a
  reason, is in the audit log, holds across restarts and failovers and ends only
  with `POST /v1/automation/resume`. Read `GET /v1/automation/review` first: an
  attack that is still running under a paused event ID does not come back by
  itself. Health detail and `prefixdctl status` show the pause, the Events page
  shows paused bans and can filter them, `prefixd_automation_paused` reports it,
  and a new alert fires after 30 minutes.
- **[Check the running schema version](docs/how-to/upgrading.md#check-the-running-schema-version).**
  Authenticated health detail and `prefixdctl status` report the applied and
  expected migration versions, including on standby. A mismatch or unknown
  applied version degrades active health without changing readiness.
- **Warn when a manual rule protects an unowned address.** Manual FlowSpec
  previews, global and VPN-scoped, add an optional `warning` when a single
  destination address belongs to no customer; creation still succeeds and its
  `create` audit entry records `destination_owned: false`. Owned destination
  rules, including detector rules, record `destination_owned: true`;
  source-only VPN rules omit it. Unmanaged CIDRs remain refused.
  `prefixdctl mitigations create` prints the warning before creating, and the
  manual form requires confirmation before creating a warned rule or a global
  rule whose ownership check is unavailable; a fresh admission check clears an
  earlier pending confirmation.
- **Distinguish split rules in the dashboard.** The overview and mitigation
  list show the first three destination ports and the number of remaining
  ports. Open a mitigation for the full list. The mitigation CSV export adds
  `dst_ports` and `src_ports` columns at the end.
- **Report router session gaps in health.** `/v1/health/detail` adds
  `router_sessions` from the existing fresh bounded peer read and a stable
  `reasons` list for every degraded condition. Active enforced non-dry-run
  mitigations with any enabled peer not Established degrade health; disabled
  peers are excluded and latch states are named. The dashboard banner and
  `prefixdctl status` show down routers and "No router session established";
  stale export evidence after a listed peer leaves Established uses the
  existing historical degradation treatment. No new speaker read or paging
  alert rule is added.
- **Expire rules close to their TTL.** While active, a one-second expiry check
  withdraws this POP's due rules from the speaker without a full
  reconciliation. Normally they are withdrawn from the speaker within about two
  seconds; a running pass, lock, database or speaker can delay it. A failed
  read or delete pauses the check until the next pass, and standby does not
  check. See [timers](docs/reference/configuration.md#timers).
- **Monitor withdrawal delays and stalled reconciliation.** The
  [operations dashboard and Prometheus alerts](docs/how-to/grafana.md)
  wait for a sample after the first pass before paging on old withdrawals.
  During shutdown, a separate alert reports a stalled drain. Slow failed
  passes still count toward repeated failures. Export evidence errors alone
  no longer count as failed passes.
- **See pending withdrawals.** The dashboard, API and `prefixdctl` show when a
  withdrawal is saved but not confirmed yet ("Withdrawal pending since").
  Mitigation list and detail have a new `withdrawal_pending` field; its actor
  and reason need the Operator role. `status=withdrawing` lists these
  mitigations, and `/v1/health/detail` reports their number and oldest age.
  `prefixdctl` now escapes control characters in stored text.

### Changed

- **[Handle late retries of interrupted bans](docs/how-to/upgrading.md#late-detector-reports).**
  With `reports_end` on, `police` and `discard` deadlines count from first
  receipt. A retry that cannot fit the full TTL returns `attack_age_exceeded`
  instead of creating or extending a rule.
- **An unban leaves a rule that another open attack still needs.** With
  [`reports_end`](docs/reference/configuration.md#open-attacks) on for any source,
  the first of two attacks on one rule no longer ends the rule for both, and the
  last one withdraws it whichever came first. The answer names the kept rules in
  `kept_mitigation_ids`; `GET /v1/events`, `prefixdctl events list` and the
  dashboard show them. A resend that is still admitted repeats the stored decision.
- **An unban decides on its rules after it has locked them.** A rule that was
  linked or changed while it waited is decided as it is then, where the answer was
  `409` or the rule was left behind.
- **prefixd uses jiff instead of the unmaintained chrono for times.** The stored
  instants, expiry and leases do not change, and there is no migration. See the
  [upgrade guide](docs/how-to/upgrading.md#time-text-and-input) for the time text
  and input that do. chrono stays in the build only for `openidconnect` and
  `oauth2`, so the RUSTSEC-2026-0543 exception stays too.
- **Changes can show older audit entries beyond the first 1,000.**
  The first page updates automatically. After **Load more** adds older entries,
  **Show latest changes** returns to the live list. For withdrawals and expiries that took
  at least five seconds, the rule timeline shows the request time and actor
  alongside the completion time. It also shows both actions in an escalation
  and distinguishes leftover route cleanup from a requested withdrawal.
- **A controller restart on Compose refuses reports for about 5 seconds, not 30.**
  prefixd answers new reports with `503` while it drains, so that a load
  balancer can move traffic away. The shipped `configs/prefixd.yaml` and
  `configs/prefixd-gobgp.yaml` now set `shutdown.drain_timeout_seconds: 5`,
  because the stack has no load balancer. Existing installations keep their own
  file; set the same value there unless a load balancer checks `/v1/ready`. The
  default without the setting stays 30.
- Inventory and IP history no longer return `policy_profile`. The dashboard
  no longer displays or searches it. The setting never affected mitigation.
- **The prefixd bat is the logo of the dashboard** and its browser icon.
- **The dashboard has a new look, menu and main page.** The menu at the side
  has **Overview**, **Rules**, **Attacks**, **History**, **Playbooks** and
  **Settings**. A click on an empty part of it, or the button in the top bar,
  folds it to icons; on a phone it opens as a drawer. The main page has two
  views, **Overview** and **Live**; the browser remembers the last one, and
  `/?view=live` opens Live directly.
  - Both views list what needs a person first: rules that are missing in the
    speaker or not removed, attacks that wait for another detector, and attacks
    whose rule failed, was refused by a limit, had a conflict or came while
    automation was paused. If that could not be read, the page says so.
  - **Overview** has the reported traffic, the attacks, the active rules and
    the connected routers as numbers, a chart by attack, and a table of rules.
    **Live** has the traffic across the whole page with a
    marker for each added rule, a card for each attack, and the rules on a time
    line.
  - **Wall mode**, a button on **Live** or `/?view=live&wall=1`, shows Live on a
    whole screen in letters that can be read from across a room, and can stay
    open for weeks. It has no menu and nothing on it changes anything. When the
    connection is lost, data is old or the session has ended, it says so across
    the screen, and it loads itself again after an upgrade.
  - A click, or `J` and `K`, opens the details of a rule beside the list with
    everything that its own page shows. `Enter` opens that page and `W`
    withdraws the rule.
  - The chart shows the rates that detectors reported. If the loaded reports do
    not cover the whole time, the chart is shorter and says where it begins. The
    charts for 24 hours and 7 days and the activity feed are gone from the main
    page; **History → Reports** has all reports.
  - One line under the top bar shows the most serious controller warning on
    every page, and how many more there are. It now also says that automation is
    paused, who paused it and why, or that the state is unknown. The connection
    status opens the state of the speaker, routers, database and automation.
  - Old links keep working. Signal groups are now **Attacks**, events, the audit
    log and the address history are in **History**, alerting is **Settings →
    Alerts**, and the running settings, the speaker and its peers are in
    **Settings → System**.
- **Reports, Changes, One address and Attacks have the new look.** Each is one
  list, newest first, with one row of filters and the details beside it, as in
  Rules. On a phone the table becomes rows of two lines.
  - The filters are in the address of the page, so a reload, Back and a shared
    link keep them. One click clears them. Old links keep working.
  - **Load more** replaces page numbers, up to the newest 1,000 rows, and the
    list says when there are older ones. Every refresh reads all shown rows
    again, so a late row or a changed result appears: every 5 seconds for up to
    100 rows and every 15 for more, and always every 15 in **Changes**. Loading,
    nothing there, nothing for these filters, a failed read and old data each
    look different.
  - **Reports** names every outcome. For an outgoing attack it shows the rate
    that the address sends, and the details show both directions.
  - **Changes** lets the controller filter, so a search covers the whole audit
    log and not only the loaded page. The columns can no longer be sorted.
  - **One address** shows reports and rules in one list, up to 1,000 of each,
    and says when there can be older ones. A link to a rule or report of another
    address says so instead of showing it here.
  - The CSV files have new columns after the old ones: `action`, `direction`,
    `outgoing_bps` and `outgoing_pps` for reports, `victim_ip` and `reason` for
    changes.
- **The page of a rule looks like the other pages**, and says the same as the
  details beside the list. State, facts and rate come first, then what is
  proven, the export to each peer, what happened, why the rule was added, and
  the rule in full. After a failed refresh, what was read before no longer
  counts as proof of now. Each rule and each attack is judged by the read
  that it comes from: another rule of the same report, or a rule in the history
  of an address, reads **Out of date** when that read failed, and not when only
  another one did. A rule that has ended stays ended.
- **Open attacks show in more places.** The history of an address and the details
  of a customer and of a detector say when an attack is still open and whether it
  has a rule. The form to protect an address says that it ends the open attacks
  on it at every location.
- **The dashboard has one word for each thing.** A mitigation is a rule, a
  signal group an attack, an event a report and a source a detector on every
  page. What could not be loaded, could not be read again, is not known or is
  empty reads the same everywhere.
  When a read gets no answer, what was read before stops counting as current
  within a minute, before the request itself fails: reports, attacks, rules in
  the search, diversions, scrubbers, protected addresses and detectors.
  A page that comes back into view, or is opened again, waits 3 seconds for the
  answers before it says that something could not be read.
- **Messages about rules are one low line** that goes away after 5 seconds, one
  for all rules at a time, with the address of a rule that ended. A rule that
  is only extended, as each further report does, raises none.
- **Rules is one list like the others**, with the details beside it.
  - The filters for status, customer and location are in the address of the page.
    Without a filter the list shows every rule that can still be in effect, so
    also one that is being removed; its number is the one in the menu. Old links
    keep working.
  - **Add by hand** has the custom rule and the blackhole.
  - Up to 100 rules can be selected and withdrawn together, also after **Load
    more**. The buttons of a single rule moved from its row to its details, and
    the five states of evidence are there under **What is proven**.
  - Links from a customer, a playbook or a report open the rules of any status.
- **A filter in the address that a list cannot use shows no rows.** An invalid
  search in a link to Rules showed and exported every active rule. An unknown time
  or **Show** choice did the same on Reports, Attacks, Changes, Customers, Access
  and the history of an address. A search that is too long only because of its
  spaces did so after a moment. The page now says why it is empty.
- **Playbooks has the new look.** The list shows the playbooks in the order they
  are tried, each with the attack it answers and what it does, in one line.
  - The details of a playbook open beside the list and have their own address.
    They show its conditions, all steps and links to reports and rules for that
    kind of attack. Rules, reports and attacks link to the playbook.
  - An observing playbook shows
    [what it would have done](docs/reference/configuration.md#observe-a-playbook-before-enforcing-it)
    in a selected time: reports, rules, addresses and reasons for a refusal.
    Records of earlier settings under the same name are listed apart.
  - The form shows the usual fields first. More conditions and later steps open
    on demand. Every check, confirmation and message of a save is the same.
  - **Test a report** opens beside the list or the form.
  - **Settings → Alerts** is no longer a tab of this page. Old links keep
    working.
- **Detectors and Alerts have the new look.** Both are a list with the details
  beside it, and each detector and destination has its own address.
  - **Detectors** is one page instead of three tabs. It shows for each detector
    the last report, how many came in 24 hours, how much it counts, and whether
    it reports outgoing attacks. A detector without reports, one with its
    webhook off and one that reports without being set up look different. A
    failed read says **Not known**.
  - The details show its last reports, the playbooks that ask for it, how it is
    connected and the guide for that. For a detector that only confirms others,
    an Admin sees the signals that wait for an attack.
  - What detectors need together is one sentence, such as **Two detectors must
    agree within 5 min**. The form shows it for the numbers that are typed.
  - **Alerts** shows for each destination which news it gets, in words with the
    event names beside them. An event that the dashboard does not know is shown
    by its name and can be cleared.
  - A secret field is empty and says that a secret is set. Leaving it empty
    keeps the secret.
  - **Send a test message** says how many destinations get it and that it can
    page someone. The answer stands at each destination. The controller keeps no
    record of deliveries, so the page does not say that an alert arrived.
  - A refused save shows each reason at its field.
- **Customers, Protected addresses and Scrubbers have the new look.**
  - **Customers** answers whose an address or a prefix is: the customer, the
    service, or that nobody owns it and what that means. The list shows for each
    customer its prefixes, its active rules and its last report. A customer
    without prefixes and reports about addresses that nobody owns stand out.
    Inventories with thousands of customers stay fast.
  - **Protected addresses** is no longer a tab of **System**. It answers whether
    an address is protected, and by which entry. The form names the live rules
    that a new entry withdraws and those that stay, or says that this is not
    known. Removing an entry says what is possible after it.
  - **Scrubbers** shows what is diverted first, with the customer, who started
    it and why, and what happens next. Each state has its own words, and an
    unknown one is shown as unknown. **Divert traffic** opens the form. Its
    checks and its confirmation are the same as before.
  - The rules that the speaker holds moved from the inventory page to
    **System**, below the running settings.
- **Access and System have the new look.**
  - **Access** is one page for people, directory accounts and API tokens. It
    names the tokens that are about to expire or that expired in use, and
    **Show** lists who can change rules or what has no use recorded for 30
    days. The search also finds what somebody created.
  - The details of a person say what the role may do, how to take the access
    away, and which tokens that person made; those keep working after the
    account is deleted. Rotating and revoking a token moved to its details.
    Every confirmation, role check and one-time secret is the same.
  - A lost answer to adding or deleting an account, to a new password or to
    creating a token is called unknown, not failed. For a token, the dialog
    names the one to look for and revoke, because its secret is lost.
  - **System** answers whether the controller works, what it may do (mode,
    automation, location), and which speaker and routers it has. Routers are one
    list with the problems first and how long each session is up. Whatever could
    not be read says **Not known** or that the read failed.
  - The last reports of a detector and the search say what came of each report,
    also for an outgoing attack and an address that no customer owns.
- **Clearer forms to add a rule.** **Add rule**, the custom rule and the
  blackhole say in plain words what will be added, for how long, and what
  happens to the traffic. **Mitigate now** is now **Add rule**.
- **Dashboard shortcuts.** `/` opens the search as well as `Ctrl K`, `n` opens
  the rule form on every page, and `g s` and `g y` open Scrubbers and System.
  `Ctrl B` is gone; the button at the left of the top bar folds the menu.
- **The withdrawal dialog names the address and says what withdrawing does.**
  Its buttons are now **Withdraw rule** and **Keep rule**. Dashboard errors and
  warnings stay on screen until they are dismissed.
- **Compose ships rustbgpd 0.89.1.** After a planned speaker restart with
  Graceful Restart on, a removed FlowSpec rule or blackhole no longer stays at a
  slow or reconnecting router until the restart wait ends. prefixd still starts
  on 0.88.0, and CI tests both versions.
- **A corroborated signal group admits only the playbook it passed under.** An
  event that selects another playbook must pass that playbook's own
  [thresholds](docs/reference/configuration.md#match-criteria).
- **An attack that grows keeps the police rule it already earned.** While a
  playbook for larger attacks waits for corroboration, the source's own rule
  from a smaller size is renewed instead of expiring, if
  [current policy would still produce it](docs/reference/configuration.md#match-criteria).
  The event answers `extended` with a `reason` that names both playbooks.
- **Dashboard toolchain uses Bun 1.5.0.** `packageManager`, both CI Bun pins,
  both `oven/bun` images (pinned to their exact registry digests),
  `CONTRIBUTING.md` and the deployment baseline move from 1.4.5 to 1.5.0. The
  committed `frontend/bun.lock` needs no change and dependency versions stay the
  same. The built-in Vitest-compatible `bun test` runner is not adopted yet;
  `bun run test` still runs Vitest.
- **`correlation` on detector mitigations is the admission snapshot.**
  Mitigations admitted since migration 032 report the group's confidence and
  sources as they were at admission, with `corroboration_met: true`, instead of
  the group's current values. `mitigation_updated` and the other WebSocket
  mitigation messages now carry `correlation`; before, it was `null`. Detail no
  longer rebuilds `explanation` for older correlated rows, so it is `null`
  there. A recorded explanation names at most eight sources, one entry each.

- **Reconciliation reads rustbgpd export evidence in batches.** FlowSpec and
  blackhole walks share the same 10-second budget, and each walk is sized to
  one 1,000-row page from the configured peer count, so a large peer roster
  still refreshes evidence every pass. Log parsers should use the
  [export summary fields](docs/reference/speaker-backends.md#export-evidence)
  instead of per-rule `prefix`, `kind`, `reason` and `error` fields. A failed
  walk's `export_evidence.error` now names `BatchListPathExportDispositions`
  or `BatchListFlowSpecExportDispositions` and applies to every key of that
  walk, up to 1,000.
- **The dashboard, CLI and FastNetMon script use API error codes.** The
  dashboard shows readable errors instead of raw responses. The CLI keeps its
  exit codes. The CLI and dashboard report a withdrawal as not saved only for
  the controller's confirmed refusal codes, now including
  `conflict_active_mitigation`; any other code is an unknown outcome. The
  controller sends `withdrawal: "unknown"` for a refusal code outside that
  set. A refused admission preview keeps its check and reason for any coded
  client refusal. A failed diversion withdrawal with no clear answer shows an
  unknown outcome. Every diversion-withdraw error carries a server-set
  `withdrawal` marker (`not_saved`, `unknown` or `pending`); the dashboard and
  CLI read it instead of guessing from `fence_lost` or
  `conflict_scrubber_state`. `prefixdctl doctor`
  gives the credential hint only for a bare 401 or 403 or a matching
  authentication code, and still never prints the response body. FastNetMon
  retries `rate_limited` with a wait capped at 15 seconds by default and stops
  on HTTP errors without a recognized retry code.
- **Lifecycle database timeout logs distinguish client deadlines from pool
  timeouts.** When the client runs out of time during checkout or while
  setting up read, write or idle limits, the log reports `cause=client_deadline`.
  A timeout from the pool still reports `cause=pool_timeout`.
- **Decode errors no longer include submitted values.** FastNetMon,
  Alertmanager and every JSON request body name the field, path and decode
  category instead.
- **Detector bodies refuse a duplicate key at any depth.** `/v1/events`, each
  `/v1/events/batch` item, corroborator signals and the Alertmanager, FastNetMon
  and generic webhook payloads refuse a repeated object key instead of reading
  the last value, such as a second `action` or `status`. This covers
  `raw_details`, unknown members and vendor payload fields that no mapping
  reads. A duplicate in one batch item refuses only that item.
- **Route-specific failures use the same error codes.** Failed batch,
  signal and bulk items include a `code` without changing aggregate statuses.
  Refused or unavailable previews, scrubber and report errors and unavailable
  readiness, automation and health-detail responses also identify the cause.
- **Alert and quota refusal counters start at zero per bounded label set.**
  `prefixd_alerts_sent_total{status="error"}` and
  `prefixd_alerts_dropped_total` are exported at zero for every destination
  type, and `prefixd_event_rule_quota_rejections_total` at zero for bounded
  quota, match-kind and action combinations, so the first failure or refusal is
  visible to `increase()`.
- **API errors carry stable machine-readable codes.** `ErrorResponse` gains a
  required `code` from the OpenAPI `ApiErrorCode` enum and optional `details`;
  conflict, unauthorized and forbidden errors carry typed causes so rewording a
  message cannot change its code, `standby` and `fence_lost` are distinct `503`
  codes, and every empty or non-JSON error body on `/v1` uses the JSON boundary
  shape while preserving its status and headers. A status-only error gets the
  generic code for its status, such as `authentication_required`, `conflict`
  or `internal_error`, never a guessed cause. Framework rejection detail is
  bounded in `details.reason`. Guarded scrubber window issuance and guarded
  deletion check the request's fence turn before calling the speaker, so a
  request whose tenure ended answers `503` `fence_lost`, not `standby`, even
  after the controller regains the fence, and sends nothing. See
  [Error Responses](docs/reference/api.md#error-responses).
- **`prefixdctl update verify` compares running mounts and network mode.**
  Running containers must match the rendered Compose volume and bind sources,
  targets, read-only mode and network mode, and a bind that shadows
  `/usr/local/bin/prefixd` is reported as drift. Bind sources are compared by
  their physical host path, so a symlinked checkout is not drift. A test pins
  the exact release-claim flags the verifier passes to `cosign verify-blob`.
- **One evidence ladder for each mitigation.** The dashboard Overview, mitigation
  list and detail page now show stored intent, sent-to-speaker, speaker
  observation, export and router-enforcement evidence separately; unsupported
  observations read `Not reported` and failed observations read `Unknown`, and
  router enforcement reads `Not confirmed by the router`. An active row is
  stored intent: it is stored before the announcement and stays active when
  the announcement fails. So `Sent to speaker` reads `Not reported` for live
  enforced rows. `Seen in speaker RIB` reports a rule with the same match and
  action in the speaker's local inventory (the owner is not checked); it is
  compared only with live enforced rows on this controller's POP, and reads
  `Not yet` until a speaker read sent after the row's current version arrives. Export `committed` reads `Committed
  to peer (Adj-RIB-Out)`; the peer can be a route reflector. The dashboard and
  `prefixdctl status`, `mitigations list` and `mitigations get` label live rows
  `active intent; not confirmed by the router`, or `dry run; nothing sent`;
  `-f json` is unchanged. See
  [export evidence](docs/reference/api.md#get-mitigation).
- The release checklist now requires a [one-way restore drill](docs/how-to/upgrading.md#one-way-restore-drill)
  for migrating releases. It checks for lost withdrawals, detector event IDs,
  token revocations and automation pauses when restoring a backup.
- **Unowned-address warnings no longer promise creation.** The manual preview
  warning now says only that the address belongs to no customer in the
  inventory, and a refused preview offers no `Create anyway` confirmation.
  Editing the form clears a pending confirmation, and a global preview that
  stops after ownership is known says admission checks could not finish.
- **[Detector responses](docs/reference/api.md#ingest-attack-event) explain why a ban awaits corroboration.**
  The new `reason` gives the group's value and minimum for each unmet threshold
  and says when the detector sent no confidence or a generic webhook mapped a
  score prefixd could not use. HTTP codes have not changed.
- **Retention-only peers no longer affect `prefixd_bgp_session_up`.** The
  scheduler excludes retention-only neighbor rows from its peer observation,
  matching health.
- **Detector bans can now create several rules instead of failing with `422`.**
  prefixd [splits the first eight distinct service-allowed ports](docs/reference/api.md#destination-ports-and-splitting)
  and divides the police rate across the rules. [Review quotas and alerts](docs/how-to/upgrading.md#destination-port-splitting-and-rates).
- **Withdrawal answers distinguish saved work, completion and unknown outcomes.**
  A single withdrawal returns `202` with the original immutable
  `operation_id`, `requested_at`, `actor` and `reason` and the last known
  `status` (which can be out of date) when intent is saved but completion is
  unconfirmed, including a repeat request while that withdrawal is already
  pending; reconciliation retries and that request sends no second speaker RPC.
  Errors carry an allowlisted `error`, a stable `code` and `withdrawal` set to
  `not_saved` or `unknown`: pre-save failures and storage outages are
  `not_saved`, a lost initial withdrawal COMMIT reply is `503` with code
  `withdrawal_unknown`, and a non-active mitigation uses code `mitigation_not_active`.
  Stored-data decode errors keep `500`. Bulk withdrawal keeps HTTP `200` with
  `withdrawn`, `pending`, `failed` (now only `not_saved`) and `unknown` counts,
  and per-item results carry `status` `withdrawn`, `pending`, `not_saved` or
  `unknown`, with `mitigation_status`, the original metadata, allowlisted
  `error` and stable `code` as applicable. `prefixdctl mitigations withdraw`
  exits 1 for `202` and unknown `503`. See
  [Withdraw Mitigation](docs/reference/api.md#withdraw-mitigation).
- **Manual preview refusals keep their check and reason.** Global, VPN
  destination and source-only previews retain `failed_check` and `reason`, and
  `prefixdctl mitigations create` prints them and sends no creation request
  after a refused or unavailable preview.
- **Scrubber operations limit database waits.** Arming a profile, creating a
  diversion and withdrawing one each allow five seconds for database reads
  and write preparation under the lifecycle lock. Speaker calls and commits
  can take longer. If the controller cannot confirm a save during an operator
  withdrawal, it latches every profile. The next pass withdraws all outstanding
  diversions, including those on other profiles. After a `500`, check the
  [profiles and diversions](docs/reference/api.md#manual-scrubber-diversion)
  before retrying.
- **Detector bans wait at most five seconds for database reads and write
  preparation.** The event lookup, ownership, safelist and quota reads, the event
  insert, correlation and all rules of a ban share this budget under the
  lifecycle lock. COMMIT is not limited and can hold the lifecycle lock longer.
  The last second is kept for a blackhole's add audit and the event outcome. A
  ban that fails on the database before it creates or extends a rule now returns
  `503` instead of `500` from `/v1/events` and `/v1/signals/fastnetmon`, so the
  shipped FastNetMon script resends it with the same event ID. When only some
  rules succeed and another one fails with a server error, the `202` answer has
  a new `warning` field, also written to the server log and, if the database
  allows it, to `outcome_reason`: the missing rules are not created by a resend
  of the same event; create them by hand or send a new event ID. A controller
  that loses its fence during the event insert or correlation returns `503` and
  does not save that step. Cached corroborating signals join a group in one
  transaction. Audits of refused events are written after the lock is released
  and wait two seconds at most.
- **Manual FlowSpec, VPN and blackhole creation wait at most five seconds for
  database reads and write preparation.** Blackholes keep one second of that
  for the audit after the add. COMMIT is not limited and can hold the lifecycle
  lock longer. A timeout before COMMIT saves and sends nothing; a lost COMMIT
  reply is reported as unknown. If the speaker refuses the add over route
  ownership and retiring the saved mitigation fails, the `500` names that
  mitigation; refresh it and its audit before retrying. For blackholes, a failed
  safelist read after admission returns `202`, and a failed audit after an
  accepted add keeps `201`. The preview keeps its existing
  deadline. In `prefixd_guardrail_rejections_total`, storage errors during
  manual creation no longer count, and source-only refusals answered with `400`
  count as `reason="InvalidSourceOnly"`; both were `unknown`. Update alerts that
  match that label.
- **Scheduler database waits are bounded per rule.** A slow lookup or write
  preparation fails that candidate without spending the next rule's time.
  Persistent database delays can still prevent withdrawals. See
  [scheduler database waits](docs/reference/speaker-backends.md#scheduler-database-waits).
- **Safelist additions record and finish covered withdrawals in bounded
  steps.** Covered blackhole and non-host FlowSpec withdrawal intents are saved
  in one transaction before any delete, then finished one at a time, each with
  its own five-second database budget under the lifecycle lock. A conflicting or
  malformed row is logged and named in `withdrawal_error` without stopping the
  others. If recording is not confirmed or a later delete fails, the response
  still returns `201` with only acknowledged completions, and saved requests
  stay pending for reconciliation. See
  [Add to Safelist](docs/reference/api.md#add-to-safelist).
- **rustbgpd replies must confirm the result.** Blackhole adds without an
  outcome remain unconfirmed. A missing page version or inconsistent row
  count fails the entire blackhole inventory read.
- **A FlowSpec export inventory failure applies only to the controller tenure
  that recorded it.** After the controller loses and regains the fence, an
  earlier tenure's failure no longer counts in health
  `speaker.flowspec_exports.errors` or raises the `flowspec_export_error`
  degraded reason; `flowspec_export_historical` still fires while that
  tenure's evidence remains. `/v1/mitigations/{id}` shows the stored
  `export_evidence.status` with `historical: true` instead of `error`. On a
  standby, `prefixd_flowspec_export_read_errors` no longer stays at 1 or more
  because of an inventory failure; a stored route whose own read failed still
  counts.
- **Development only: the dashboard is linted with
  [Cloudflare's shared Oxlint rules](https://github.com/cloudflare/oxlint-config).**
  `@cloudflare/oxlint-config` 0.3.0 and `tsrs` 7.1.0 replace the vendored
  anti-slop plugin and `@oxlint/plugins`. `bun run lint` now also uses type
  information, so it reports promises that nobody handles.
- **Outage checks target one Compose stack.** `scripts/chaos-test.py` replaces
  `scripts/chaos-test.sh`. It uses the rendered Compose project and service
  names, follows `PREFIXD_API`, fails on an ambiguous or mismatched stack,
  waits for explicit states, restores stopped services on any exit, checks the
  rustbgpd and GoBGP speaker outages, and withdraws only its own
  sample-inventory rules.

### Fixed

- **Large text fits on a phone.** With text at 200% on a 390-pixel screen, no
  page of the main menu scrolls sideways any more. The header, the History
  tabs, filters, cards and "What is proven" wrap instead of being cut off.
  Addresses and the other text with a fixed size now follow the text size of
  the browser too.
- **An empty detector event ID no longer makes later attacks look like
  duplicates.** An event ID that is empty or only whitespace is stored as no ID
  on every ingest route, so each delivery counts as new and gets its own rule.
  The answer shows a null `external_event_id`, as for a missing ID. Other IDs
  keep their exact text. A webhook ID prefix is added only to a non-empty ID.
- **Plain words for a router without a session.** The export list of a diversion
  showed the code `not_established`; it now says "No session, so sent nothing". A
  report without a recorded detector shows "Unknown detector", not an empty link.
- **API description accuracy.** Watch enums use their wire values, VPN create
  responses document the mitigation with `202`, the config read and
  alerting-test responses have schemas, a playbook rule action lists only
  `police` and `discard`, and a FlowSpec action lists only `discard`, `police`
  and `mark`. Every error answer has a schema.
- **Dashboard API type check and enum schemas.** The browser smoke checks
  dashboard API types and routes against `/openapi.json`. Generated clients get
  enums for rule status and action, operation mode, role, health, preview and takeover states.
- **A bulk acknowledgment no longer deadlocks with a detector unban.** Both now
  lock the rules in the same order.
- **Dashboard live views keep updating during a burst of rule messages.**
  Rule, scrubber and operations messages now share one refresh at a time per
  feed instead of starting a read for every message, and the last change is
  read again after the burst. A slow read is replaced after five seconds.
- **Dashboard search keeps the keyboard focus.** The search field now shows that
  it has the focus. Closing the search returns to where it was opened, and after
  opening a result the focus is on the Search button.
- **Remote rustbgpd connections recover after a silent network drop.**
  HTTP/2 keepalive lets the next lease renewal open a fresh HTTPS connection.
  Check [proxy ping limits](docs/reference/speaker-backends.md#remote-mtls).
- **Audit records keep the request's time and identify orphan cleanup.**
  A completed withdrawal's `withdraw` or `expire` entry now adds `requested_at`
  and always keeps the request's actor, reason and operation ID when a retry
  or reconciliation completes it later. An orphan blackhole cleanup entry
  records `operation_id: null`, `pop`, `prefix`, `next_hop`, `owner`,
  `communities` and `large_communities`. Audit filter queries add only the
  conditions that are set, so PostgreSQL can use its indexes with generic
  prepared plans. `GET /v1/stats`, `/v1/pops`, `/v1/stats/timeseries` and
  `/v1/ip/{ip}/history` OpenAPI responses now list `401` authentication
  required.
- **Outgoing unbans no longer mark incoming observations without a stored
  event.** Observed rules now keep the report direction even when the
  enforced playbook refused the event before storage.
- **Unreadable stored events no longer trigger endless webhook retries.**
  Alertmanager and generic webhooks report `internal_error` in the failed
  item and return `200` unless another item needs a retry. Check `failed`
  even on success. Native batches still return `207` for rejected items.
  If the speaker cannot list local routes before an unleased detector
  blackhole, the item now requests a retry with `storage_unavailable`.
- **Playbook saves, checks and reloads now check the limits the next start
  will use.** A playbook that fits the running timers and blackhole limits but
  not `prefixd.yaml` on disk is refused before it can prevent a restart, with
  the message naming `after the next restart (prefixd.yaml)`. The next-start
  check uses the configured backend's capabilities, keeping the running
  speaker's where they are stricter for the same backend. A next-start refusal
  becomes a warning when the running playbooks already have the same issue
  under those limits, so playbooks can be repaired one at a time. FlowSpec TTL
  conflicts only warn there, as at startup. If `prefixd.yaml` cannot be read or
  parsed (including a FIFO or device), a save still succeeds and returns a
  warning without the file's contents.
- A late ban no longer creates or extends a rule after its matching unban
  arrived first, including when the ban was waiting for a withdrawal.
- Detector bans wait up to three seconds per request for pending withdrawals before admitting available rules.
- Detector unbans release the rule lock between saved withdrawals and before
  refusal audits. Each withdrawal limits database reads and write preparation
  to five seconds total. The [13-second unban deadline](docs/reference/api.md)
  covers all targets together. Unconfirmed withdrawals return
  `503 withdrawal_incomplete` and reconciliation retries pending operations.
  A completion COMMIT in progress can still hold the lock past the response.
- **Standby takeover warns about lost customer protection.** After importing
  the configured safelist, prefixd checks for customers whose addresses are
  fully exempt in either address family. An unavailable check only logs a warning.
- **Lost safelist COMMIT replies answer `500 mutation_outcome_unknown`.**
  Adding or removing a safelist entry now distinguishes a lost COMMIT reply
  from a failure before commit, which stays `500 internal_error`. The dashboard
  says the result is not known, reads the list again and shows whether the
  entry is there. `prefixdctl safelist add` and `safelist remove` name the
  entries and covered rules to check before retrying. A lost add does not run
  the immediate sweep; reconciliation withdraws covered enforced-origin
  blackhole and non-host FlowSpec rules from the stored entry, while covered
  dry-run rules stay until they expire.
- `scripts/compose-bootstrap.sh` waits for the controller's `/v1/health` before
  reading the database, so a run immediately after `docker compose up` no
  longer fails with `relation "operators" does not exist` while startup
  migrations are still running. See the
  [cold start](docs/reference/qualification/cold-start-2026-12-23.md).
- Repeat detector bans can no longer refresh a host FlowSpec rule with a
  playbook TTL outside the timer bounds. Observe mode reports the same refusal.
- A locked table can no longer stall a full reconciliation pass indefinitely
  during inventory reads, signal expiry or cache cleanup. Each read or write
  preparation has five seconds. A failed read never counts as an empty inventory.
  Each pass expires up to 10,000 signal groups and removes up to 10,000 expired
  corroborating signals, oldest first. Later passes drain the remaining backlog.
- **Detector reports with destination port 0 no longer make a port 0 rule.**
  Flow records use 0 for fragments or unknown ports, which a FlowSpec port
  component never matches. Policy removes 0 before allowed-port filtering,
  the eight-port limit and rule splitting, so a report of only 0 behaves like
  no ports. The event keeps the reported list, and `port_coverage` records
  `port_zero_reported` when a destination-port outcome is stored and cannot
  cover non-first fragments. Manual rules on port 0 are unchanged. See
  [upgrade notes](docs/how-to/upgrading.md#destination-port-0).
- IP history and incident reports name the customer of an address from its
  configured prefix as well as from listed service assets. A report by
  mitigation ID follows the saved customer and keeps a saved service ID; the
  service name appears only when the inventory lists that ID under that saved
  customer.
- A standby no longer adds its configured safelist to the active controller's
  database at startup. It imports once before accepting bans or reconciling
  on takeover, skipping entries deleted since the standby started. A later
  reconnect does not restore deleted entries.
- FastNetMon Community retries bans and unbans through controller restarts
  and gateway failures. An unban cancels matching waiting bans, except
  that outgoing unbans preserve incoming bans. A new ban waits for an
  earlier unban of the same address, even across directions. If the script
  cannot establish order before the first attempt, it warns and sends a ban
  once but refuses an unban. Native host
  webhook senders must [check before retrying an unban](docs/reference/api.md#retrying-after-a-connection-error)
  if a later ban may have arrived and no stored unban ID is known.
  Large packet dumps no longer exceed the command-line limit. Source
  port counts use the full dump even when the recorded text is truncated.
- Report FlowSpec playbook TTL conflicts in `prefixdctl status` and
  authenticated health detail. The FastNetMon guide now pairs the police
  step with a timer limit that permits it.
- **[Outgoing reports](docs/reference/api.md#outgoing-reports) no longer limit
  the sender** when incoming traffic is below a tenth of outgoing traffic in
  both packets and bits. Check the warning: FastNetMon Community may not
  report another attack on the host until its ban ends.
- **The blackhole dialog asks for the address again after Cancel.** It kept both
  entries, so the next blackhole could be sent without typing the address twice.
- **Aborted rustbgpd reads report a changed speaker view** instead of blaming
  local intent. `prefixd_rustbgpd_read_aborts_total` separates aborts that
  a restart recovered from those that ended in a failed read.
- **Overview and Live tell outgoing attacks apart.** They no longer say that an
  attack is reported on an address that sends it, and they say when the rule for
  a new attack is not known yet.
  When a detector ends an outgoing attack, an incoming one on the same address
  stays open, as its rule does.
- **The title and the number of attacks on Overview, Live and the wall add up.**
  Both count the same attacks: those that detectors report, that have a rule or
  that wait for another detector. The title says how many have no rule, and how
  many of those need a person. It left out the second group before.
- **The dashboard shows a rule change at once.** After a withdrawal or a message
  from the live feed, it could show a list that it had asked for just before.
- **Two rules that match the same traffic no longer make a ban partially
  fail.** When an amplification step had equal matches, a healthy database
  still answered `202` with a partial-admission warning and rejected one rule
  as `storage_unavailable`. prefixd now admits one rule, keeping the first in
  ranked admission order, and drops the duplicate without a warning.
- **The attack page explains what a signal group is actually waiting for.**
  It uses the group's playbook thresholds when known, says how many detectors
  or how much confidence is missing, and says the requirement is unknown
  instead of showing a default when it cannot be resolved.
- **Changing a playbook no longer carries over its old corroboration pass.**
  Saving withdraws nothing. The next new report uses the new rules; repeated
  event IDs do not count again. After tightening the gate, a live rule may
  stop being extended and expire at its TTL.
- **A working rule no longer expires because a larger rule was refused.** When
  an attack grew into a playbook whose rule was refused, such as a portless
  `discard` or a blackhole over its quota, the smaller police rule ran out while
  the attack went on. prefixd now
  [renews it](docs/reference/configuration.md#keep-a-working-rule-after-a-refusal)
  if current policy would still produce it. The refusal keeps its status, `code`
  and `error`; `details.renewed` in the answer and the audit entry names the
  rule. If the database doesn't confirm the renewal, the audit entry has
  `renewal_unconfirmed` instead.
- **Orphan blackhole cleanup verifies the exact local route before deleting it.**
  A blackhole withdrawn while reconciliation walked the speaker inventory could
  be deleted and audited a second time. Cleanup now rereads that one local
  path under the lifecycle lock before dispatch: an identical route is deleted
  and audited once, an absent route is already gone with no audit, and a
  changed, foreign, expired or ambiguous route is left untouched. A failed,
  partial or timed-out read deletes nothing and retries on the next pass; a
  timed-out read also skips the remaining orphan candidates for that pass,
  while the rest of the pass still runs.
- **TTL expiry no longer waits for a long FlowSpec or blackhole repair pass to
  finish.** During a long repair pass, a due-expiry check runs between repair
  candidates at most once per second outside the lifecycle lock. Orphan cleanup
  does not run the check, so its deletes can delay expiry by their own mutation
  budget. A failed check stops further checks for that pass and pauses expiry
  ticks until the next normal pass.
- A background add or delete now spends at most 30 seconds waiting on the
  speaker, including retries. A queued withdrawal no longer waits through
  three separate 30-second timeouts for one change.
- **Unknown keys in `inventory.yaml` are reported instead of silently ignored.**
  Startup, reload and `prefixd --check` name the full key path by position,
  such as `customers[0].services[0].allowed_port`, and never the value. A typo
  that previously dropped port limits now produces a warning; `policy_profile`
  remains accepted.
- A multi-rule detector ban no longer holds up withdrawals for one timeout
  per rule. FlowSpec adds stop at the first timeout or after six seconds
  across the event. A slow speaker can still accept eight rules at 500 ms each.
- **Operator text with a NUL character gets a `400` instead of a `500` or a
  stored row.** Manual, VPN and source-only mitigation creation, safelist
  additions and removals answered `500`; lifetime extension stored the escaped
  value in audit details, diversions accepted it, and withdrawals and automation
  used a generic reason error. Every route now returns `400 validation_failed`
  naming the field and never the value before any write or speaker call. See
  [operator text](docs/reference/api.md#operator-text).
- **Password login is refused in mTLS mode with its own cause.** The old route
  verified a local password, stamped `last_login_at` and created a session that
  mTLS requests ignore. It now returns `403 login_disabled_mtls` before any
  lookup or write. `none` mode keeps `login_disabled`; credentials mode is
  unchanged. See
  [mTLS password login](docs/how-to/upgrading.md#password-login-is-refused-in-mtls-mode).
- **Bad detector values get a `400` instead of a rule or an endless retry.**
  Every ingest route refuses a blank source, a ban with a negative `bps` or
  `pps`, and a NUL character, which PostgreSQL can't store and which used to
  answer a retryable `503`. Signal adapters now apply the 1024-byte event ID
  limit too. An unban drops a bad size, confidence, source port list or raw
  payload, and a generic webhook unban a bad time, instead of refusing the
  withdrawal. See
  [refused values](docs/reference/api.md#refused-values).
- **`prefixdctl` errors never repeat your credential.** If a server's error
  message echoes the API token or session cookie, stderr shows `[redacted]`.
  An unwritable stderr no longer replaces the exit code with a panic.
- **[`prefixdctl mitigations list`](docs/reference/cli.md#read-more-than-one-page)
  warns when more matches exist.** A plain listing now suggests `--all` on
  stderr when the controller reports another page. Table and JSON output
  and the exit code stay the same.
- **`prefixdctl mitigations list` escapes filters and table text.** A `&`, `#`
  or space in `--customer` or `--status` now reaches the controller as part of
  the value, so do not percent-encode it yourself. Control characters in
  detector text print escaped, and closing the output pipe early, as `head`
  does, no longer prints a panic.
- **The dashboard recovers by itself after a long controller outage.** Panels
  stopped refreshing after about 30 seconds of errors, until you returned to
  the tab or retried, while the page said it was retrying. Failed reads now
  retry until they succeed, at most 30 seconds apart. Documented refusals such
  as `403 forbidden` and `404 not_found` are no longer retried. The live feed
  also keeps reconnecting instead of stopping after ten attempts, and a panel
  with no data keeps its error and **Retry** button in place during a retry. See
  [realtime and polling](docs/how-to/deployment.md#realtime-and-polling).
- **The `prefixdctl` setup for a new API token keeps the secret out of the
  environment.** The dashboard's snippet and the CLI reference set
  `PREFIXD_TOKEN_FILE` to the token file instead of exporting its contents in
  `PREFIXD_TOKEN`. If you used the old snippet, unset `PREFIXD_TOKEN` when you
  switch; setting both is a usage error.
- **The login page explains why the dashboard is unavailable in `mtls`
  mode.** When it can read the mode, it no longer offers a password or SSO
  form. Use `credentials` for the dashboard and reserve `mtls` for direct API
  clients. See [authentication modes](docs/reference/configuration.md#authentication).
- **Restarting prefixd no longer resets the lease countdown.** Health starts
  `remaining_seconds` at the time rustbgpd reports for the adopted generation,
  even if the previous controller used a longer or shorter lease. A missing
  generation now stops startup even on a row awaiting removal. See
  [injection lease recovery](docs/reference/speaker-backends.md#injection-lease).
- **Diversion withdrawal storage failures before commit report `not_saved`.**
  A pool checkout or statement failure before COMMIT, including a database
  timeout, now returns `503 storage_unavailable` with
  `"withdrawal": "not_saved"` instead of a `500`. Only a lost initial COMMIT
  reply is `unknown` (`503 withdrawal_unknown`), including when the controller
  also lost its fence (`503 fence_lost`). A scheduled pass or a create that
  loses the COMMIT reply of a withdrawal it saved now stops the turn and
  latches every profile, as for any other lost COMMIT. See
  [manual scrubber diversion](docs/reference/api.md#manual-scrubber-diversion).
- **The dashboard and `prefixdctl` check withdrawal refusals before reporting
  that nothing was saved.** Both treat `not_saved` as unknown unless the error
  code and HTTP status confirm a refusal for that withdrawal. For example,
  `503 withdrawal_unknown` cannot confirm that a diversion withdrawal saved
  nothing. Check the outcome before retrying.
- **Export checks account for fixed request latency.** With 20 peers, a
  three-second round trip and negligible row cost, steady passes in a
  controlled test refreshed 150 rules instead of three. If a multi-key walk
  predicted to fit times out, prefixd returns to measured cost per row. A
  much faster walk starts a fresh estimate. Coverage can drop while the
  estimate adjusts. See
  [export evidence](docs/reference/speaker-backends.md#export-evidence).
- **Injection lease expiry is confirmed by the speaker, not inferred from an
  elapsed estimate.** Health and `prefixd_injection_lease_state{state}` add
  `estimate_lapsed` (the local estimate passed and confirmation is pending,
  null `remaining_seconds`) and `unknown` (confirmation failed, timed out, was
  malformed or stale, is unsupported, or was consumed in transit, null
  `remaining_seconds`). `expired`
  now requires a complete owner read confirming the old held generation is no
  longer live, with `remaining_seconds: 0`; matching zero, complete absence or
  a different generation confirms only that old pair. At the earlier of a full
  lease since confirmed live proof or the sampled remote deadline, a bounded,
  single-flight owner read checks the speaker off the request path and retries
  unresolved reads at a bounded cadence. It runs only for an active controller
  or a renewing standby; a stopped standby stays `standby` and does not read.
  It never blocks renewal, restart detection, health, doctor or scrape. A
  matching positive read updates only the displayed remote countdown, measured
  from the monotonic request start plus the reported remaining milliseconds,
  rounded up, and schedules another check; it does not refresh local proof,
  `renew_until`, attempt history or local overdue, and it triggers no write,
  re-add, renewal change or TTL exemption. A restart or refused renewal still
  invalidates immediately and re-adds under the fence while retaining the lost
  pair for confirmation. Health adds `lease_estimate_lapsed` and
  `lease_unknown` degraded reasons with the same known-empty suppression, and
  the dashboard shows both states. Doctor fails confirmed `expired`
  (preceding stopped, overdue and missing-generation failures) and reports
  `estimate_lapsed` unobserved unless an independent failure applies.
  It distinguishes `stale` and `consumed` samples from `read_failed` and
  `timeout`. Unsupported reads stay unobserved. A lost renewal reply can no
  longer let a later owner read overstate the remaining lease.
  `prefixd_injection_lease_state` is one-hot from one snapshot per scrape so
  overlapping scrapes cannot leave it non-one-hot or freeze `live`.
  `renewal_overdue` is still true only for `live` or `renewal_failing`, and
  the independent `prefixd_injection_lease_renewal_overdue` gauge and
  `PrefixdLeasedMitigationsAtRisk` alert are unchanged. Dry-run, stopped
  standby, disabled and GoBGP behavior are unchanged, and this changes no
  routing, renewal schedule or TTL bound.
- **A standby start accepts an owned leased rule or route committed during the
  startup read race.** When the speaker holds rules or routes under this
  controller's injection owner that the first ledger read cannot explain,
  startup now re-reads the POP's active rows and then its pending withdrawals
  once, and refuses only on what remains. The fresh ledger must pass the same
  lease-setting checks as the first read, and a terminal leftover still
  explains a route. A failed re-read refuses startup instead of explaining the
  rule. See
  [leased FlowSpec](docs/reference/configuration.md#leased-flowspec) and
  [leased blackholes](docs/reference/configuration.md#leased-blackholes).
- **One export warning per pass with export warnings or read errors.** The
  summary replaces a warning for each rule, and two batch reads replace one
  read per rule for 1,050 rules and one peer. This resolves the 0.29.0 known
  limitation about per-rule export reads and logs with no peer Established.
  Mitigation detail and health still show which rules have no committed
  export.
- **`prefixdctl status` explains degraded health and escapes reason text.**
  Human output already prints each stable health reason; it now also prints
  the bounded export reason from the existing speaker summary for
  unexported FlowSpec rules and blackholes, such as `no_established_peer`, at
  most 32 lines per list followed by `and N more`, and runs all reason and
  export text through terminal-safe escaping. An unreadable export summary
  is skipped rather than failing status. JSON status
  keeps its established shape, and exit codes are unchanged. In dry-run mode
  simulated mitigations are excluded from export evidence, so one fresh
  dry-run mitigation shows `Status: healthy` with no reason lines unless
  another condition degrades health. See
  [`prefixdctl status`](docs/reference/cli.md#status).
- **A refused Unix rustbgpd socket names the failed check, path and owner or
  mode.** Startup errors and the `retrying rustbgpd RPC` log now say whether a
  directory or socket has the wrong mode or owner, is a symlink or not a socket,
  has a noncanonical parent, or has a mismatched peer UID, with the actual and
  required values. See
  [Unix socket owner checks](docs/reference/speaker-backends.md#unix-socket-owner-checks).
- **A controller restart loop no longer keeps leased rules past their TTL.**
  Before its first renewal, an enforced controller seeds the renewal bound from
  the POP's stored active leased rows that the startup lease check already
  reads, so failed restarts cannot reset the bound to a fresh margin. An
  already-past latest expiry or an empty stored set stops renewal at once until
  a read or leased write confirms active intent. Runtime reads keep the margin,
  and health estimates a lease's lapse from the last confirmed-live
  observation and its remaining time, whether or not renewal stopped (see the
  `expired` entry above), and a startup stop logs `injection lease renewal
  stopped at startup`. If that read fails, startup fails with the storage
  error before any renewal, like the other startup checks; this is not a new
  startup refusal.
- **`prefixdctl` human output escapes invisible format characters.** Besides
  control characters, table and text output now escapes line and paragraph
  separators, bidirectional controls, zero-width characters other than the
  joiners U+200C and U+200D, the byte order mark and tag characters as
  `\u{...}`, so a server-supplied value such as a peer name cannot reorder or
  hide terminal text. Doctor escapes every text field of its table, including
  peer names. Combining marks and other visible Unicode, including the joiners
  that Persian, Indic and emoji text need, print unchanged. OIDC display names drop the same set, which now also covers the
  soft hyphen, invisible operators, deprecated format controls and tag
  characters.
- **Bounded reads cut by the client statement limit log `database request
  failed` with `sqlstate="57014"`.** The API status, code and public message are
  unchanged. The error's message no longer includes the driver text, so no
  log line that prints it does.
- **Sign-in failures show readable messages instead of raw JSON.** `401` and
  the `400 validation_failed` the controller returns for a malformed username or
  an empty or over-long password show "Invalid username or password"; a `401`
  shows it without waiting for the response body. Rate limiting, an unavailable
  sign-in store or session store, and an unreachable controller have fixed
  messages; any
  other failure shows the HTTP status and asks the operator to try again.
  Server error text is never displayed. A connection that drops while the
  response body is read counts as unreachable. When the dashboard proxy cannot
  reach the controller, its `502` body now also carries
  `"code": "upstream_unreachable"`, so clients can tell it from a `502` the
  controller sent. The code is registered in `ApiErrorCode` and the OpenAPI
  document; the controller never emits it.
- **API errors no longer repeat rejected path or query values.** If a
  parameter cannot be decoded, `details.reason` names the parameter and
  the problem. The HTTP status and error code stay the same.
- **Password sign-in returns `503 storage_unavailable` without setting a
  cookie if session rotation or save fails.** PostgreSQL limits how long
  sign-in, session and token-stamp writes can run so blocked writes release
  their connections even after the client disconnects. A timeout updating
  `last_login` or `last_used` no longer blocks a valid sign-in or token use.
  Idle session refreshes and last-login stamps, like token-use stamps, are
  skipped when the pool has no spare connection, so they cannot take the last
  slot that admission and withdrawal need.
- **An in-flight mitigation no longer flashes Failed in the evidence ladder.**
  If the speaker read began in the first eight seconds after the row was
  created, a miss stays Not yet until a new read. A later read that still
  misses the rule shows Failed, and TTL extensions do not restart the wait.
  Browser clock skew and page refresh ticks no longer change the verdict.
- **Reloading alerting settings no longer lets a trigger retry reopen a
  resolved incident.** PagerDuty and Opsgenie resolves wait for in-flight
  triggers and stop pending trigger retries across reloads, for both
  mitigations and operational incidents. Removing or replacing a destination
  stops its pending trigger retries.
- **A stalled controller no longer holds write locks indefinitely between
  statements.** PostgreSQL ends an idle repository write transaction after
  at most five seconds of inactivity, releasing its locks for the next
  controller. Running statements and commits keep their existing limits.
- **A session check outage keeps you signed in.** A signed-in operator is
  never signed out by a 5xx or an unreachable session check; 401, 403 and
  other client errors still sign out. Retries use bounded exponential backoff
  (1 s up to 30 s) until the check succeeds or the session is rejected. At
  first load, the dashboard shows an accessible "Can't confirm your session
  with the controller. Retrying automatically." state with a "Retry now"
  button instead of redirecting to sign-in. The header's controller health
  banner covers an outage after sign-in. OIDC deployments behave the same.
- **Canceled authentication reads no longer tie up connections behind table
  locks.** PostgreSQL now limits session, operator, directory grant and API
  token lookups even after a client disconnects. `GET /v1/scrubbers` returns
  `503` if it cannot read the profile snapshot within three seconds. A
  lookup that finds every connection busy waits for one within its three
  seconds, behind any queued write, and answers `503` only if none frees. A
  burst of requests with one API token now writes one `last_used_at` stamp at a
  time, and a stamp is skipped rather than waiting for a connection, so
  `last_used_at` can lag under load.
- **Other rules from an event say when they could not be loaded.** If the
  first lookup for a mitigation's sibling rules fails, the "Other rules from
  this event" card now shows a short error and no list instead of disappearing
  as though the event had no other rules. An empty successful lookup and the
  loading state keep the card hidden.
- **A failed sign-out keeps you signed in on screen.** The dashboard used to
  clear the operator and go to the sign-in page even when the server failed to
  end the session, so the session cookie could still work. Now only a
  successful sign-out signs you out; a `401` is treated as already signed out.
  Any other error, or a network failure, shows "Sign-out did not finish" with
  Retry and Dismiss buttons.
- **A slow database no longer delays listener shutdown.** The controller now
  counts active mitigations within the drain period. If a count fails or
  times out, the shutdown log warns and omits `active_mitigations` instead
  of reporting zero.
- **Safelist deletes require the active controller and are audited.**
  `DELETE /v1/safelist/{prefix}` now takes the lifecycle lock and checks a
  fresh fence turn before commit; a standby or lost fence answers `503` and
  leaves the entry. Adds and deletes write `safelist_add` or `safelist_remove`
  audit rows (operator, prefix, and add reason; delete reason is null) in the
  same transaction as the change, so an audit failure rolls it back. Saved
  withdrawals from an add still finish if the entry is deleted.
- **Signal groups keep customer, service and interface dimensions that join after the read.** A stale save now unions them with the stored values instead of dropping them, as POPs already did.
- **Safelist additions show when covered rules may remain in place.** The
  dashboard and `prefixdctl safelist add` now surface `withdrawal_error` as a
  warning instead of unqualified success, list withdrawn mitigation IDs, link
  to mitigations of every status, and note that covered host FlowSpec rules are
  not withdrawn. `prefixdctl` exits 9 on partial success and still accepts the
  empty add body that older controllers send. See
  [Add to Safelist](docs/reference/cli.md#add-to-safelist).
- **`prefixdctl mitigations withdraw -f json` prints the withdrawal answer as JSON.**
  A pending answer includes the operation ID and still exits with status 1.
- **Detector bans now report the standard database error** when the controller
  cannot confirm a withdrawal commit. The response remains `503`.
- **Repeated destination ports count once** in new detector and manual rules,
  previews and the web form. Repeats no longer use up the port limit or appear
  twice on the speaker. Events keep the list as the detector sent it. The
  default limit remains five distinct ports per rule.
- **Reload refuses unreadable files and missing startup files** instead of
  silently skipping them, including when the configuration volume is empty.
  The running configuration stays unchanged. When `alerting.yaml` or
  `correlation.yaml` replaces inline settings, startup, reload and
  `prefixd --check` no longer require environment variables for the
  unused inline destinations or adapters.
- **Generic webhooks reject malformed destination ports** instead of dropping
  invalid entries and potentially applying a rule to every port on the host.
  Unbans ignore both port fields.
- **Health detail returns `503` after five seconds**, including time spent
  authenticating. After authentication, slow active counts and scrubber
  reads can return as unknown alongside completed observations. GoBGP RPC
  errors report the operation and code without the speaker's message.
- **An eBGP router on the Docker host's own subnet can peer.** Its packets have
  TTL 1 and cannot pass Docker's published port, so the session never reached
  `Established`. The optional `docker-compose.router.yml` puts rustbgpd on the
  host's network; IPv6 BGP sessions need it at any distance. See
  [peer with a router](docs/tutorials/quickstart.md#peer-with-a-router).
  The default stack is unchanged, and installs with a working session need no
  action.

### Documentation

- **[Set up directory sign-in on a Compose install](docs/how-to/oidc.md#compose-install-step-by-step).**
  The walkthrough starts from the quickstart stack and adds a certificate,
  HTTPS nginx, a client-secret file, configuration, start and check commands,
  and the local Admin fallback for an issuer outage. The optional
  `docker-compose.https.yml` and `configs/nginx-https.conf` files provide one
  HTTPS ingress example and callback logging. The guide also states Keycloak's
  required ECDSA and EdDSA key providers and records the dated Compose test
  coverage.
- **[Run a standby and restore a backup](docs/how-to/failover-and-backup.md).**
  The guide includes a local drill for controller loss, PostgreSQL outages,
  replica promotion and recovery with live speaker rules.
- **Compare controller stop behavior by rule kind and lease.**
  [Controller stop and failure behavior](docs/reference/speaker-backends.md#controller-stop-and-failure-behavior)
  covers FlowSpec and blackhole rules on rustbgpd and GoBGP across a controller
  stop, a controller crash loop, a PostgreSQL outage and a speaker restart. It
  states that `blackhole.leased` defaults to false and recommends enabling it
  beside leased FlowSpec. A restart loop that fails after the startup checks
  renews the lease on each start and can keep leased rules past their TTLs, so
  alert on restart loops as well as `PrefixdDown`. README, quickstart,
  deployment and architecture link to the table, and the lease and downgrade
  notes are linked from it.
- **[VPN FlowSpec checks](docs/how-to/vpn-flowspec.md#check-the-rule-on-the-speaker-and-router).**
  Check the VPN family on the speaker, verify receipt and filtering on the
  router, and stop a bad rule. The IOS XR notes distinguish global validation
  from VPN import. We have not tested IOS XR.
- **Juniper guide.** A [step-by-step guide](docs/how-to/juniper.md) takes a
  Juniper MX router from first check to one blocked test address and back out
  again. A dated [receipt](docs/reference/qualification/junos-end-to-end-2026-12-20.md)
  covers prefixd 0.30.0 to a virtual Junos router, and the lab files are in
  [`lab/`](lab/README.md#juniper-lab-vjunos-router-rustbgpd).
- **FRR does not act on redirect rules.** The
  [vendor matrix](docs/reference/vendors.md#support-matrix) now says so, from a
  dated [lab run](docs/reference/qualification/redirect-frr-2026-12-23.md) with
  FRR 10.7.1.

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

[Unreleased]: https://github.com/lance0/prefixd/compare/v0.30.0...HEAD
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
