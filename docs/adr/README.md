# Architecture Decision Records

We use ADRs to document significant architectural and design decisions for prefixd. Each ADR describes the context, decision, and consequences of a choice that affects the system's architecture.

Format follows [Michael Nygard's template](https://cognitect.com/blog/2011/11/15/documenting-architecture-decisions).

## Index

| ADR | Title | Status | Date |
|-----|-------|--------|------|
| [001](001-gobgp-sidecar.md) | Use GoBGP as a sidecar instead of native BGP | Extended by [023](023-rustbgpd-over-grpc.md); GoBGP retained under [025](025-pluggable-speaker-backends.md) | 2026-01-15 |
| [002](002-flowspec-only-afi-safi.md) | FlowSpec-only AFI-SAFI for router peers | Accepted | 2026-02-05 |
| [003](003-fail-open-ttl.md) | Fail-open design with mandatory TTLs | Accepted | 2026-01-15 |
| [004](004-destination-prefix-32-only.md) | Guard FlowSpec destination prefixes | Accepted; amended for manual CIDRs | 2026-10-23 |
| [005](005-nginx-single-origin.md) | Nginx reverse proxy as single entrypoint | Accepted | 2026-02-18 |
| [006](006-runtime-url-derivation.md) | Derive frontend URLs at runtime, not build time | Accepted | 2026-02-18 |
| [007](007-trait-based-bgp-abstraction.md) | Trait-based BGP abstraction for testing | Accepted | 2026-01-15 |
| [008](008-session-auth-plus-bearer.md) | Hybrid auth: session cookies + bearer tokens | Accepted; amended by [034](034-source-bound-api-tokens.md) and [035](035-directory-group-mapping.md) | 2026-01-28 |
| [009](009-postgresql-over-sqlite.md) | PostgreSQL over SQLite | Accepted | 2026-01-20 |
| [010](010-signal-driven-architecture.md) | Signal-driven architecture (detectors signal, prefixd decides) | Accepted | 2026-01-15 |
| [011](011-reconciliation-loop.md) | Reconciliation loop (desired vs actual state) | Accepted | 2026-01-20 |
| [012](012-playbook-policy-engine.md) | Playbook-based policy engine | Accepted; amended for first-step execution, portless events, destination-port splitting, discards of all traffic and protocols without ports | 2026-01-15 |
| [013](013-dry-run-mode.md) | Dry-run mode for safe onboarding | Accepted | 2026-01-15 |
| [014](014-allowlist-config-redaction.md) | Allowlist-based config redaction | Accepted | 2026-02-18 |
| [015](015-health-endpoint-split.md) | Split health endpoint (public liveness + authenticated detail) | Accepted | 2026-02-18 |
| [016](016-cursor-pagination.md) | Cursor-Based Pagination (Replacing Offset) | Accepted | 2026-03-18 |
| [017](017-notification-routing-preferences.md) | Per-Destination Event Routing and Notification Preferences | Accepted | 2026-03-18 |
| [018](018-multi-signal-correlation-engine.md) | Multi-Signal Correlation Engine | Accepted | 2026-03-19 |
| [019](019-signal-adapter-architecture.md) | Signal Adapter Architecture | Accepted | 2026-03-19 |
| [020](020-generic-webhook-adapter.md) | Generic Webhook Adapter | Accepted | 2026-04-18 |
| [021](021-corroborating-signals.md) | Corroborating Signals | Accepted | 2026-04-19 |
| [022](022-confidence-decay.md) | Confidence Decay for Signal Groups | Accepted | 2026-05-11 |
| [023](023-rustbgpd-over-grpc.md) | Drive rustbgpd over gRPC instead of embedding its crates | Accepted (updates 001); amended 2026-12-07 for paged inventory reads | 2026-09-28 |
| [024](024-loco-staged-migration.md) | Migrate to loco-rs in stages | Withdrawn 2026-11-14 by [026](026-facelift-framework-scope.md) | 2026-09-28 |
| [025](025-pluggable-speaker-backends.md) | Pluggable speakers with rustbgpd preferred and GoBGP supported | Accepted | 2026-10-17 |
| [026](026-facelift-framework-scope.md) | Defer framework migration during the facelift | Accepted; amended 2026-11-14 to cancel the Loco migration | 2026-10-17 |
| [027](027-blackhole-mitigations.md) | Remotely triggered blackhole host routes as a second mitigation kind | Accepted; amended by [034](034-source-bound-api-tokens.md); controller fence superseded by [042](042-controller-fence.md) | 2026-10-19 |
| [028](028-amplification-matches.md) | Amplification-aware FlowSpec matches | Accepted; amended 2026-11-12 for manual TCP flags | 2026-10-19 |
| [029](029-upstream-blackholing.md) | Provider-scoped upstream blackholing | Accepted (changing a live blackhole and the dashboard form are open); amended 2026-12-25 for an edge-router first slice | 2026-10-24 |
| [030](030-scrubber-diversion.md) | Guarded diversion to an external scrubber | Accepted; return-leg amendment accepted 2026-11-12 and implemented | 2026-11-02 |
| [031](031-source-prefix-matches.md) | Manual source-prefix FlowSpec matches | Accepted; implemented in v0.23.0 | 2026-10-22 |
| [032](032-vpn-flowspec-scope.md) | Scoped VPN FlowSpec origination | Accepted (implementation in progress) | 2026-11-08 |
| [033](033-detector-prefix-mitigations.md) | Guarded detector-driven prefix mitigations | Accepted; router qualification pending; amended by [034](034-source-bound-api-tokens.md); source-port amendment accepted 2026-12-10 | 2026-11-13 |
| [034](034-source-bound-api-tokens.md) | Source-bound scoped API tokens | Accepted (design only) | 2026-11-15 |
| [035](035-directory-group-mapping.md) | Map directory groups to dashboard roles | Accepted | 2026-11-30 |
| [036](036-unban-hold.md) | Hold detector unbans that FlowSpec blinds | Accepted | 2026-12-11 |
| [037](037-sqlx-09-session-store-upgrade.md) | Upgrade to sqlx 0.9 and the matching session stack | Accepted | 2026-12-11 |
| [038](038-lifecycle-database-budget.md) | Share one database budget across a lifecycle turn | Accepted (partially implemented) | 2026-12-20 |
| [039](039-pause-automated-mitigations.md) | Pause automated mitigations per POP | Accepted (first PR built) | 2026-12-20 |
| [040](040-api-error-codes.md) | Machine-readable API error codes | Accepted; implemented | 2026-12-20 |
| [041](041-doctor.md) | Check FlowSpec bring-up with `prefixdctl doctor` | Accepted | 2026-12-21 |
| [042](042-controller-fence.md) | PostgreSQL controller fence | Accepted; supersedes the controller fence section of [027](027-blackhole-mitigations.md) | 2026-12-21 |
| [043](043-router-evidence.md) | Read FlowSpec installation evidence from the router | Accepted (dashboard reports not built yet) | 2026-12-22 |
| [044](044-observe-playbooks.md) | Observe a playbook before enforcing it | Accepted (setting and recording built; totals planned) | 2026-12-22 |
| [045](045-open-attacks.md) | Keep an attack open until its detector ends it | Accepted (slice 1 built) | 2026-12-22 |
| [046](046-protection-loss.md) | Confirm large losses of protection | Accepted | 2026-12-22 |
| [047](047-detector-heartbeats.md) | Know when a detector goes silent | Accepted; amended for separate controller/detector incidents and router session alerts | 2026-12-23 |
| [048](048-guarded-rule-calls.md) | Guard leased rule calls against late delivery | Proposed | 2026-12-23 |
| [049](049-inventory-sync.md) | Import inventory from NetBox | Accepted for slice 1 | 2026-12-23 |
| [050](050-outgoing-attacks.md) | Record which customer address sent an attack | Accepted | 2026-12-25 |
| [051](051-guided-compose-upgrade.md) | Upgrade a Compose install with one command | Accepted | 2026-12-25 |
| [052](052-built-in-retention.md) | Built-in retention for events and audit rows | Proposed (design only) | 2026-12-26 |
| [053](053-alert-outbox.md) | Durable alert delivery in PostgreSQL | Proposed (design only) | 2026-12-26 |

ADRs are numbered sequentially as written. Retroactive ADRs (009-013) were documented on 2026-02-18 but dated to when the decision was originally made.
