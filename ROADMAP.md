# Roadmap

prefixd's priority is reliable mitigation through a separate BGP speaker and a
clear operator workflow. Main may contain unreleased work; see the
[changelog](CHANGELOG.md) for release history and [features](FEATURES.md) for the
current product surface.

## Current baseline

Normal builds and the example deployment prefer rustbgpd. GoBGP remains an
explicit choice in the same controller image. Both adapters use the shared
writer and optional rule/peer observation boundary, with released-daemon CI,
dual-family peer tests and secure Compose profiles. See
[speaker backends](docs/reference/speaker-backends.md) and the
[dated profile qualification](docs/reference/qualification/speaker-profiles-2026-10-18.md)
for exact versions, checks and limits.

Desired mitigation intent is persisted before announcement; failed withdrawals
retain their original rule, actor and reason for retry. PostgreSQL, axum/sqlx,
the existing authentication modes and the repository boundary remain the runtime
baseline. The operator overview puts active mitigations, signals, observation
limits and expiry ahead of historical activity.

CI exercises authenticated browser login, active mitigation, pending withdrawal
confirmation and persisted/rendered audit against disposable PostgreSQL and
pinned rustbgpd. Fresh speaker reads check retained local intent before and after
withdrawal; fault recovery, API type drift, scale and router qualification remain
separate work.

Polling reconciliation repairs missing rules and supported discard/policing action
drift for uniquely owned intent. This assumes one running controller per POP and
exclusive administration of its physical speaker target.

Manual and detector blackholes have shipped on rustbgpd behind the stricter
guardrails in [ADR 027](docs/adr/027-blackhole-mitigations.md). Detector-driven
blackholes remain an explicit opt-in. A PostgreSQL
advisory-lock fence keeps a second controller for the same owner in standby when
both share the database. Separate databases are outside that fence.

TTL expiry requires the running controller for unleased rules; a separate
speaker can continue advertising after prefixd stops. With rustbgpd, [leased FlowSpec](docs/reference/configuration.md#leased-flowspec)
(`bgp.rustbgpd.leased_flowspec`, on in the shipped config) and opt-in
[leased blackholes](docs/reference/configuration.md#leased-blackholes)
(`blackhole.leased`) let the speaker remove leased intent within one
lease after renewal stops. Existing unleased rules stay unleased until withdrawn
or expired. An independent two-second liveness probe detects a changed rustbgpd
incarnation and wakes recovery for held leases; unleased recovery remains
poll-based. Complete replay fencing and per-owner export evidence remain open.
Neither probe cadence nor local intent establishes a router recovery deadline
or vendor forwarding.

Per-peer export observation covers blackholes and FlowSpec on rustbgpd, sharing
one rotating pass budget. It distinguishes current, retained, unsupported and
failed evidence; committed means Adj-RIB-Out, not router installation or traffic
enforcement. Complete export walks identify configured addressed peers without
a session independently of optional FSM observation; unbound interfaces still
use the session snapshot. Complete desired/acknowledged state and router
qualification remain separate work.

Controller inventory enumeration and the public mitigation, event, audit and
signal-group cursors preserve tied timestamps. The mitigation and event lists use
server-backed search, filters and cursor navigation; audit lists and the
command palette still need complete pagination.

## Near-term work

- Qualify VPN FlowSpec installation and traffic enforcement at the pilot routers
  under [ADR 032](docs/adr/032-vpn-flowspec-scope.md). VPNv4/v6 controller lifecycle,
  all five actions and software-peer receipt/withdrawal have a
  [dated receipt](docs/reference/qualification/vpn-flowspec-actions-2026-11-08.md).
  Router import isolation, installation and traffic effect remain unqualified.

- Add stronger announcement acknowledgements and a complete desired/acknowledged
  ledger, including unleased and GoBGP paths. Opt-in rustbgpd injection owners
  and lease recovery do not complete that ledger or make shared targets
  supported. The controller fence covers duplicate controllers on one database;
  it does not fence other writers to the physical speaker.
- Qualify router receipt and traffic enforcement separately for each tested
  backend, vendor, software version and topology. Preserve historical GoBGP
  results; rustbgpd has dated FRR and virtual Juniper receipts, while hardware
  and Arista/Cisco qualification remain open.
- Replace the remaining bounded audit and command-palette subsets with
  complete server-backed filtering and pagination. Verify the operator workflow
  at the tested scale and accessibility settings, including large-history memory
  and cache growth; mitigation and event navigation do not complete that
  qualification.
- Keep input validation, authentication, dependency audits and native lint gates
  strict. Address concrete findings without adding speculative configuration.
- Keep documentation and release guidance aligned with source. Exercise the
  quickstart from a clean environment and record its actual prerequisites and
  timing; retain failed runs and scope performance claims to dated receipts.

## Later work

[Directory sign-in](docs/adr/035-directory-group-mapping.md) for the dashboard shipped
in 0.29.0. It uses one OIDC issuer per installation. Live
Entra, AD FS, production HTTPS and a full sign-in through nginx
and the dashboard still need testing. The role claim must be an array of
strings; a single string is refused as `malformed_claim`. See the
[setup guide](docs/how-to/oidc.md).

Provider-scoped upstream RTBH for saturated transit or exchange ports is
an accepted design in [ADR 029](docs/adr/029-upstream-blackholing.md), with no
upstream runtime support yet. It requires
owner-leased injection, explicit per-provider export policy and separate
transit/route-server qualification before enforcement can be enabled.

ExaBGP and other write-only adapters need durable desired/acknowledged state and
verified restart replay before support can be claimed. An empty observed RIB
cannot stand in for unavailable observation. Additional integrations, match or
action types, telemetry and distributed coordination need a concrete operator
requirement and their own qualification.

Manual [scrubber diversion](docs/how-to/scrubber-diversion.md) is implemented
behind disabled-by-default profiles on rustbgpd
([ADR 030](docs/adr/030-scrubber-diversion.md)): guarded redirect-to-IP, VPN
redirect-to-VRF and an optional symmetric TCP return leg, with fresh scrubber
readiness, independent profile leases, export isolation and explicit re-arm.
Router and data-path forwarding qualification remains the operator's gate.
Detector- and playbook-triggered diversion, whole-victim unicast diversion and
automatic escalation are later slices, each requiring its own qualification.
The [speaker contract plan](docs/project/scrubber-diversion-contract.md) records
the exact action vectors, failure cases and remaining open checks.

[ADR 026](docs/adr/026-facelift-framework-scope.md), as amended, cancels the Loco
migration. No framework or ORM migration is a prerequisite for these changes.

prefixd remains a control-plane policy controller: packet scrubbing, detection
algorithms and L7/WAF analysis belong to other systems. Diversion is
control-plane orchestration; the scrubbing itself, the clean return path and
detection stay external. Default guardrails reject broad match-everything rules.

See [contributing](CONTRIBUTING.md) and the
[public issues](https://github.com/lance0/prefixd/issues) for ways to help.
