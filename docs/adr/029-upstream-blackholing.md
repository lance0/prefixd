# ADR 029: Provider-Scoped Upstream Blackholing

## Status

Accepted 2026-10-24, with the decisions recorded below. Proposed
2026-10-20. Of the 2026-12-25 amendment, everything except changing a live blackhole and
the dashboard form is implemented. Extends [ADR 027](027-blackhole-mitigations.md).
The existing unleased local blackhole opt-in remains as documented there.
This design requires owner-scoped leased injection for every enforced
upstream blackhole, including manual actions, before it can ship.

Amended 2026-12-25: the first slice puts the operator's edge router between the
speaker and the provider and allows providers to be added to a live blackhole.
See [the amendment](#amendment-2026-12-25-edge-router-first-and-selected-providers).

## Context

An operator with a saturated transit or exchange port needs filtering before
traffic traverses that port. Filtering only at their own edge cannot recover
that capacity. Upstream RTBH trades reachability of one victim for capacity
for the rest of the network. It drops legitimate traffic to that victim too;
it is not a clean-pipe service. Other ingress paths may remain attacked.

Commercial DDoS controllers commonly separate router filtering, upstream
blackholing and diversion to scrubbers, with per-target prefix restrictions,
capacity limits and an announcement archive. The useful pattern for prefixd is
an explicit, auditable choice of mitigation and target, with bounded scope.
Scrubbing and detection stay external.

The service contract differs between upstreams:

- [RFC 7999](https://www.rfc-editor.org/rfc/rfc7999.html) defines BLACKHOLE
  (`65535:666`). Its sections 3 and 6 leave honoring it to each operator,
  require prior agreement on a bilateral session, and have the receiver check
  that the announcer is authorized for a covering prefix and limit
  propagation, normally by adding `NO_EXPORT` or `NO_ADVERTISE` itself.
- [NTT's routing policy](https://www.gin.ntt.net/support-center/policies-procedures/routing/)
  documents `2914:666` for host routes covered by the customer's ingress
  filter. The service is not enabled by default.
- The [DE-CIX blackholing guide](https://docs.de-cix.net/article/ulhsfuqe47)
  uses `65535:666` at its route servers and says not to send `NO_EXPORT` or
  `NO_ADVERTISE`: either prevents redistribution. The route servers add
  `NO_EXPORT` themselves. Bilateral peering has a different next-hop procedure.

These are examples, checked 2026-10-20, not built-in provider presets or proof
that a particular account has service. The design must express those
differences without widening the victim prefix or leaking to other peers.

The [existing FRR receipt](../reference/qualification/blackhole-frr-2026-10-19.md)
already separates local RPC success from router discard, demonstrates eBGP
next-hop rewriting and records stale blackholes while the controller is down.
It does not qualify provider selection, a route-server topology or leased
expiry. Local blackholes now support owner-leased injection as ADR 027
describes; that foundation does not qualify the upstream lifecycle.

## Decision

### 1. One immutable upstream target set per victim and POP

Keep `blackhole` as the action. Add an explicit upstream scope and a required,
nonempty set of named profiles to a future manual request or playbook step.
No profile is selected by default, by detector-supplied communities, or just
because a peer is established. Existing requests retain local semantics.

Within a POP, one live blackhole row owns a victim host route, whether local
or upstream. A second request with a different scope or target set returns a
conflict and names the existing mitigation. It must not overwrite the route,
merge targets or shorten another actor's protection implicitly. Identical
targets may use the existing refresh path within TTL bounds. Changing targets
requires withdrawing the old mitigation, confirming absence and creating a new
one. This creates a protection gap that the operator must review deliberately;
there is no automatic retargeting. Local FlowSpec may coexist and keeps its
independent expiry.

At admission, persist the scope, sorted target profile IDs, profile revision,
resolved peer identities, provider community sets and export-policy selectors
alongside the existing owner, next hop and withdrawal intent. Configuration
reload changes new admissions only. Removing or repointing a profile with
outstanding intent is refused until that intent is drained. Per-provider
withdrawal from an active target set is deferred; the initial API withdraws
the complete snapshotted set.

Selectors and speaker policy bindings are revision-specific. Retain the old
selector, resolved peer set and export chain until every active route and
pending withdrawal using that revision has drained. Never repoint a live
selector to a new community set or peer group: storing the revision in the
database alone cannot freeze an external speaker's behavior. Coordinated
speaker reloads must preserve those bindings, and policy observation must
compare them with the recorded revision. An operator changing speaker policy
outside this procedure can alter live exports before prefixd detects it;
snapshots do not prevent that. Restrict policy-write access, alert on drift
and refuse new upstream adds while it is unresolved.

### 2. Per-POP profiles describe contracts; speaker policy selects peers

Each profile records:

| Field | Required meaning |
| --- | --- |
| Targets | Explicit peer addresses or a peer group resolved to a frozen peer set, expected remote ASN and session role (transit, bilateral or route server) |
| Authorized space | Inventory-owned covering prefixes that the upstream has agreed to accept; no detector can expand them |
| Prefix bounds | Minimum and maximum length per family; the first implementation still requires `/32` or `/128` |
| Communities | Provider-specific standard/large communities and explicit handling of propagation communities at egress |
| Next hop | Operator-reviewed egress rewrite or next-hop-self behavior and its tested family/transport combinations; the injected next hop stays ADR 027's nonzero discard address |
| Policy binding | A unique internal selector and a separately installed speaker export policy revision |
| Limits | Profile active cap, maximum TTL and new-admission rate, all nonzero; the cap must fit within the provider session's agreed max-prefix headroom |
| Qualification | Service activation reference, dated policy verification and lab receipt for that profile's topology |

A provider accepting only `/24` or `/48` is incompatible with this host-only
feature. Refuse it; never aggregate the victim and sacrifice unrelated hosts.
ROA/IRR and upstream authorization checks need an agreed blackhole exception
where appropriate. Do not recommend broadly increasing ROA `maxLength` to make
host blackholes pass; [RFC 9319 section 6](https://www.rfc-editor.org/rfc/rfc9319.html#section-6)
says not to create non-minimal ROAs for RTBH routes. See also the
[RPKI export-filter warning](../reference/speaker-backends.md#router-and-speaker-requirements).

prefixd must not mutate speaker policy on each attack. Inject one owner-leased
host route with internal selectors for its frozen target set. Each peer's
preinstalled export chain must:

1. Deny upstream blackholes unless the peer is an explicit target and the
   owner, family and victim-prefix constraints match the qualified policy.
2. Remove every internal selector and replace the trigger communities with
   exactly this profile's agreed set. This includes removing generic BLACKHOLE
   (`65535:666`) unless that profile explicitly lists it.
3. Apply the qualified next-hop and propagation behavior for this peer.
4. Deny these routes to all other peers, including customers, other POPs and
   ordinary transit peers. An unmatched selector must fail closed.

For example, a profile for [NTT's published blackhole service](https://www.gin.ntt.net/support-center/policies-procedures/routing/)
can select exactly `2914:666`, while a
[DE-CIX route-server profile](https://docs.de-cix.net/article/ulhsfuqe47)
explicitly selects `65535:666`. These remain operator-configured profiles,
with no hardcoded provider presets.

Host routes count toward the provider's maximum-prefix limit on that session,
and exceeding it usually tears the session down, dropping all transit or
peering traffic on it. Record the provider's configured limit in the profile
and refuse a profile whose active cap plus the session's normal announcement
count would not stay below it with agreed margin.

Profiles may not overlap on a peer in the first version. Reserve selectors
outside every public trigger set and prevent other injectors from supplying
them. A marker is a policy selector, not authentication: the exclusive speaker
target, authenticated injection owner and inventory checks remain mandatory.
If released speaker policy cannot enforce this contract, upstream admission
is unavailable; do not substitute a global permit policy.

The single injected route must not carry a union of provider trigger
communities or injection-time `NO_EXPORT`, `NO_EXPORT_SUBCONFED` or
`NO_ADVERTISE`. Providers needing a propagation restriction get it in their
own egress policy, after qualification. For a DE-CIX-style route server, the
profile intentionally leaves these communities for the receiver to add.
Never disable RFC 1997 interpretation globally to make one profile work.
Import-to-speaker and export-to-provider scoping must both be checked when an
intermediate edge router exists; no single-hop policy proof covers that path.

This policy boundary follows ADR 027 rather than introducing per-attack daemon
configuration. rustbgpd's
[configuration reference](https://github.com/lance0/rustbgpd/blob/1e0424918c39eb92a12a9c9c749d410eba3434d5/docs/reference/configuration.md)
documents RFC 1997 egress suppression and receiver BLACKHOLE scoping. Those
behaviors and export transformations need tests on the released version used;
this ADR does not claim a working policy configuration.

### 3. Bound the reachability tradeoff

Manual upstream RTBH requires Admin. The confirmation identifies the victim,
all target providers, affected POP, expiry and the fact that legitimate traffic
to the victim will be discarded on those paths. Detector use requires an
explicit upstream playbook step and an allowed source, in addition to existing
credential and corroboration checks. No automatic escalation is introduced.

Keep the existing lifecycle mutex, database controller fence, immutable
withdrawal operations and target ownership. Recheck inventory and safelist
immediately before every add or repair. Unknown or foreign routes are reported
and never overwritten or deleted. A policy mismatch or unreadable inventory
refuses new adds without abandoning pending withdrawals.

Upstream routes count toward blackhole quotas and stricter profile caps, not
FlowSpec filter capacity. Initial profile defaults are two active
victims, ten new admissions per minute and a 600-second maximum TTL; these
are conservative operator risk budgets, not measured capacity or provider
limits. They do not raise the existing POP/global blackhole limits. A
multi-provider route consumes one
blackhole slot and one slot in each selected profile, reserved atomically.
Refuse the complete upstream request if any profile cannot admit it; partial
provider coverage must not look like complete admission. Refreshes cannot
bypass the TTL cap or consume a new slot, and pending withdrawals retain slots.

Detector lifetimes must fit the configured cap. In the inspected FastNetMon
Community source snapshot `2436f447` (checked 2026-10-24), the
[configuration](https://github.com/pavel-odintsov/fastnetmon/blob/2436f447b9c2ba959eb3392bd3cf3c9efb14c94d/src/fastnetmon.conf)
defaults to a 1900-second ban and defers IPv4 unban while an attack continues.
Its [ban logic](https://github.com/pavel-odintsov/fastnetmon/blob/2436f447b9c2ba959eb3392bd3cf3c9efb14c94d/src/fastnetmon_logic.cpp)
does not periodically repeat a ban for an already banned IPv4 host. A reviewed
longer profile TTL (within the existing blackhole cap) or shorter detector ban
therefore does not establish compatibility by itself. Qualify sustained attacks,
each address family, watchdog timing and ban/unban callbacks against the actual
detector configuration. Conditional unban may outlast any fixed route TTL;
that needs a separately qualified refresh or operator-review workflow. Refuse
an incompatible playbook TTL and leave unqualified detector workflows disabled.
Never silently truncate the TTL or automatically re-ban after expiry: either
can leave the detector and route lifecycle disagreeing. Qualify the deployed
detector version rather than assuming every release matches this snapshot.

Require a nonzero TTL and a healthy, owner-scoped injection lease on manual
and detector paths. Probe the connected daemon's capability and make the leased
RPC authoritative; never fall back to unleased injection. The lease covers
controller liveness, not individual mitigation TTLs: the controller must still
expire each route through its normal TTL worker. Keep ADR 027's independent
renewal task; a database stall must not create an accidental withdrawal storm.
The stable owner, absolute expiry and withdrawal state survive restart. Lease
generation stays in memory and is recovered from the live daemon, as ADR 027
requires; a restarted speaker may have a new generation. Drain expired and
pending-withdrawal intent before replaying desired upstream routes on recovery.

An owner-wide lease is not a hard per-route lifetime bound while the controller
is alive. Both renewal and an unrelated leased add can extend the owner's
deadline. A stuck TTL worker can therefore leave an expired route advertised;
checking freshness only in the renewal task would not fix that. Surface expiry
backlog and controller-task failure separately from lease health, and include a
stalled-TTL-worker control in qualification. A hard speaker-enforced per-route
deadline would require a separate upstream contract and is not claimed here.

Remote expiry is not bounded by the injection lease alone. Graceful Restart or
LLGR can retain a stale route downstream after session loss. Each profile must
record a bounded provider contract or configuration and qualify the retention
behavior on its path, including the receiving member behind a route server.
State the bound's clock origin and measure failure detection, owner-lease
expiry, local removal and downstream removal separately. A stale-retention
timer measured from detected session loss is not an expiry bound measured
from the controller's stop or the mitigation's TTL.
Unknown or unbounded retention blocks that profile's enforcement qualification.
Prefer disabling GR/LLGR for a dedicated RTBH session or family when supported.
[RFC 4724 section 4.2](https://www.rfc-editor.org/rfc/rfc4724.html#section-4.2)
and [RFC 9494 section 4.2](https://www.rfc-editor.org/rfc/rfc9494.html#section-4.2)
make the restart timer alone insufficient: reconnection without End-of-RIB and
LLGR need separate bounds. `NO_LLGR` does not disable ordinary GR. A stale host
route can still override the covering aggregate despite a lower preference.
Qualification covers session loss, reconnection and missing End-of-RIB; a lab
receipt alone does not prove commercial-provider behavior. An operator can
withdraw early without relaxing any safelist or ownership check.

### 4. Tell the operator what is known

Show one row per selected provider under the mitigation, with observation time
and separate states for intended, locally accepted, locally exported, unknown
and failed. `ListAdvertisedRoutes` is local post-policy Adj-RIB-Out evidence;
it is not a remote acknowledgement. Paginate to completion and match prefix,
family, owner and expected attributes for that exact peer. A failed or partial
read is unknown, never a successful empty inventory. Session-up is separate.

The public wording is “export observed to provider”, not “provider is dropping
traffic”. Provider looking-glass or router evidence, if obtained separately,
gets its own source and timestamp. Even a remote BGP RIB entry does not prove
discard in its FIB or recovered customer traffic. Verify uplink utilization and
reachability independently; a decrease in traffic could be a detector outage.

Record the actor/source, victim, frozen target set, policy revision, quota
refusal, lease/TTL deadlines and all lifecycle transitions in the existing
audit path. Count admissions/refusals and export observation by bounded profile
and outcome labels. Avoid victim, arbitrary detector strings or operation IDs
as metric labels. If export is missing, surface an operational error and alert;
do not silently widen the prefix, select another provider or remove surviving
FlowSpec protection.

### 5. Qualification before enabling enforcement

Extend the isolated interop harness with two FRR provider receivers and an
unselected/customer receiver. A separate route-server leg must forward to a
member; a transit-only test cannot validate route-server semantics. Keep both
families and test IPv6 NLRI over the intended transport explicitly.

| Test | Required evidence and failing control |
| --- | --- |
| Target isolation | Only selected receivers learn the exact host; missing/wrong selector and a non-owned victim are refused or absent everywhere |
| Community isolation | Each provider sees exactly its own triggers, no internal selectors or other provider triggers; inspect raw Adj-RIB-Out and receiver JSON |
| Discard | Selected FRR import policy produces a blackhole kernel route; removing that policy makes the discard oracle fail |
| Route server | Member receives the host without injection-time propagation blockers; deliberately adding a blocker makes receipt fail |
| Admission | Test exhausted profile/global caps, concurrent controllers and full FlowSpec capacity without bypassing blackhole caps |
| Authorization | Non-Admin, unapproved source, safelisted victim, unsupported prefix lengths and missing lease produce no speaker mutation |
| Withdrawal | Explicit withdrawal, TTL, safelist addition, speaker restart and controller crash drain only owned state; inject RPC failures to prove immutable retries |
| Lease and staleness | Stop renewal with speaker alive, then lose the session with GR/LLGR enabled; test reconnection without End-of-RIB and measure local removal and qualified downstream retention separately |

Record dated versions, policy revisions, raw RIB/FIB evidence and negative
controls. Add a bounded packet test through FRR to distinguish control-plane
discard from forwarding, including an unaffected destination and recovery
after withdrawal. No FRR result claims commercial-provider acceptance.

## Decisions recorded — 2026-10-24

These decisions follow review of the operational tradeoffs:

1. **Profile defaults.** Use two active victims, a 600-second maximum TTL and
   ten new admissions per minute as conservative defaults. Provider limits
   and detector lifetime behavior still require explicit qualification;
   a FastNetMon TTL override alone is insufficient.
2. **Generic BLACKHOLE on transit.** The injected route still carries
   `65535:666`, as ADR 027 requires. The profile's community set replaces the
   generic one at egress; retain `65535:666` only when explicitly listed.
3. **First-version scope.** Withdrawal covers the whole target set only, and
   profiles may not overlap on a peer. Per-provider withdrawal and overlap
   are deferred. Changing targets requires deliberate review of the gap
   between withdrawal and new admission.
4. **Stale-route bound.** Require a documented, qualified bound for the
   profile's provider path, including its route-server member where applicable.
   Unknown bounds block that profile; a lease, restart timer or lab result
   alone does not prove the provider has removed stale state.

## Consequences and delivery

This gives operators a deliberate escape hatch for uplink saturation while
keeping provider behavior reviewable. It adds configuration and qualification
work, stricter admission and a complete-target withdrawal restriction. Losing
one target cannot be hidden behind the health of another.

The local unicast and owner-lease foundations have shipped under ADR 027.
Upstream implementation slices are: (1) qualification of those foundations and
revision-specific export policy on each upstream topology; (2) persisted
profiles, atomic reservations and immutable target-set lifecycle;
(3) authenticated manual API and operator confirmation;
(4) per-target export evidence, audits and alerts; (5) explicit detector
playbooks; (6) transit and route-server interop receipts. Every slice updates
its compatibility surfaces and downgrade procedure. Enforced upstream use
stays unavailable until the complete lifecycle and isolation tests pass.

External scrubbing diversion remains separate work: choosing RTBH never
promises to preserve service availability for the victim.

## Amendment 2026-12-25: Edge router first and selected providers

An Admin can send a host blackhole to chosen transit providers through the operator's edge
router, so the attack stops before it fills the link. prefixd makes one route with one
internal large-community marker per provider; the edge router drops traffic locally and
passes it only to marked providers. An upstream route lasts at most one hour and is offline
for everyone through those providers. prefixd sees only that it reached the edge router.
The API can create one and shows its path to the edge router; it cannot change one yet.

For example, `203.0.113.20` for Transit A and B is one route to `198.51.100.9` with both markers.

```yaml
blackhole:
  enabled: true
  leased: true
  upstreams:
    - {name: transit-a, marker: "64500:900:1", prefixes: ["203.0.113.0/24"],
       edge_routers: ["198.51.100.9"], tested_ipv4: 2026-12-20}
    - {name: transit-b, marker: "64500:900:2", prefixes: ["203.0.113.0/24"],
       edge_routers: ["198.51.100.9"], tested_ipv6: 2026-12-22}
```

| Earlier rule | This slice |
| --- | --- |
| Target set fixed; per-provider withdrawal deferred (§1, decision 3) | Admin adds providers; no removal; withdraw the whole rule to remove one |
| Removing/repointing a profile with live intent refused (§1) | Allowed; startup refuses only a marker conflict with a live or pending row |
| Profile caps, 600 s, two victims, ten per minute (decision 1) | Out; blackhole quotas, shared rate limit and the one-hour cap apply |
| Provider session max-prefix headroom (§3) | Operator checks it; the guide says so |
| Unknown stale retention blocks a profile (decision 4) | Untested, with withdrawal warning; turn GR/LLGR off where possible |
| Qualification before enforcement (§5) | Dated test plus one extra confirmation; absent date means untested |
| Per-peer attribute check (§4) | Replaced: local route equals frozen route and listed edge routers committed; export policy changes are unseen |
| Inventory recheck before repair (§3) | Safelist still withdraws; inventory or prefix loss warns and blocks changes |
| Leased only; Admin create; no detector markers | Unchanged; Admin also changes or sets end; Operator may withdraw only |

### Router recipe and install order

One blackhole row and route remain per victim/POP, keeping `65535:666`, frozen next hop and
standard communities, configured large communities, and one marker per provider in
`BlackholeRule.large_communities`. The speaker exports to every permitted peer; limit it to
`edge_routers`. Every border router that can learn a marked route, over eBGP or iBGP, needs
the export guard. Install in this order, checking each step, and roll back in reverse;
prefixd cannot check it.

1. **Reject marked routes toward every eBGP peer, on every border router first.** No
   unselected peer may receive them; otherwise eBGP or iBGP reaches a border router that exports.
2. **Permit each marker only toward its provider, on the edge router, ahead of the generic
   reject.** Replace all communities, markers included, with that provider's complete list
   and next hop self; `65535:666` comes from this term if wanted. `no-export` or
   `no-advertise` added here or by policy suppresses delivery.
3. **Accept marked routes without `no-export` and discard locally, on the edge router.**
   Match before any blackhole term adding `no-export`; it would block eBGP even if export
   strips it (operator report, untested). Keep `no-export` on local blackholes. Do not send
   marked routes over iBGP unless step 1 is on every border router.
4. **Add `blackhole.upstreams` in prefixd.**

Every export term goes at the top of the operator's existing outbound map for that
neighbor, with its own terms and implicit deny after it; never bind a recipe map as a
replacement, use no permit-all term anywhere, and keep `bgp ebgp-requires-policy` at its
default with explicit inbound and outbound maps on every eBGP session. The edge's iBGP
outbound map keeps marked host routes unchanged for the border guard and otherwise permits
only the operator's own prefixes, so an unmarked route outside the operator's prefixes
reaches no provider or peer.

Every eBGP session except the speaker, on every border router, refuses routes carrying an
internal marker on import before the operator's inbound terms; deny is preferred to
deleting only the marker values, which would accept a route that the operator's own
outbound terms could re-export. Each provider permit also matches the authorized host
prefix list, so only an authorized host route carrying that marker can become a provider
blackhole.

FRR 10.7.1 adds `no-export` itself to a received BLACKHOLE route with `65535:666`; its
recipe must show none after import. If import policy cannot, FRR is unsupported here.

### Configuration and storage

| Field | Meaning |
| --- | --- |
| `name` | Unique nonempty name; rows and responses select by name |
| `marker` | Unique large community, not in `blackhole.large_communities`; internal |
| `prefixes` | Nonempty unique agreed CIDRs, aggregates included; victim must lie in each selected provider's prefixes and be owned in inventory at create |
| `edge_routers` | Nonempty unique speaker-peer addresses, not provider addresses |
| `tested_ipv4`, `tested_ipv6` | Optional dates; absent = never tested; families independent |

Empty `upstreams` is off. Entries require `enabled`, `leased` and speaker lease capability at
load and `--check`, no unleased fallback; `blackhole` stays restart-only.
Refuse invalid/duplicate name or marker, marker in `blackhole.large_communities`,
missing/duplicate routers or prefixes, or over 32 `large_communities` plus configured markers.
A prefix that overlaps no inventory prefix or asset only warns, at startup, reload and
`--check`: inventory reloads without a restart, so a refusal would keep the next start down
after a customer is removed. Create checks ownership.

A new migration adds `mitigations.upstreams JSONB` with a blackhole-only CHECK and extends
`observed_rules.effect` CHECK with `covered`; no table or index. NULL is local. The row
object holds sorted providers and stored markers, earlier large-community sets, and terminal
warnings:

```json
{"providers":[{"name":"transit-a","marker":"64500:900:1"}],
 "earlier_large_communities":[["64500:1:1"]],
 "withdrawn_not_established":[{"provider":"transit-a","router":"198.51.100.9"}]}
```

Final large communities stay in frozen `BlackholeRule.large_communities`; each route change
appends the previous set to history. Add no fields to `BlackholeRule` (`deny_unknown_fields`).
Every mitigation read selects `upstreams`; an omitted column is an error, never NULL. A
terminal leftover matches the row's prefix, next hop, owner and standard communities, and
large communities equal final or earlier set; orphan cleanup and startup use it. Startup
also reads live rows and pending withdrawals and refuses, naming rows, if a configured
marker is on a row that does not record it for that provider name. The check does not repeat
at takeover, where a refusal would leave the network unprotected. `--check` sees no database;
never reuse a removed provider's marker, since a router may keep its policy.

Config changes never rewrite rows. A provider gone from config or whose stored marker differs
shows unknown with a warning; withdraw the whole rule to remove it. That migration is one-way:
stop all controllers, verify a backup and upgrade together. An older binary refuses the new schema;
rollback restores the backup, never an old controller on rows with providers.

### Rights, create and change

`none` and `mtls` act as other Admin actions (`none` = anonymous Admin; `mtls` = every
verified certificate). With upstreams under `none`, startup warns anyone reaching the API
can start them. Operator may withdraw (end) an upstream blackhole but gets `403` to create,
extend or widen; ingest tokens get `403` for new actions; Operator FlowSpec extension stays
FlowSpec-only.

Manual `action: blackhole` create takes optional `upstreams` names (empty local). Blackhole
create/change refuse unknown fields with `400`; `upstreams`/`confirm_untested_providers` with
another action, unknown or duplicate provider names are `400`; clients compare returned names.
An empty list on another action names no provider and equals an omitted field.
Reason, `confirm_victim_ip` and positive TTL stay required. Upstream TTL is at most
`min(blackhole.max_ttl_seconds, 3600)`.
An untested provider for the victim's family warns red and needs `confirm_untested_providers`
exactly listing those names; missing or different returns `400`, code
`untested_provider_confirmation_required`, names in `details.providers`. Later adds need the
same; families do not substitute. Detectors create local only. Blackhole quotas and shared
`max_new_per_minute` apply; one route is one slot. Dry-run create records provider intent,
sends nothing and shows no delivery line; observing playbooks create local only and record
`covered` on a row with providers.

Admin change is `POST /v1/mitigations/{id}/upstreams` with `upstreams` to add, optional
`ttl_seconds`, required `expected_updated_at`, `reason` and `confirm_untested_providers`.
An existing name is a no-op; no added provider and unchanged end returns `200` with no write,
audit or deferral clear. Only live enforced rows change: dry-run, pending withdrawal,
ownership loss, unleased row or changed `expected_updated_at` is `409`. Under lifecycle
mutex it rechecks safelist, inventory and every selected/added provider prefix, rebuilds the
route under the same key and owner with appended markers, saves first, then re-adds via
`AddLeasedPath` under that owner.

The first provider on a local row requires `ttl_seconds` at most one hour from now,
replacing the end even when earlier. On a row with providers, a new end is optional, capped,
never earlier (`422`); Admin may set only a new end on a local row, same rules. The cap is
`min(blackhole.max_ttl_seconds, 3600)` and ignores `guardrails.max_lifetime_seconds` and open
attack age. Change only adds providers; removing one withdraws the whole rule. Any real change
clears `deferred_by` (`unban_deferral_cleared`) and audits Admin, old/new providers/end and
reason; the admission audit with creator stays. Adding only a provider leaves the end. A down
edge-router session never refuses create or change: the row is saved, the speaker accepts the
local route and exports to routers that are up.

Saved plus failed speaker add returns `202`, `announcement_outcome: "unconfirmed"`, "saved,
add not confirmed"; reconciliation replaces a recognized route via `AddLeasedPath`, never an
unrecognized one. Lost COMMIT returns `503` `creation_unknown`, not "saved", and tells the
client to look for the mitigation before it retries. Every manual creation answers so, FlowSpec
included: it is one route with one failure. Detector bans keep `storage_unavailable`, because
their resend has an event ID. Late older adds can revert markers until repair; terminal cleanup removes them from
history.

### Detectors, covered outcome and unban

A detector ban on a row with providers changes no end, hold, route or lease bound. The event
is stored and linked with outcome `covered`, so a resend is a duplicate and the attack is
protected. Response `202`, status and rule outcome `covered`, reason `already covered`, never
`extended`. Add `covered` to `EventOutcome`, `RuleOutcome`, attack coverage, renewal and
lost-rule selection, unban and held-rule selection, event filters, CLI, dashboard, API
reference, FastNetMon retry and mocks. Observing uses `ObservedEffect::Covered` with unchanged
expiry; the same migration extends the observed effect CHECK.

A detector unban never withdraws or defers such a row; only an operator, the safelist or its
end stops it. Every unban for the victim on the POP lists the live row in
`kept_mitigation_ids`, whatever its source or vector, also when that source never reported the
victim. So any source that may send an unban for the address can learn that the rule exists.
With nothing withdrawn or deferred the answer is `rule_kept`; an unban that also ends rules of
its own keeps its status and lists the row next to them. A pending withdrawal wins: that row is
not kept.

An unban that keeps such a row always stores the ADR 045 decision (kept, deferred and deferred
operation IDs) in `unban_kept_ids`, even with `reports_end` off; its replay is identical.
`unban_kept_ids` is also the ADR 045 version marker, so partial storage changes replay for other
rules. Every other unban is stored as before.

### Status, warning and health

Create/change and withdrawal responses, rule details and mitigation WebSocket messages carry
`upstreams` lines `{name, selected, state, warning}`; the CLI prints them. Markers and
provider community lists are not returned. `state` is a code (`sent_to_edge_router`,
`waiting_for_session`, `unknown`, `not_selected`) and `warning` the text after it. Lists,
dry-run rows, rows of another POP and ended rows have no `state`, and only a live row of its own
POP lists what it left out; messages with only an ID stay as they are. For
each selected provider on a live enforced row:

| Line | Condition |
| --- | --- |
| `sent to edge router. Drop not confirmed.` | Pass read this version of the row (`updated_at`) before it read local routes, exports and sessions; local route equals frozen route; every router listed for it Established and committed |
| `waiting for session` | Local route known, no unknown/uncommitted router, at least one router listed for it not Established |
| `unknown` | Anything else: no later pass, local route absent/different, failed/partial/unobserved read, Established router withholds/pends, link-local router address on more than one peer, config provider missing/marker differs |

Unknown beats down beats sent. A row that no pass has read is `unknown` with the text that it
is not checked yet and when the next check starts; each other cause has its own text. A
standby or dry-run controller promises neither a check nor a repair. A route that a pass repaired counts from the next pass. A configured provider not selected says `not selected. The
attack can still fill this link.` None proves router install, provider acceptance or discard;
export policy stripping the marker is undetected. This replaces the §4 attribute check.

If a listed router was not Established at withdrawal or expiry, store and show per pair:
`withdrawn here. {router} was not connected and may still send this route to {provider}. Check
the router.` The sessions are read after the delete and before the end is saved, once per
request or pass and for at most 3 seconds; an interactive request gets what its delete left of
the 3 seconds. A failed read is not repeated for that batch and never stops a withdrawal. If the
read failed, more than one peer has the router's link-local address and one is up, the provider
left the configuration or an enforced rule ended in dry-run mode,
`router` is absent and the text is `The rule ended. prefixd could not check the edge routers for
{provider}. Check the router.` In dry-run mode nothing is withdrawn at the speaker or read.

An empty list is no proof that the route is gone: after a silent loss the session reads Established for up to one hold
time. Measured: with Graceful Restart the edge and the providers keep the route for the rest of
the hold time plus the restart time, without it for the rest of the hold time. Graceful Restart
on the speaker session is the operator's choice, and LLGR stays off; the guide has both sides.
Show: `This address is offline for its users too. Less traffic in your detector does not prove
that the attack has ended.` Never write "exported to provider" or "dropped".

Add one health reason `upstream_blackhole_not_sent` when any selected provider is not sent in
the last pass; a failed pass keeps its rows, so the reason stays;
existing `prefixd_blackhole_unexported` still fires only with no Established peer. No
per-provider metric or alert yet.

Ten minutes before a live provider row ends, or at once if less, send `attack.ending` once
per unchanged end and controller run from the row's own end, even without open attack;
restart may repeat. Message: `prefixd withdraws this blackhole at HH:MM UTC. Traffic to the
address can return after that. We cannot see if the attack has ended.` Do not also send the
open-attack warning. A dry-run row sends none of its own.

### Lifecycle, outage and inventory limits

When prefixd stops, rustbgpd removes the local route within one lease plus RIB lag;
router/provider may retain it via GR or LLGR, measured with FRR only. During a database outage rustbgpd
removes it only after the latest end of any leased rule of this controller, plus one margin
and one lease. A 3600-second blackhole with 60-second settings ending last lasts about 62
minutes; a later leased FlowSpec extends it. The guide shows manual edge-router removal.

A safelist entry withdraws the row, as today. Inventory or provider-prefix loss leaves it
until its end with a warning; no provider can be added and no new end set. This replaces §3's
inventory recheck for repairs. Provider prefix limits must exceed normal routes plus
`blackhole.max_active_per_pop`; prefixd cannot see it.

### Not proven and left for later

The router recipe is untested. Provider acceptance, discard, activation and stale retention
are not proven by prefixd; a test date records a practice test only. Later: direct provider
sessions (dedicated session, one `default_action = "deny"` export policy because rustbgpd
permits a route no policy denies, an import policy accepting nothing, whole-chain check); IX
route servers; verification records; provider presets; leak removal; per-provider withdrawal.

### Delivery

PR 2 and PR 3 ship in one release; do not announce upstream blackholes before PR 3. Each bar
has its control next to it.

**PR 1: Router recipe and lab.** Junos and FRR recipes; lab with an edge router, two fake
providers and one unselected peer, IPv4 and IPv6. FRR is CI; Junos is a dated manual receipt.

| Bar | Control |
| --- | --- |
| FRR import leaves no `no-export` despite `65535:666`; second border over iBGP reaches no unselected eBGP peer | Remove import removal: provider gets nothing; remove reject term: peer gets route |
| Each install step in order leaks nothing; no `no-export` reaches provider import; router without recipe keeps routes local | Skip step 1 and do step 3: peer gets route; add `no-export` on marked import: provider gets nothing; install without reject: peer gets it |
| One, other or both providers each see only their communities, no marker; local blackholes stay local | Drop marker match: other provider gets route; remove unmarked `no-export`: provider gets local |
| Withdrawal and expiry remove route at both; add marker B leaves A's route and reaches B | Skip withdrawal: route stays; replace instead of append: A loses route |
| IPv6 over IPv4 session delivers route | Remove `local_ipv6_nexthop`: no IPv6 route arrives |
| Export terms sit at the top of the operator's own outbound map with no permit-all or replacement binding; an unmarked route outside the operator's prefixes reaches no provider or peer, on the edge and the second border | Bind the recipe map as a replacement or add a permit-all: the outside route reaches a provider or peer |
| Every non-speaker eBGP import refuses marked routes; each provider permit also matches the host prefix list; a marked route from a provider or unselected peer, inside or outside customer space, is not exported as a blackhole | Remove the import guard and the prefix match: the route reaches a provider as a blackhole |

**PR 2: Config, storage, create, protection, status and end alert.**

| Bar | Control |
| --- | --- |
| Create with providers over 3600 s refused with `max_ttl_seconds` above 3600; untested create/add needs exact names per family, `400` lists them | Raise cap: accepted; remove family check: IPv4 accepted from IPv6 date |
| `none`, `credentials` (login and API token) and `mtls` modes: Operator/ingest `403` on create/change, Operator withdraws, warning under `none`; unknown field, provider fields on other action and unknown provider are `400` | Remove role check: succeeds; remove warning: log missing; drop unknown-field refusal: typo creates local |
| Covered ban changes no rule field (end, updated_at, hold, lease bound), does not raise `attack.unprotected`, resend duplicate FastNetMon accepts, response/outcome `covered`; observing effect `covered` passes CHECK | Remove `covered` from coverage: unprotected/retry fails; remove from CHECK: write fails |
| Unban of any source or vector keeps the row with `rule_kept`; one that also ends its own rule lists both; a pending withdrawal wins; ADR 045 decision stored; replay same with `reports_end` on/off | Store only kept IDs: replay differs with `reports_end` off |
| Marker conflict with live or pending row refuses startup naming row; `--check` sees no DB; safelist withdraws; inventory/prefix loss warns and blocks change | Remove conflict check: starts; remove safelist recheck: stays; remove inventory block: change succeeds |
| Restart/takeover repair same markers; upgrade from the previous schema with live local and pending works; older binary refuses the new schema; every read returns providers, missing column errors | Drop history/upstreams from read: treated local; omit migration: old binary starts; remove one SELECT column: defaults local |
| Saved add failure is `202` unconfirmed; lost COMMIT is `503` unknown; never "sent" | Return `202` on commit loss or `503` when saved: both wrong |
| Unknown beats down beats sent; missing route, failed read or old evidence is `unknown`; unselected line shown; down router does not refuse create, which answers `unknown` (not checked yet) and shows waiting after the next pass | Remove precedence: shows sent; drop route/marker check: falsely sent; ignore failed read or drop unselected line: fails; refuse down router: fails |
| One health reason when selected provider not sent; no new metric or alert; wording never "exported to provider"/"dropped" | Remove health condition: missing; add metric/alert: fails; grep forbidden wording: fails |
| Ten-minute alert once per unchanged end, less than ten at once, exact message, no duplicate open-attack warning | Duplicate alert; remove dedup; old message; send both: each fails |
| Dry-run create sends nothing, no delivery line; dry-run change `409`; observing creates local only | Let dry-run change call speaker: test fails |

**PR 3: Add providers, new end and change safety.** Tests use a local blackhole made by a detector.

| Bar | Control |
| --- | --- |
| Adding provider keeps row ID/key, no withdrawal, replaces route; first provider on long local needs TTL capped at one hour, sets end from now even if shorter | Withdraw first: ID changes/old marker stays; omit TTL: accepted; keep old end: fails |
| Row with providers: provider-only add leaves end; end-only local capped at one hour ignoring `max_lifetime_seconds`, never earlier; earlier end `422`; existing provider idempotent `200`, no audit/write | Shorten end: accepted; move end on provider-only add or apply `max_lifetime_seconds`: fails; write timestamp: idempotency fails |
| Provider-only add clears waiting unban with `unban_deferral_cleared` audit, end stays | Keep `deferred_by`: still deferred; clear end: changes |
| Two Admins: one `409`, no provider lost; detector ban/unban between read and save does not win; row change `409` | Drop `expected_updated_at`: both overwrite; remove expected check: Admin overwrites detector |
| Safelist, inventory, pending withdrawal and unleased row refuse change; Operator `403` for change, can withdraw; later untested add needs confirmation | Remove each check: matching refusal fails; remove role check: Operator succeeds; remove family check: accepted |
| Saved add failure shows new provider `unknown`, never sent; next pass repairs; held old add after change/withdrawal cleaned, restart not refused; handshake, not sleep | Skip reconciliation: remains sent; skip marker check: falsely sent; remove history match: leftover remains/startup refuses |
| No request removes one provider while keeping the rule; withdrawing removes both markers | Skip one marker withdrawal: remains; rule kept |
