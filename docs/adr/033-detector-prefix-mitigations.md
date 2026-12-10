# ADR 033: Guarded Detector-Driven Prefix Mitigations

## Status

Accepted. Detector-driven prefix mitigation remains opt-in. Router installation, traffic matching, policing behavior and withdrawal/restoration require platform-specific qualification.

Proposed 2026-11-13 and accepted 2026-11-14. Amends
[ADR 004](004-destination-prefix-32-only.md) and extends
[ADR 010](010-signal-driven-architecture.md),
[ADR 012](012-playbook-policy-engine.md) and
[ADR 028](028-amplification-matches.md). This decision adds no detector,
built-in aggregation, prefix RTBH or automatic playbook escalation.

Amended by [ADR 034](034-source-bound-api-tokens.md) (accepted 2026-11-15):
`detector_prefix_sources` becomes authorization keyed on a source bound to the
caller's credential, and the native hostgroup adapter claims its own source,
`fastnetmon-hostgroup`. The label-filter caveat in §1 applies until that is
implemented.

Amended by the [reflector source-port amendment](#amendment-reflector-source-port-prefix-rules)
(accepted 2026-12-10): `udp_amplification` prefix playbooks police the
destination prefix, UDP and reflector source ports. It supersedes the parts of
§2, §3 step 6 and the reflection non-goal in §5 that it names.

## Context

Carpet bombing spreads attack traffic across many addresses in a prefix. Each
host stays below its per-host threshold, while the aggregate saturates the link
and defeats host-only mitigation. One rule per victim address also risks
FlowSpec table exhaustion, so the useful response is one rule for the covering
prefix with a narrow Layer 4 match.

prefixd already permits manual destination CIDRs under [ADR 004](004-destination-prefix-32-only.md):
the caller supplies an exact, network-aligned CIDR, the whole prefix must belong
to one customer, any safelist overlap refuses it, and the rule consumes one
quota slot. Detector events and playbooks still construct host destinations.
The controller therefore cannot currently accept the prefix-level event that a
carpet-bombing detector must produce.

Detection remains external ([ADR 010](010-signal-driven-architecture.md)).
FastNetMon Advanced can detect traffic for a network/hostgroup and alert, but
its per-network hostgroup mode does not make a standalone BGP announcement;
total hostgroups and whole-subnet diversion are separate modes. prefixd must
not infer a prefix by merging unrelated host events, and it must not silently
turn an unowned or ambiguous address range into a broad discard.

## Decision

### 1. Opt-in detector prefix scope

Add `guardrails.allow_detector_prefix: false` and
`guardrails.detector_prefix_sources: []`. Both must be explicitly configured
before a detector may send a non-host destination. The allowlist is an exact
match against the event's `source` field; an empty list refuses all prefix
events.

`detector_prefix_sources` filters a label; it does not authenticate a detector.
The event endpoint authenticates the caller, and the caller then supplies
`source` in the request body. Every caller authorized to ingest events is
therefore trusted to supply that label honestly: any of them can send a prefix
event under an allowlisted `source`. The allowlist limits which labels may
request a prefix, not who sends them. This decision does not bind an
authenticated caller to a source label; deployments that need that separation
must restrict who holds event-ingestion credentials.

A prefix event cannot select an action, rate, owner,
community, VPN scope or speaker. The detector supplies the destination and
traffic attributes only. The controller's automatic `bgp.default_scope` (VPN)
still applies to a prefix rule exactly as it does to a host rule.

The existing `/v1/events` and batch event `victim_ip` field accepts an exact
IPv4 or IPv6 CIDR only when both controls permit it. A bare address keeps its
existing host meaning. A CIDR with host bits set is refused with the canonical
network named in the error; it is never silently widened. IPv4 and IPv6 use the
same field and the existing prefix bounds.

This is an additive API extension. Older controllers reject the CIDR as an
invalid IP; they do not reinterpret it as a host or install a wider global
rule. A detector that needs this feature must target a controller whose
authenticated `GET /v1/config/settings` response reports
`guardrails.allow_detector_prefix: true`, and must not retry a rejected prefix
event as a host event.

`unban` continues to correlate by external event ID and withdraws what the
original event created. A prefix ban and its unban must use the same source
and event ID; matching a new host address to a prefix mitigation is not
supported. An unban for an unknown prefix event ID returns 202 `not_found`,
as it does for a host.

### 2. Scope-specific playbooks

Add `match.scope: host | prefix` to playbook matching. Omission means `host`,
so existing playbooks and host events are unchanged. A prefix event selects
only a `scope: prefix` playbook; a host event selects only a `scope: host`
playbook. There is no fallback from one scope to the other.

A prefix playbook has exactly one step in this slice; a prefix playbook with
more steps is refused at load. The step must be `police` or `discard` with a
nonzero rate where required. The first slice refuses `blackhole` steps and
multi-rule `rules` steps for prefix playbooks. Prefix playbooks are accepted
only for `udp_flood`, `syn_flood` and `ack_flood`; every other vector,
including `icmp_flood`, `unknown` and `udp_amplification`, is refused at load.
A `udp_amplification` prefix event follows the existing amplification fallback
([ADR 028](028-amplification-matches.md)) and selects the `udp_flood` prefix
playbook. An unsupported step is a configuration error, not a runtime fallback.

A prefix `discard` requires at least one destination port and therefore
`require_top_ports: true`. `syn_flood` and `ack_flood` prefix police also
requires `require_top_ports: true`. Those vectors translate to TCP matches
without TCP-flag filters, so a portless rule would police all TCP to the
prefix, and even with a port the rule affects all matching TCP to that port.
TCP prefix police without a port is revisited only with a concrete required
rule and qualification evidence, possibly using TCP flags or another narrower
match. A bare `dest=<prefix> -> discard` is never installed.

A `udp_flood` prefix `police` may match protocol only, without a destination
port. This is an explicit exception the project approves; it is not an
operator-confirmed requirement. The recorded operator requirement was
protocol plus a port for prefix police and discard, and a playbook that sets
`require_top_ports: true` meets it. When ports are present, the resulting FlowSpec match is the
canonical destination prefix plus the event's protocol and destination-port
list. If an event cannot produce the port a playbook requires, no rule is
installed and the existing `accepted_no_playbook` response is returned;
prefixd does not substitute a broader rule or an RTBH action.

The exception has a collateral effect. A protocol-only UDP police rule is one
shared rate bucket for all UDP traffic to the whole prefix, legitimate traffic
included: DNS, QUIC and any other UDP service in the prefix are rate-limited
with the attack. Every host competes for the configured rate, so the rate must
reflect the prefix's normal aggregate UDP traffic, not one host's. Whether the
router allocates the policer per interface, per line card or per system is
router-specific and must be measured during qualification before any operator
relies on it.

A more-specific rule wins. RFC 8955 §5.1 orders FlowSpec rules by destination
prefix specificity, so a host rule for an address inside an active prefix rule
takes precedence for that host. prefixd admits host and prefix rules
independently and does not reconcile the overlap: a host event inside an
active prefix creates its own host rule, and that host's traffic then follows
the host rule's action instead of the prefix rule's.

### 3. Admission sequence

Every detector prefix `ban` passes these checks before persistence or any
speaker mutation, in both dry-run and enforced mode. Withdrawal is separate
from admission: an authorized `unban` resolves `(source, event_id)` and
withdraws the saved rules without passing the current creation checks, so it
still works after `allow_detector_prefix` is disabled or ownership, safelist or
bounds change. An unknown event ID returns 202 `not_found`, as for a host.

1. Parse and canonicalize the destination; reject host bits, mixed forms and
   malformed families.
2. Require `allow_detector_prefix` and an allowlisted `source` label.
3. Apply the existing destination bounds: the prefix length must be within
   `guardrails.dst_prefix_minlen`/`dst_prefix_maxlen` (and the IPv6 variants).
   These default to host-only, so relaxing them is a deliberate operator act.
4. Attribute the entire CIDR through `Inventory::lookup_prefix`. It must be
   contained in one customer prefix and must not contain or overlap another
   customer's configured prefix or asset. An ambiguous or partial inventory
   read refuses admission.
5. Refuse every safelist overlap, including a protected host inside the
   destination. A failed safelist read refuses admission.
6. Require a protocol. For `discard`, and for `syn_flood` or `ack_flood`
   `police`, require at least one destination port after the existing
   allowed-port intersection. For `udp_flood` `police`, an empty port set
   produces a protocol-only, rate-limited prefix match.
7. Apply the existing TTL, action, rate, source-prefix, fragment,
   packet-length, authorization, operation-mode, duplicate and immutable
   withdrawal rules. A prefix rule consumes one existing quota slot and one
   creation-rate slot.
8. In addition, enforce `quotas.max_active_prefix_per_customer` for
   detector-created prefix rules. This is a separate budget from the total
   per-customer quota; the default is five and zero is invalid. Manual CIDRs
   neither check nor consume it. The existing customer, POP and global quotas
   still apply to both.

Reconciliation and repair keep the saved destination scope and recheck
whole-prefix inventory ownership and safelist overlap. A later safelist or
ownership change withdraws the whole affected rule through the existing
durable withdrawal path; it does not split or replace the prefix with host
rules. Reconciliation never restores a prefix rule that no longer passes
ownership or safelist checks. It does not recheck prefix-length bounds:
tightening them refuses new admissions and extensions, while an active rule
runs until it expires or is withdrawn.

> **Note (2026-12-10):** Here and in §1, an unknown event ID now answers 202
> `no_active_mitigation`; the [ADR 034 unban-by-victim amendment](034-source-bound-api-tokens.md#amendment-unban-by-victim)
> removed `not_found`.

### 4. Aggregation remains the detector's responsibility

The detector must send the most-specific covering prefix it has evidence for,
for example the attacked `/26` or `/24` rather than a whole `/22`. prefixd
does not merge host events into a prefix, maintain a sweep-merge parent, or
split a prefix back into host rules. In-controller aggregation would need a
stable parent identity, merge/unmerge rules, overlapping-owner handling and a
withdrawal model for a rule that never existed as a single admission; that is
outside this decision.

FastNetMon Advanced's published total-hostgroup payload carries no port list,
so it can only reach a portless `udp_flood` police playbook. A native
FastNetMon hostgroup adapter is separate follow-up work; this decision and its
first implementation accept the controller event shape but do not complete the
FastNetMon integration.

> **Note (2026-12-10):** `POST /v1/signals/fastnetmon` now maps FastNetMon
> Advanced total-hostgroup alerts with exactly one network to these prefix
> events, keyed by `attack_uuid`; multi-network and per-network hostgroups are
> still not mapped. See the
> [FastNetMon guide](../how-to/detectors/fastnetmon.md#carpet-bombing-and-prefix-events).

A detector that only reports individual hosts may still send host events under
the existing host path. Operators must configure detector-side hostgroup or
network aggregation before expecting prefix mitigation. Correlation keeps its
existing `(victim_ip, vector)` key, so a prefix event forms its own signal group;
it does not join or corroborate a group for a host inside that prefix.

### 5. Explicit non-goals

- **Prefix RTBH and upstream propagation.** Blackholes remain host-only.
  Provider-scoped upstream blackholing is design-only in
  [ADR 029](029-upstream-blackholing.md) and cannot be reused as a fallback.
- **Redirect or scrubber diversion.** Detector events cannot select a scrubber
  profile or action target.
- **Automatic escalation.** Only the first playbook step is selected.
  `require_confidence_at_least` and `require_persistence_seconds` remain
  accepted configuration but do not drive progression.
- **Source-prefix selection.** Detector payloads still cannot select a source
  prefix; that remains a manual, opt-in match.
- **A new speaker contract.** The rule uses the existing FlowSpec encoders:
  global, or the automatic VPN default scope when `bgp.default_scope` selects
  one ([ADR 032](032-vpn-flowspec-scope.md)). GoBGP and rustbgpd capability
  checks remain as before.
- **Reflection and amplification prefixes.** A `udp_amplification` prefix
  event that would match a reflector source port against random destination
  ports is not covered; it falls back to the `udp_flood` prefix playbook. A
  source-port prefix match for reflection is the obvious next slice.
- **Router qualification.** A local RPC acknowledgement or read-back does not
  establish prefix matching or installed forwarding on a router.

## Consequences

A detector can now produce one guarded prefix FlowSpec rule, avoiding a
per-host rule explosion while retaining inventory, safelist, quota, TTL and
withdrawal controls. Host-only deployments are unchanged because the feature
requires three explicit opt-ins: the guardrail flag, a source allowlist entry
and a relaxed prefix minimum. The source allowlist is a label filter, so every
authorized ingestion caller is trusted with prefix events under an allowlisted
label.

The first slice deliberately refuses cases that have no safe narrow match:
prefix discard without a destination port, TCP prefix police without a
destination port, ICMP/unknown vectors, RTBH and controller-side aggregation.
Prefix police without a port is allowed only for `udp_flood`.
Those refusals are visible at admission rather than being hidden behind a
broader rule. The detector must supply a useful prefix and port signal.

Prefix rules are a compatibility surface. Older controllers reject CIDRs;
older dashboards display the stored CIDR but do not create them. Document the
capability before detector onboarding and never fall back to a host event.

## Qualification

No router platform is qualified by this decision. Each claimed platform and
software version must show, in a dated receipt for the exact component
combination:

- the installed rules, as the router reports them;
- that matching traffic is affected and nonmatching traffic is not;
- the effective policing scope (per interface, line card or system);
- restoration of traffic after withdrawal.

FRR evidence cannot qualify ASR9900, and neither platform may be claimed from
another's results.

Unit and integration tests cover both families, canonicalization, host-bit
rejection, the guardrail and source label allowlist, whole-prefix ownership,
safelist overlap, missing ports, blackhole/rules refusal, dry-run parity, the
detector prefix quota, batch ingestion, unban by event ID and extension by a
re-sent event. Creation-rate limits, duplicate events and immutable withdrawal
are covered by the shared host-path tests that prefix events reuse. The
safety-change test exercises withdrawal on a safelist add, not a
reconciliation pass.

Speaker fixtures must show the exact prefix + protocol + port rule through
add, local read-back, export observation and delete. A speaker fixture does not
establish router installation or traffic matching.

## Amendment: reflector source-port prefix rules

**Status:** Accepted 2026-12-10 (proposed 2026-12-10) and implemented;
revised 2026-12-10 after review. It changes §2, §3 step 6 and the reflection
non-goal in §5. The rest of the decision stands, and no router platform is
qualified by it.

The review revision replaces per-report chunks with fixed library groups at
prefix scope. With one identity per reported port subset, shifting or spoofed
decoy reflector ports (17, then 19, then 111) each created a new rule and
filled `max_active_prefix_per_customer`, which all of a customer's prefixes
share. The real attack's rule was then refused, and because evaluation had
succeeded, no `udp_flood` fallback ran. Before this amendment the same events
extended one `udp_flood` identity.

### Context

§2 refuses `udp_amplification` prefix playbooks and `rules` steps, so a
reflection carpet bomb reported as a prefix falls back to the `udp_flood`
prefix playbook and loses its reflector source ports. Reflection traffic
arrives on random destination ports, so the destination-port requirement for
prefix discard never fits it, and the only rule available today is
protocol-only UDP police across the whole prefix. The recorded operator
requirement is protocol plus a destination **or source** port.

The match shape already exists. ADR 028 defines source ports (type 6), the
reflector-port library, `from_event` chunking, ranked per-rule admission and
the extended identity hash. Manual destination CIDRs under ADR 004 already
carry source ports through both encoders and the automatic VPN scope. This
amendment admits that shape for detector prefix events; it adds no component,
encoder, identity scheme or configuration key.

### Decision

**1. Rule shape.** A `scope: prefix` playbook may use `vector:
udp_amplification` with one `rules` step. Every rule in that step matches the
canonical destination prefix, protocol 17 and a nonempty source-port list,
either `from_event` or a static list. Destination ports are never part of
these rules, as for host amplification rules, so a prefix
`udp_amplification` playbook cannot set `require_top_ports`: that playbook
would never match reflection and every event would fall back to the wider
`udp_flood` rule. `packet_length` may narrow a
rule that has source ports, behind `allow_packet_length_match`. A rule without
source ports is refused at load, including a `fragment: non_first` rule: an
IsF rule carries no port, so at prefix scope it does not meet the protocol
plus port requirement. A `fragment` beside source ports is already refused by
the ADR 028 invariant, because such a rule matches nothing. `blackhole`,
`action` steps and more than one step stay refused for this vector at prefix
scope.

This is a known limitation. RFC 8955 §4.2.2.4 says a port component never
matches a non-first fragment, so a source-port prefix rule matches only the
first fragment of a fragmented reply; the fragment tail of large responses
(memcached, CLDAP) passes unmatched. A prefix fragment rule needs a later
amendment with its own collateral analysis and router evidence.

At prefix scope a `from_event` rule matches **stable library groups**. The
sorted `amplification.reflector_ports` library is partitioned into fixed
consecutive groups of `guardrails.max_ports` ports. The rule yields one
mitigation per group that contains at least one reported library port, and
each mitigation matches the whole group. A prefix therefore has at most
ceil(L / `max_ports`) source-port identities per rule, where L is the library
size: 4 with the default 20-port library and `max_ports: 5`, within the
default prefix budget of 5. Later reports, decoys included, extend those
identities instead of creating new ones. Changing the library or `max_ports`
moves the group boundaries; rules for the old groups run out their TTL.

The cost is that a group polices library ports nobody reported. A report of
17 and 19 polices the whole first default group, `[17, 19, 53, 111, 123]`, so
DNS replies to the prefix are rate-limited too. Rules only police, and the
operator controls the exposure through the library contents: removing 53, or
reordering which services share a group by choosing the library, changes what
a group covers. Static `src_ports` lists stay exactly as the operator wrote
them and are not regrouped. Host scope keeps ADR 028's per-report chunks.

Each group is one router rule rather than one per port, so TCAM use and
quota count track the rules actually installed. The default of 5 is the value
FRR 10.7.1 accepts per component (ADR 028 §6), and rustbgpd's eight-term
encoder cap bounds any raised value. NLRI size is not the constraint: an IPv6 prefix,
protocol and five source ports, plus an 8-byte route distinguisher for VPN,
stay well under 100 bytes. A static list above `max_ports` is refused at load,
never truncated.

Every source-port prefix rule polices; `discard` is refused at load with an
error naming the rule. §2 still requires a destination port for any prefix
discard, and a source-port rule has none. A source port is spoofable: an
attacker can send traffic from source port 53 toward the prefix and, through a
detector-triggered discard, make every address in the prefix lose its DNS
replies while the rule lives. Policing bounds that induced loss to the
configured rate instead of total loss. Even policed, the rule rate-limits
legitimate replies from that service port to the whole prefix, so `rate_bps`
must cover the prefix's normal aggregate traffic from those ports; the
configuration reference states the DNS collateral. Each group rule is its own
policer at `rate_bps`, so the traffic a reflection response allows through is
up to the number of group rules times `rate_bps`. Allowing discard needs a
later amendment and router evidence.

**2. Port selection and the no-port case.** An amplification prefix event
intersects its `top_src_ports` with `amplification.reflector_ports`, dropping
and logging ports outside the library, as at host scope. That intersection
selects the groups in §1. The group containing the top-ranked reported port
is admitted first, then the rest in rank order (ADR 028 §4). The library
filter applies only to `from_event`: a static list is written by the operator
and applies its listed ports to every `udp_amplification` prefix event that
selects the playbook, whatever the detector reported. When the intersection is
empty for a `from_event` rule, or no `udp_amplification` prefix
playbook exists, the event falls back to the `udp_flood` prefix playbook, as
it does today and as ADR 028 §5 does for hosts. The mitigation records vector
`udp_flood` and its reason records the fallback, so the change is visible, not
silent. prefixd never synthesizes a protocol-only rule the operator did not
write: the fallback runs the operator's own `udp_flood` prefix playbook under
its own §2 checks, and with none configured the event returns
`accepted_no_playbook`. Refusing instead would leave a reflection attack less
mitigated than it is today because of a library gap.

**3. Guardrails.** §3 applies unchanged to each rule, in dry-run and enforced
modes alike: source allowlist, destination prefix bounds, whole-prefix
ownership, safelist overlap, TTL, rate, creation rate, duplicates and immutable
withdrawal. Source ports do not change destination coverage, so ownership and
safelist checks are the same as for a protocol-only prefix rule. §3 step 6
becomes: require a protocol; `discard` requires at least one destination
port; UDP `police` may match protocol only or protocol plus source ports, and
never a fragment component; TCP `police` requires a destination port.
`check_prefix_l4` enforces this at policy evaluation and when a re-sent event
would extend a saved rule. Source ports keep their own `max_ports` check
(`TooManySourcePorts`), separate from the destination-port check and the
service allowed-port intersection, which applies to destination ports only.
Each rule consumes one slot in every quota, including
`max_active_prefix_per_customer`. A report spanning more than one group can
exhaust the prefix budget; ranked admission places the dominant group first,
and later refusals are reported per rule with `reject_rule` audits and the
existing quota metric. The pre-persistence quota check for a prefix event
runs only when the event extends no saved rule, so a full budget refuses a new
group without blocking the extension of another. Dry run persists the same
rows with `origin_mode = dry-run` and sends no RPC.

**4. Identity and lifecycle.** A rule with source ports already uses the
ADR 028 extended identity (`prefixd:flowspec-match:v2`), which covers the
canonical prefix, protocol and sorted source ports. It is therefore a
different scope, NLRI hash and ownership key from a protocol-only prefix rule
for the same prefix, and the two can coexist. Because a `from_event` rule
matches whole library groups, any later report touching a group extends that
group's rule; only a library or `max_ports` change creates new identities. A
static list is one identity. Unban by `(source, event_id)` withdraws every sibling
rule through the existing durable withdrawal path. Reconciliation already
compares every component through `matches_nlri`. Within a VPN scope the
identity is `(family, RD, components)` as in ADR 032.

**5. Speakers and VPN.** Nothing new is encoded. rustbgpd sends type 6 in
both global and VPN FlowSpec (SAFI 133 and 134) with the same component list;
the automatic `bgp.default_scope` applies as for every detector rule. GoBGP
encodes the rule globally and keeps refusing VPN scope before any RPC.

**6. Compatibility.** Existing playbooks and configurations validate and
behave as before: the change only accepts a playbook shape that is refused
today, and an amplification prefix event without such a playbook keeps
falling back to `udp_flood`. Operators opt in by adding a
`udp_amplification` prefix playbook; no setting, API field, schema or metric
changes. prefixd 0.27 and 0.28 refuse that playbook at load, and a failed
reload keeps the previous playbooks. prefixd 0.26 and older ignore `scope`
and load it as a host `udp_amplification` playbook, so it must be removed
before such a downgrade. Stored rows parse on older binaries, which already
accept manual CIDRs with source ports. The CHANGELOG and
playbook reference gain an entry and the DNS collateral note.

### Qualification

A local RPC acknowledgement or read-back does not show router enforcement.
Before any platform is claimed, a dated receipt for IOS-XR 7.7.x on ASR 9000,
using VPN FlowSpec into one VRF, must show:

- the installed rule as the router reports it, including the source-port
  component inside the VRF;
- the number of source-port values per component the router accepts;
- that traffic from a listed reflector source port to random destination
  ports across the prefix is affected, and other UDP to the prefix is not;
- the effective policing scope, and restoration after withdrawal.

That receipt is tracked separately and is not part of this change. Speaker
fixtures show prefix + UDP + source ports with no destination port through
add, read-back and delete: the shared destination-prefix contract on the mock,
rustbgpd and GoBGP (global), and the rustbgpd VPN release matrix.

### Test plan

Each test names its negative control.

- **Playbook validation.** A `udp_amplification` prefix playbook with
  `from_event` and static source-port police rules loads. Control: the same
  playbook is refused on the current tree ("prefix playbooks do not support
  rules steps"), and the test fails with the new acceptance removed. Refused
  shapes: a discard rule, a rule without source ports, a fragment-only rule,
  a fragment beside source ports, `require_top_ports`, an `action` step,
  blackhole, a second step, and a static list above `max_ports`.
- **Policy.** A prefix event with library ports yields canonical prefix + 17 +
  whole library groups under vector `udp_amplification`, the group holding the
  top-ranked port first even when sorted order differs.
  Controls: ports outside the library alone fall back to the `udp_flood`
  prefix playbook with the fallback reason; with no `udp_flood` prefix
  playbook the event is `accepted_no_playbook`; no path produces a portless
  discard.
- **Guardrails.** `check_prefix_l4` accepts source-port police and refuses
  source-port discard, a UDP fragment match, portless discard and portless TCP
  police. Prefix bounds,
  partial ownership, a safelisted host inside the prefix, and a source not in
  `detector_prefix_sources` each refuse before persistence.
- **Churn.** Single-port reports for every library port produce exactly
  ceil(L / `max_ports`) prefix identities; the host-scope control produces one
  per port. Decoy reports 17, 19, 111, 123 and 137 create two group rules and
  extend them, and a real attack on 11211 is still admitted within the default
  budget. Control: with per-report identities the decoys fill the budget.
- **Quotas.** Each group takes one prefix-budget slot; with one slot left,
  the dominant group is admitted and the others are refused with
  `prefix_customer`; with the budget full, a re-sent event still extends its
  saved group while a new group is refused. Manual CIDRs still do not consume
  the budget.
- **Dry-run parity.** The same events produce the same admit and refuse
  outcomes in both modes, with no speaker call in dry run.
- **Identity and lifecycle.** A source-port prefix rule and a protocol-only
  rule for the same prefix have different scope hashes; a re-sent event
  extends the same identities; unban withdraws every sibling; batch ingestion
  admits the same rules.
