# ADR 012: Playbook-Based Policy Engine

## Status

Accepted

## Date

2026-01-15

## Context

When a detector reports an attack, prefixd needs to decide: what action to take (police or discard), what rate limit to apply, what TTL to set, and whether to escalate if the attack persists.

These decisions could be:
1. **Hardcoded** -- Simple but inflexible, every change requires a code deploy
2. **Rule-engine** -- Powerful but complex (Drools, OPA), steep learning curve for network engineers
3. **Playbook-based** -- YAML config files that map attack vectors to response steps, familiar to anyone who's used Ansible

Network engineers write YAML configs daily (router configs, automation playbooks). A YAML-based policy system meets them where they are.

## Decision

Policy is defined in `playbooks.yaml` as a list of playbooks. Each playbook matches an attack vector and defines ordered response steps with escalation thresholds:

```yaml
playbooks:
  - name: udp_flood
    match:
      vector: udp_flood
    steps:
      - action: police
        rate_bps: 10000000
        ttl_seconds: 120
      - action: discard
        ttl_seconds: 300
        require_confidence_at_least: 0.8
```

*Correction, 2026-11-15.* The controller runs only the first step of a
playbook. Later steps and their `require_confidence_at_least` thresholds are
accepted and validated but not executed, and startup, reload and
`PUT /v1/config/playbooks` log a warning for each playbook with more than one
step.

Playbooks are hot-reloadable via `POST /v1/config/reload` or `prefixdctl reload` without restarting the daemon.

## Consequences

**Positive:**
- Network engineers can define policy without writing code
- Hot-reload means policy changes don't require downtime
- Escalation logic is declarative (confidence thresholds, step ordering)
- Easy to audit: `git diff playbooks.yaml` shows exactly what changed
- Playbooks can be version-controlled alongside router configs

**Negative:**
- YAML is error-prone (indentation, type coercion) -- mitigated by validation at load time
- Complex logic (time-of-day rules, customer-specific overrides) would need YAML extensions
- No playbook dependency graph or composition -- each playbook is independent
- Hot-reload doesn't validate against running state (a bad playbook could affect active mitigations on next event)

**Future:**
- Customer-specific playbook overrides (via inventory.yaml)
- Time-based rules (different thresholds during maintenance windows)
- Playbook editor UX enhancements (current UI supports both form and raw YAML editing via `PUT /v1/config/playbooks`)

## Amendment: detector events without destination ports

Amended 2026-11-16.

Service `allowed_ports` filters destination ports a detector reports. It is
not evidence of the attack's ports and never supplies missing event ports.
Two nonempty lists with no intersection refuse admission.

A UDP or TCP `police` event without destination ports produces a victim and
protocol match without a destination-port component. This covers attacks to
unknown ports, including the bundled FastNetMon script's UDP events. It also
rate-limits legitimate traffic of that protocol to the victim: service ports
are not exceptions to the policer. Set `require_top_ports: true` when that
collateral effect is unacceptable; a portless event then matches no playbook.

A UDP or TCP detector `discard` without destination ports is refused. Removing
an inferred service-port list must not silently broaden a discard to all
traffic of that protocol. ICMP, explicit multi-rule matches, blackholes and
operator-specified manual rules keep their existing selection rules.
The same guard applies before a detector extends a saved rule: matching a
manual protocol-only discard does not authorize prolonging that discard.

[ADR 033](033-detector-prefix-mitigations.md) still requires destination ports
for prefix discard and TCP prefix police. Its UDP prefix-police exception
continues to permit protocol-only matches. Both address families and speaker
backends use the same policy result. Persisted rules keep their saved matches
until withdrawn or expired; this change affects new admission.

## Amendment: destination-port splitting for detector action steps

Amended 2026-12-20. This extends the amendment above and the multi-rule
admission model in [ADR 028](028-amplification-matches.md#4-one-response-several-rules).
It applies only to a detector ban whose selected playbook step is an explicit
`discard` or `police` action with destination ports. Manual rules, static
playbook source-port lists, `from_event` source-port plans, fragment rules and
stored rules keep their existing behavior.

A destination list previously became one rule or was refused above
`guardrails.max_ports`. A detector event may legitimately report more ports
than one router accepts per FlowSpec component; refusing the whole ban leaves
the victim unprotected, while silently truncating widens no rule but hides lost
coverage. Instead, split the destination action into multiple rules, one per
nonempty port chunk, retaining the existing one-rule-per-mitigation model.

The first eight distinct reported destination ports are taken in detector order
before intersecting with service `allowed_ports`. Ports after the first eight
are omitted by policy, and the service filter never backfills from the ninth
port; an empty service intersection still refuses as before. The surviving
list is sorted and packed left to right into consecutive chunks of at most
`max_ports`. A `max_ports` of `0` refuses a nonempty list. Six ports at
`max_ports: 5` become chunks `[1, 2, 3, 4, 5]` and `[6]`; reporting the same set
in another order or with repeats extends both chunks. Adding 7 extends the
first chunk, creates `[6, 7]` and leaves `[6]` to expire; removing 7 reverses
that or reuses `[6]` if still live. Removing 6 extends the first chunk and
leaves `[6]` to expire; inserting a new lowest port can replace both chunks.
Reordering more than eight distinct ports can change the selected eight. Rules
match only exact scopes; there is no rewrite or overlap-based extension.

Admission starts with the chunk containing the earliest reported eligible port,
then the remaining chunks by their earliest reported member. Each chunk is
admitted independently under the existing guardrails, quotas, creation rate and
immutable withdrawal intent, and every chunk shares the same single ban
database budget. There is no separate per-event rule cap beyond
`ceil(8 / max_ports)` for positive caps. A partial admission is accepted when
at least one chunk is created or extended.

For a `police` action, the step's `rate_bps` is divided by the number of planned
destination chunks. Each chunk gets the quotient rounded down to a positive
rate exactly representable by the speaker wire encoding; a share that cannot
produce a positive exact rate refuses admission. A refused chunk's share is
never reallocated. Existing scopes retain their original rates when extended.
Rules from different events, and old chunks left live after a port-list change,
are independent, so their combined rate can exceed one step rate; there is no
cross-event rate or rule budget.

An explicit destination action and a multi-rule source-port step are
alternatives, so no source × destination product is created. Fragment rules
are never split. The `udp_amplification` fallback to an action step can split
destination ports; source-port library groups stay unchanged. Opted-in detector
prefix action rules use the same selection and splitting, retaining prefix
bounds, whole-prefix ownership, safelist, protocol and `require_top_ports`
checks.

One warning string distinguishes policy omissions from failed admissions. When
more than eight distinct ports were reported, it includes
`destination ports omitted by policy (first 8 distinct ports only): [..]`,
listing omitted ports. A partial destination split records admitted and
rejected group coverage in the same string, and a server-failure notice is
appended there rather than adding a top-level field. Rule outcomes carry the
existing canonical scope including `dst_ports`, outcome, mitigation ID and
action type, plus the actual `rate_bps` on successful police rules and quota or
reason on refusal. Single-event responses, batch results and generic webhook
results project these rule outcomes; Alertmanager does not map destination
ports. The stored `outcome_reason` records the same omission and partial
coverage alongside linked mitigation IDs.

Stored historical rules, withdrawals and events are not mutated. Legacy rules,
including lists above the current `max_ports`, keep their original scopes,
rates and withdrawal intent until withdrawn or expired. No migration is needed,
and this amendment claims no new router or FRR live qualification; the
existing per-component limits still govern the configured `max_ports`.
