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

Filter by service before taking the first eight distinct eligible ports in
detector order. Denied ports and repeats must not displace a port the service
allows. Refuse a nonempty report with no eligible ports rather than widening
the match. Sort the selected ports and pack them from the left so a reordered
set keeps the same rule identities. Admit chunks by earliest reported member.
Extending a rule requires an exact scope match; old unmatched rules keep their
expiry and rate.

Divide the step rate across planned chunks, not across events. Never reallocate
a refused share. Keep the existing per-rule guardrails, quotas, withdrawal
intent and shared database budget. Source-port steps remain an alternative,
not a product. Distinguish policy omissions from failed admissions in the
[response and stored outcome](../reference/api.md#destination-ports-and-splitting).

Stored historical rules, withdrawals and events are not mutated. Legacy rules,
including lists above the current `max_ports`, keep their original scopes,
rates and withdrawal intent until withdrawn or expired. No migration is needed,
and this amendment claims no new router or FRR live qualification; the
existing per-component limits still govern the configured `max_ports`.

## Amendment: discards of all traffic

Amended 2026-12-25. This extends the amendment for events without destination
ports.

A `discard` that matches the victim and nothing else, not even a protocol, is
wider than the UDP and TCP discards above. A detector ban does not prolong one
that an operator made. A portless `unknown` ban for that host is refused with
`destination_ports_required` before storage, whatever its playbook's action,
and the operator's rule keeps its deadline. Renewal never moves such a rule. A
rule without a readable policy decision counts as an operator's.

A playbook with a `discard` step for `unknown` still creates that rule from a
portless ban, and later bans and renewals extend the rule it created. The
operator chose that response by writing the playbook, and refusing only the
extension would drop the rule at its TTL while the attack goes on.

## Amendment: protocols without ports

Amended 2026-12-25.

A FlowSpec port component is true only for TCP and UDP packets
([RFC 8955 section 4.2.2.5](https://www.rfc-editor.org/rfc/rfc8955.html#section-4.2.2.5)).
A rule for ICMP or ICMPv6 with a port therefore matches no packet, although
both speakers accept it. Some detectors do report a port with an ICMP attack,
because flow exporters put the ICMP type and code in that field.

Policy drops the destination ports of an event whose vector implies protocol 1
or 58, before it selects a playbook. The rule matches the victim and the
protocol, and `require_top_ports: true` does not select it, as for an event
without ports. An `unknown` event keeps its ports: a rule without a protocol
matches them in TCP and UDP. A manual rule that combines `icmp` or `icmpv6` with
`dst_ports` is refused instead of changed, and so is a scrubber diversion with
ports beside any protocol other than 6 and 17.

Stored rules keep their matches, so the controller can withdraw the exact route
it announced. A later ban or a renewal does not extend an ICMP rule with ports.
It ends at its deadline or with its unban, and the next ban creates the rule
that matches.
