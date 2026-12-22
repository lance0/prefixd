# ADR 044: Observe a playbook before enforcing it

## Status

Accepted 2026-12-22. The setting and its safety checks are built. Recording is
planned.

## Context

An operator who tunes a playbook has two ways to try it. Global `dry-run` stops
all real protection, and the event preview explains one sample at a time.
Neither shows how a new playbook would answer live attacks while the current
ones keep working.

## Decision

A playbook in `playbooks.yaml` has a `mode`, `enforce` or `observe`. Absent
means `enforce`.

**Real decisions skip observing playbooks.** Ingest drops them before it selects
a playbook, so they cannot create, extend or renew a rule, use quota, name a
signal group or meet its corroboration. A corroborating signal and the
confidence refresh look up a group's playbook by its stored name; an observing
playbook then counts as removed. The coverage check that refuses unreachable
playbooks ignores observing ones, so a tuned copy can sit above its original.

**Evaluation is separate.** One function tries each observing playbook alone, as
if only that one were switched to enforce. The preview uses it now. Recording
will use the same function, so the two cannot disagree.

**A switch to observe names what may take over.** Removing a small police rule
from real selection can hand its reports to a catch-all discard below. The
check compares matchers and reports every enforced playbook that may answer,
and whether nothing may match. It includes the `udp_amplification` fallback to
`udp_flood`, which any overlapping playbook that needs reported library ports
can trigger. It can name a playbook that no report reaches, but it does not
claim certainty. A test compares it with the real selector over many small files.

- A `PUT` that lets a discard or blackhole playbook take over is refused with
  `409 takeover_unconfirmed` until the request lists each takeover: the switched
  playbook, the one that takes over and its action. A confirmation of one
  consequence cannot pass for another.
- Startup, reload and `--check` only warn, because the file is the operator's
  own edit. A refusal at startup would cost all protection.
- The answer also lists the active rules created under the playbook's name. The
  switch does not withdraw them. The list is a snapshot, not proof that nothing
  else remains.

**A switch to observe is its own save.** A `PUT` can move one enforced playbook
to observe. When it does, or when it adds or edits an observing one, it must
leave the name, policy and order of every enforced playbook alone. A rename or
edit in the same save could otherwise hide the switch from the report, the
confirmation and the audit. Two switches could together hand reports to a
playbook that only one of the two reports names.
Moving a playbook to enforce has no such limit, because its original often has
to go in the same save. A reload cannot refuse: it reports the switches it can
name and warns that the list may be incomplete.

**An old client cannot enforce by accident.** While a playbook observes, a `PUT`
must name the mode of every playbook. A shorter rule misses a client that gives
the observing policy the name of an enforced one.

Observed decisions raise no alerts. At most eight playbooks can observe.

## Not built yet

prefixd does not record what an observing playbook would have done. Recording
will store observations in their own table, after the real ban has its answer
and outside the lifecycle lock. Observations will never be mitigation rows: a
row marked as observed would take a rule's place in ownership, quotas and
startup checks.

## Alternatives

- **Stop at an observing match.** Rejected: adding an observing playbook above a
  working one would silently remove protection.
- **Store observations as dry-run mitigations.** Rejected for the reason above.
- **Match renamed playbooks by their policy.** Rejected: a rename with any other
  edit escapes it.
- **Warn about a takeover without confirmation.** Rejected for saves: the
  operator expects observe to be the safe choice.
