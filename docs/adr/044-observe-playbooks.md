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
`udp_flood`. It can name a playbook that no report reaches, but it does not
claim certainty.

- A `PUT` that lets a discard or blackhole playbook take over is refused with
  `409 takeover_unconfirmed` until the request names that playbook.
- Startup, reload and `--check` only warn, because the file is the operator's
  own edit. A refusal at startup would cost all protection.
- The answer also lists the switched playbook's live rules. The switch does not
  withdraw them.

**An old client cannot enforce by accident.** While a playbook observes, a `PUT`
must name the mode of every observing or unknown playbook.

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
- **Warn about a takeover without confirmation.** Rejected for saves: the
  operator expects observe to be the safe choice.
