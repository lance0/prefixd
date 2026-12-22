# ADR 044: Observe a playbook before enforcing it

## Status

Accepted 2026-12-22. The setting, its safety checks and recording are built.
Totals per playbook are planned.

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
if only that one were switched to enforce. The preview and recording both use it, so they
cannot disagree.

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

**Observations have their own table.** `observed_rules` holds one row per event,
observing playbook and rule. A row is never a mitigation: one marked as observed
would take a rule's place in ownership, quotas and startup checks. Only
`unbanned_at` changes later.

**Recording comes after the real answer.** One read of the configuration gives
the ban its enforced playbooks and the record its observing ones. The ban is
decided, answered and out of the lifecycle lock before the record begins.
Recording has one second for its reads, checks and write. After a failure or a
slow record it pauses for 10 seconds, because the events of a batch run one after
another. A crash in between loses that record. Writing it with the event would
let a fault in observing refuse a real ban.

**A record shows both sides.** It has the code that enforce mode would give, and
the event's real outcome with the rules it created or kept. An event refused
before storage is recorded too: a working police playbook beside a refused
discard is a main reason to observe.

**An unban marks the rules it would have reached.** The mark is one update after
the unban commits, and never changes its answer. It carries the unban's own
time, even when the clock stepped back past the ban.

## Not built yet

Nothing adds up the records into totals per playbook, such as how many rules
there would have been and for how long. Nothing deletes old records.

## Alternatives

- **Stop at an observing match.** Rejected: adding an observing playbook above a
  working one would silently remove protection.
- **Store observations as dry-run mitigations.** Rejected for the reason above.
- **Match renamed playbooks by their policy.** Rejected: a rename with any other
  edit escapes it.
- **Warn about a takeover without confirmation.** Rejected for saves: the
  operator expects observe to be the safe choice.
