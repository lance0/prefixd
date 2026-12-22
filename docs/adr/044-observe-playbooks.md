# ADR 044: Observe a playbook before enforcing it

## Status

Accepted 2026-12-22. The setting, its safety checks, recording and totals are built.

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
if only that one were switched to enforce. The preview and recording both use
it, so they cannot disagree.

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
`unban_reported_at` changes later.

**A queue and one worker record.** A ban or unban whose local decision is final
adds a job to a queue in memory, without waiting, while it still holds the
lifecycle lock. So the queue has the order of the decisions, also when the clock
steps back. The queue holds 256 jobs; a full one drops the job and counts it.
A ban takes its place before it copies anything for the job, and a job with very
long port lists is dropped too, because the detector sets their length.
Nothing else about recording runs in the path of a real decision. An earlier
draft recorded inside the ban: one slow table then held up the later events of
a batch, and an unban could overtake the ban before it.

One read of the configuration gives the ban its enforced playbooks and the job
its observing ones. The job also carries what the ban read for its own decision:
the inventory entry, the correlation thresholds, the raw scores of its signal
group with the instant of the gate, and the times of the rules it extended before and after. A trial counts
its TTL and lifetime from when the ban began to admit rules, so a slow real rule
does not shorten it.

**The live state is a later estimate.** The worker reads live rules, quotas and
the safelist in one snapshot, and stores its time as `checked_at`. It takes out
what this ban itself created or extended, because that would not have happened.
An extension stays when something else wrote the rule since, also when that
write moved neither deadline.
A job that waited more than 10 seconds, with the wait for this read, is stored
as `not_evaluated`.

**A row shows what would really have been installed.** A rule that matches a live
one extends it and keeps its action and rate, in observe as in enforce. The
`effective` fields hold that result next to what the playbook asks for.

**A record shows both sides.** It has the code that enforce mode would give, and
the event's real outcome with the rules it created or kept. An event refused
before storage is recorded too: a working police playbook beside a refused
discard is a main reason to observe. The row records the local decision. A
controller that loses its fence just after it can still answer `503`.

**An unban report marks the rules it matches.** `unban_reported_at` is when it
arrived, not when a rule would have ended. A hold, or another report of the same
source that extended the rule, can have kept it. The task that commits the unban
queues the mark, so a client that disconnects cannot lose it. A replay
marks nothing. When the reply to the commit is lost, prefixd does not know the
result, and no mark is made.

**Identity is one decision.** The worker judges a job once and keeps the row IDs
for its three retries, so a lost `COMMIT` reply adds nothing twice. Each write
holds a PostgreSQL advisory lock for the POP through its commit, so a mark never
overtakes an insert that is still committing. The event ID is not unique: a
refused event sent again, and a stored one that failed without a rule, are new
decisions with their own rows. Every write checks the fence turn of the
original decision.

**Observation work has its own two connections.** The worker, the list and
removal share them, so a stuck table never takes one from a real ban. Only the
queries on observations are apart: a list request still checks its token on the
main pool, like every request.

**The table is bounded.** Each POP keeps at most 200,000 rows and 30 days. An
insert first removes the oldest rows it needs the room of, in the order of the
decisions. Removal by age goes by the time in the row, so rows from a clock that
was ahead do not hold it up.

**Totals compare policies, not names.** A rename keeps the same totals. A
policy edit starts new ones. One PostgreSQL statement counts the events and
rule decisions in the window and merges the times of proposed new rules for
each policy and match. An extension adds no rule. An unban shortens only the
marked times, and never past a hold. Overlapping reports from another source
can therefore keep the same rule running. This estimate does not replay the
maximum lifetime across repeats or bring in rules started before the window.
Totals and the list share two read permits and the same three-second limit.

## Not built yet

The queue is lost when the process ends.

## Alternatives

- **Stop at an observing match.** Rejected: adding an observing playbook above a
  working one would silently remove protection.
- **Store observations as dry-run mitigations.** Rejected for the reason above.
- **Record inside the ban, with a time limit.** Rejected: it can delay the next
  real decision, and it cannot order a ban and an unban.
- **Write the record with the event.** Rejected: a fault in observing could then
  refuse a real ban.
- **Match renamed playbooks by their policy.** Rejected: a rename with any other
  edit escapes it.
- **Warn about a takeover without confirmation.** Rejected for saves: the
  operator expects observe to be the safe choice.
