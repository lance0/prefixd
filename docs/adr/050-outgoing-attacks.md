# ADR 050: Record which customer address sent an attack

**Accepted, 2026-12-25.** The record, the endpoint that lists it and the dashboard
page are built.

## Context

Sometimes an address inside the operator's own network sends an attack, usually
because a device was infected. prefixd recognizes such a report, stores it, sends
`event.outgoing_only` and makes no rule. The operator cannot see which customers it
concerns: the ban does not store the customer, the outgoing rates exist only inside
the raw detector payload, a report during a pause is stored only as `paused`, and
the documented cleanup deletes all of it after seven days.

## Decision

- **Only clear cases.** An address sent an attack when the detector said `outgoing`
  and both incoming rates are strictly below a tenth of the outgoing ones. A victim
  that answers an attack fails this test, so it is never listed as a sender. Some
  real senders are missed. The test exists once, in Rust (`sends_attack`).
- **Two rates say it.** `events.sent_bps` and `events.sent_pps` are written only
  when the test passes, whatever the outcome, so also during a pause.
  `sent_pps IS NOT NULL` means "this address sent an attack". Queries use that
  condition as written, because the partial index `idx_events_sent_attacks`
  needs it.
- **The list reads only the index.** `idx_events_sent_attacks` holds every column
  of the list, so a cold database does not fetch one table page for each report.
  PostgreSQL refuses an index entry over about 2,700 bytes, and a refused entry
  would lose the report. So `source` stays limited to 1024 bytes, and a customer ID
  and the POP are limited to 255. PostgreSQL reads the table for rows newer than its
  last vacuum, so `events` is vacuumed after every 10,000 inserts.
- **The customer at the first report.** `events.customer_id` is set for every ban
  before the pause check and before any refusal. A resend or a later change of the
  inventory does not move an old attack to a new customer. A report that first waits
  for a withdrawal takes the customer from the inventory that decides it. The audit
  entry of a refused report names the customer too.
- **The kind of what was sent.** For a report that passes the test, the native
  FastNetMon endpoint reads the outgoing protocol counters. All other reports,
  including mixed outgoing ones that can get a rule, keep the incoming counters.
- **90 days.** The documented cleanup keeps these reports for 90 days and other
  events for 7. They are addresses of customers, so an operator may choose less.
- **Nothing from the past.** Attacks reported before the upgrade are not in the
  list: migration 042 fills no old rows, and the cleanup deletes them after 7 days.

- **The text and the CSV are about one address.** The dashboard makes both from one
  entry, without its customer, detectors and POPs, so nothing about others can get
  into what an operator passes on. A partial list gives neither.

prefixd makes no rule against outgoing attacks and contacts no customer.

## Consequences

- An infected device can fake its source address, so the recorded address may not be
  the sender. An address is also not a person: behind carrier-grade NAT only the
  operator's own records say who used it.
- Alertmanager and generic webhook reports carry no direction. They store the
  customer but never sent rates.
- `GET /v1/reports/outgoing` lists the addresses. Reports of one address and
  customer at most an hour apart are one attack, because a detector can report the
  same attack again and again. The answer has no attacked address: those exist only
  in the raw detector text, which the query never reads.
