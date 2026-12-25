# Outgoing attacks

**History > Outgoing attacks** lists the addresses in your own network that sent
attack traffic to others, usually because a camera, router or computer was
infected. Every signed-in user can read it. prefixd makes no rule for these
reports and contacts nobody; you decide whom to tell.

## Read the list

Each entry is one address and the customer it had at the time of the reports. An
address that moved has one entry per customer, and the details name today's
customer if that is another one. The addresses with attacks on the most days come
first.

Reports of one address that follow each other within an hour are one attack.
"5 attacks on 3 days" means that attacks started on three different UTC days. The
list follows the time zone in **Preferences**; the details, the text and the CSV
use UTC.

## What the list leaves out

The list shows only clear cases, so a missing address is no proof that it sent
nothing:

- **Detectors that don't report a direction.** Alertmanager and generic webhook
  reports never appear. [FastNetMon](detectors/fastnetmon.md#outgoing-reports)
  reports can, and so can [events](../reference/api.md#outgoing-reports) that send a
  `direction` with both rates.
- **Traffic in both directions.** An address counts only if it sent more than ten
  times what it received, in packets and in bits. Otherwise a victim that answers
  an attack would look like an attacker. Floods that get an answer for each packet
  and most open DNS servers fail this test.
- **Reports that are gone.** The list starts with the upgrade that added it, and the
  [documented cleanup](troubleshooting.md#database-growth) keeps these reports for
  90 days.

A period with more than 10,000 attacks gives a partial list. The page says so and
turns the text and the CSV off, because their numbers could be too low. Choose a
shorter period.

## Before you contact someone

- **An address is not a person.** Behind carrier-grade NAT, or where addresses
  change, look up in your own records who used it at the time of each attack.
- **A source address can be faked.** An infected device can send with the address of
  another one, so the listed address may not be the sender.
- **It can be harmless.** A large legitimate UDP upload can pass the test.

## Tell the customer

Open an entry and choose:

- **Text for the customer**: a short, friendly message about this one address, with
  the period, how often it happened and what usually helps. Copy or download it,
  change what you like, and send it yourself.
- **CSV**: one row for each attack of this address, for a technician.

Neither names the customer, another address of yours, a detector, a POP or an
attacked network. An entry for a whole network has a CSV but no text, because it
names no single address.

To read the same list in a script, use
[`GET /v1/reports/outgoing`](../reference/api.md#list-addresses-that-sent-attacks).
