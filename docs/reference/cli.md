# CLI Reference

`prefixdctl` is the command-line tool for interacting with prefixd.

## prefixd-router-check

`prefixd-router-check --config router.json --rules rules.json [--json]`
checks UDP host discards with one destination port on vJunos-router
25.4R1.12, not physical MX. See [setup, input and exit codes](../how-to/juniper.md#check-udp-discard-with-prefixd-router-check).

Each table must come from one direct peer. The reader checks all paths and
filter entries twice, including other hosts, before reporting results.
Other rules can match a host alone, TCP or UDP on that host, or one TCP or
UDP destination port. The reader recognizes discard and the shipped 1, 5
and 10 Mbit/s police actions for those selectors. It also recognizes the
shipped ICMP host discard (IPv4 protocol 1, IPv6 protocol 58, no port, type
or code). Asking for an ICMP or police verdict returns `unsupported`.

A police action on the requested key or an overlapping active rule gives
`unknown`, regardless of filter order. A portless rule covers all ports of
its protocol. An unreadable selector, inconsistent counts or an unmatched
filter entry makes the whole table `unknown`.

For each requested family with supported rules, stderr reports disjoint
paths once per selector, for example `IPv4 skipped: discard=0 police=5`.
A failed table check reports `unknown` instead of counts. No other router
addresses appear in the summary. `--json` keeps the result array on stdout.

The private key must be a regular file that only its owner can open (mode 0600 or
0400). Otherwise both kinds of check refuse it: this one exits 3 before it connects.

To check current intent without a rule file, use matching builds and a
controller from 0.31.0 on. The reader has no controller client.

```bash
set -o pipefail
prefixdctl --token-file "$HOME/.prefixd-ops-cli.token" mitigations list --router-check |
  prefixd-router-check --config router.json --rules - --json
```

`--router-check` takes no filters, paging flags or `--format`. It reads
`/v1/health/detail` and `/v1/mitigations` with Viewer access or higher.
It requires an enforced, non-standby controller and requests one page of
up to 1,000 active or legacy escalated rows for its exact POP. It includes
only unexpired rows from enforced admission with an explicit null
`withdrawal_pending`. A pending withdrawal, a different POP, a simulation
or an unknown origin cannot yield a missing rule. Unsupported matches and
actions stay in the list as `unsupported`, including police and multi-port rules.

The CLI refuses an incomplete page, missing withdrawal information or more
than 512 eligible rows before printing anything. It writes a versioned JSON
object to stdout, not the ordinary list array. Pipe it directly. `--rules -`
accepts only this format. It prints the POP and list request start (UTC) on
stderr and adds `mitigation_id` to each result. File input keeps its old output.

Use synchronized clocks. The reader refuses empty input, an unrecognized
object, a future timestamp or a list aged 30 seconds or more. A valid empty
list reports `no live rules to check`. These refusals exit 3 with no results.
The reader checks time before and after the router read. A rule expired at
either check gets `unknown` with reason `expired` (exit 2). Other rules keep
their verdicts. An expired rule can still overlap another rule on the router.
The list is not a lock or proof of export. Intent can change during the read,
and a same-key replacement can match an older installation. Recheck the ID
before acting.

### Repeated reads with --watch

`prefixd-router-check --watch --config-dir DIR --out-dir DIR` reads up to 16
routers again and again and keeps one report file for each. The controller loads
the files in `/run/prefixd-router` and shows what they say on the rule page. See
[setup](../how-to/juniper.md#show-the-router-reports-on-the-rule-page).

Each file `NAME.json` in the settings folder describes one router. `NAME` has 1
to 32 lowercase letters, digits or hyphens. Other fields stop the start:

| Field | Meaning |
| --- | --- |
| `router`, `user`, `key`, `known_hosts` | Management address and login, as for a single check |
| `peer`, `local` | IPv4 addresses of the speaker and of the router in their BGP session |
| `min_wait_seconds` | Optional. Shortest wait between two reads, 30 (default) to 120 |

There is no `profile`: every Junos version is read. The reader also refuses to
start with two files for one `router` or one `local` address.

The report folder must hold reports only. At the start the reader removes the
ones an earlier reader left. It recognizes them by their name and content. With any other
file or a link in the folder it removes nothing and does not start. It writes
`NAME.json` (mode 0640) after each read, and removes it on SIGTERM or SIGINT, or
when a write fails.

| Report field | Meaning |
| --- | --- |
| `started_at`, `finished_at`, `interval_seconds` | When the read ran, and the time until the next one |
| `version` | Junos version as the router names it |
| `families` | For `ipv4` and `ipv6`: `rows`, or an `error` for that family |
| `error` | Why the whole read failed, instead of `families` |

A row has the destination `dst`, the `match` (protocol and ports), the `rate` in
bytes per second (0 discards) and a `state`: `installed`, `adding`, `refused` or
`unclear` with a `reason`. `installed` means that the route, its programming
text and the filter entry agree. It does not prove that packets are dropped.
A part that cannot be read is `null`.

After a good read the reader waits nine times as long as the read took, 30 to
120 seconds. After failures it waits 30 seconds, then twice as long each time, up
to 300. A read in which both families failed is a failure too. A new failure is one
line on stderr with a code, the request and the element; the same failure in the next
reads is not repeated. The line never contains a value from the router. Common codes:

| Code | Check |
| --- | --- |
| `key` | The private key must be a regular file without any group or other permission |
| `connect`, `timeout` | Address, port 830, host key, login |
| `rights` | The login class must be exactly the documented one |
| `session_down` | The router has no established session with `peer` |
| `size` | A reply or the report is over its limit |
| `clock_set_back` | The clock of the reader was set back during the read |
| `not_covered` | The session is internal, uses another `local` address or is in a routing instance |

The exit code is 0 after a signal and 3 when the reader cannot start.

## Installation

The CLI is built alongside the daemon:

```bash
cargo build --release
./target/release/prefixdctl --help
```

Or use the Docker image:

```bash
docker run --rm --entrypoint prefixdctl ghcr.io/lance0/prefixd:0.32.0 --help
```

Use the release tag that matches your controller. `latest` and `main` follow
the main branch, not a release; see
[image publication](../how-to/deployment.md#image-publication-and-selection).

For a short interactive command, add this alias to your Bash or Zsh configuration:

```sh
alias pfx=prefixdctl
pfx status
```

Scripts and container commands continue to use the installed `prefixdctl` binary.

## Configuration

### Environment Variables

```bash
export PREFIXD_API=http://localhost         # API endpoint (nginx entrypoint)
# An operator API token, minted once in the controller service
(set -C; umask 077; docker compose exec -T prefixd-rustbgpd \
    prefixdctl tokens create --name ops-cli --scope operator > "$HOME/.prefixd-ops-cli.token") &&
  export PREFIXD_TOKEN_FILE="$HOME/.prefixd-ops-cli.token"
```

`tokens create` prints only the secret on stdout, so the redirect stores just
the token; it is shown once and cannot be retrieved later. `set -C` refuses to
overwrite an existing file, so running the block again cannot destroy a working
token. If `tokens create` itself fails, it leaves an empty file: check with
`ls -l`, remove it only if its size is 0, and run the block again. Names are
never reused, so use a new `--name` if that one is taken. The `umask` creates the
file with mode 0600. prefixdctl needs only read access to it, so mode 0400
owned by the account that runs prefixdctl is enough; prefixdctl does not check
the mode. Leave `PREFIXD_TOKEN` unset, since both together are a usage error.
Use `prefixd-gobgp` with the `gobgp` profile.

On the Compose stack, `scripts/compose-bootstrap.sh rustbgpd` (or `gobgp`)
mints an operator token into `.prefixd/cli.token`, mode 0600; see the
[quickstart](../tutorials/quickstart.md#start-and-log-in). Compose sets
`PREFIXD_API=http://127.0.0.1:8080` in both controller services, so the CLI
inside the controller needs only the token. Pass it on stdin, so it never
enters the container's environment or the Docker API:

```bash
docker compose exec -T -e PREFIXD_TOKEN_FILE=/dev/stdin prefixd-rustbgpd prefixdctl status < .prefixd/cli.token
```

### Command-Line Options

```bash
prefixdctl -a http://localhost <command>

# Direct daemon access (without nginx)
prefixdctl -a http://127.0.0.1:8080 <command>
```

Pass the token through `PREFIXD_TOKEN_FILE` or `PREFIXD_TOKEN` rather than
`--token`: other local users can read command-line arguments through `ps` and
`/proc`, and a flag lands in shell history. A token file keeps the token out of
the environment as well.

| Option | Env Var | Description |
|--------|---------|-------------|
| `-a, --api` | `PREFIXD_API` | API endpoint URL |
| `-t, --token` | `PREFIXD_TOKEN` | API token (`prefixd_...`), sent as `Authorization: Bearer` |
| `--token-file` | `PREFIXD_TOKEN_FILE` | File holding the API token on one line, such as `/dev/stdin`; a trailing newline is allowed |
| `--session-cookie` | `PREFIXD_SESSION_COOKIE` | Cookie header from a signed-in session (Admin for identity management) |
| `-f, --format` | - | Output format: `table` (default) or `json` |

A token file holds one token on one line, at most 1 KiB. `/dev/stdin` on a
terminal echoes what you type, so redirect a file or pipe into it rather than
typing the token. Only commands that call the API read it; the local database
commands (`operators`, `tokens`, `migrations` and `rollback`) ignore it, so it neither
consumes the stdin of `tokens verify` nor blocks them when unreadable.

If no CA certificates load, the database commands still work, and so does every
command with an `http://` API, such as the one inside the controller container.
With an `https://` API, or a redirect to one, a command fails with an error and
exit code 3. Certificate checks are never skipped.

Help output names these variables but never prints their values. prefixdctl
never sends both credentials: a token and a session cookie together, from flags
or the environment, is a usage error (exit 2) before any request. So is a token
together with a token file, and a token file that cannot be read or holds more
than one line; those errors name the file, never its contents. The
controller would use only the token. A token together with `user:password` in
`--api` (`PREFIXD_API`) is a usage error too: the userinfo would become an
`Authorization: Basic` header beside the token, which the controller refuses.

An empty or whitespace-only token or session cookie, from a flag or the
environment, counts as unset. prefixdctl sends no credential for it and does not
treat it as a second credential, so `PREFIXD_TOKEN=` beside a valid
`PREFIXD_TOKEN_FILE` uses the file. A token file that is empty or holds only
whitespace is still a usage error (exit 2).

For a `401` with an authentication code, prefixdctl suggests setting a
credential only when none is left after blank values are dropped. If it sent
a token or session cookie, including one read from a token file, it says that
credential was rejected instead. A bare HTTP `401` gets the same guidance.
A JSON error with a missing or incompatible code keeps exit 4 without that hint.

`PREFIXD_API_TOKEN` is no longer read. When it is set and no token or token file
is, prefixdctl warns `PREFIXD_API_TOKEN is set but no longer read; set
PREFIXD_TOKEN to an API token`, so a stale shell gets a clear message instead of
a bare 401.

HTTP command examples below assume an operator token in the file that
`PREFIXD_TOKEN_FILE` names. The CLI does not perform session login; use
`--session-cookie` or `PREFIXD_SESSION_COOKIE` for a session-only command.

### Required access

Roles are the minimum role or higher. An admin token acts as Admin and an
operator token as Operator; a Viewer needs a session. The bootstrap
`.prefixd/cli.token` is an Operator token.

| Command | Minimum access |
|---------|----------------|
| `status`, `peers`, `doctor`, `inventory coverage`, `speaker list-routes`, `mitigations list`, `mitigations get`, `events list`, `events show`, `signal-groups list`, `signal-groups show`, `safelist list`, `scrubbers list`, `diversions list`, `diversions get`, `automation status`, `update verify` | Viewer |
| `mitigations preview`, `mitigations extend`, `mitigations withdraw`, `events preview`, `audit list` | Operator |
| `mitigations create` | Operator for a global or VPN destination rule; Admin for `--source-only` |
| `mitigations upstreams` | Admin |
| `safelist add`, `safelist remove`, `reload`, `scrubbers arm`, `diversions preview`, `diversions create`, `diversions withdraw`, `automation pause`, `automation resume` | Admin |
| `send-corroborator` | Ingest token bound to `--source`, or Admin; an Operator or Viewer token gets `403` |
| `operators create`, `operators list`, `tokens create`, `tokens list`, `tokens revoke`, `tokens verify`, `migrations`, `rollback` | Local PostgreSQL access; no API token or HTTP role |
| `version` | Local; no API call |
| `update check` | Public `GET /v1/health`; no credential needed |

---

## Daemon startup options

The daemon, `prefixd`, accepts `--adopt-legacy-speaker` with `--config PATH`.
This one-shot command adopts existing database history onto its verified original
speaker configuration, audits the change and exits before connecting to the
speaker or starting the API. It cannot force a different target or replace an
existing assignment. Follow the backup and stop procedure in the
[speaker ownership upgrade guide](../how-to/upgrading.md#speaker-ownership-upgrade)
before using it. This is not a `prefixdctl` command.

`prefixd --retire-dry-run-intent` is the other one-shot option. It retires this
POP's unexpired dry-run mitigations through audited, local-only withdrawals and
exits before connecting to the speaker or starting the API. Enforced startup
refuses to run until it does. It can't be combined with
`--adopt-legacy-speaker`; see
[mitigation origin mode](../how-to/upgrading.md#mitigation-origin-mode).

`prefixd --check` validates the configuration directory and exits before
connecting to PostgreSQL or the speaker. It loads every file startup loads and
runs the configuration checks startup makes before opening the database,
prints each error to stderr with its file on its own line, and exits 1 on any
error; a clean run prints a one-line summary and exits 0. It also prints whether
each source keeps [attacks open](configuration.md#open-attacks). Checks that need a
live speaker or database are skipped and named in the output. Unknown keys are
reported for each load, as startup warns about them. It can't be combined with
`--adopt-legacy-speaker` or `--retire-dry-run-intent`; like any usage error,
that exits 2. See
[configuration validation](configuration.md#validation) for the Compose
one-liner and the full list of checks.

`prefixd --version` prints the daemon version, such as `prefixd 0.32.0`, and
exits.

## Commands

### Version

`prefixdctl version` reports the **local CLI** without contacting a controller.
`prefixdctl -f json version` prints `local: true`, `binary`, `version` and
`build`. The existing `prefixdctl --version` still prints only the program
name and package version.

```text
prefixdctl 0.32.0 (local binary)
Local build: release 4c9faffd280b clean
```

Use `prefixdctl status` for the **running controller**. The same package
version can describe a different build, as in the example below. JSON status
includes the controller's `version` and `build` from authenticated health
detail. An older controller without build metadata shows `unknown`, with a
null commit and dirty flag in JSON. An unreadable build part also reads as
unknown and never hides the rest of the status. Neither command verifies a release.

### Status

```bash
# Overview of daemon status
prefixdctl status

# Illustrative output with rustbgpd:
# Status: healthy
# Mode: enforced
# Controller version: 0.32.0
# Controller build: main faa8f701847f clean
# Active Mitigations: 12 (active intent; not confirmed by the router)
# Speaker: rustbgpd
#   Daemon version: <rustbgpd-version>
#   Daemon uptime: 43200s
#   Daemon ready: true
#   Observed at: 2026-10-18T12:00:00Z
#
# Components:
#   ● Database: connected
#   Schema: applied 32, expected 32
#   ● Peer observation: connected
#   Pending withdrawals: 1 (oldest: 1m ago)
#   Automatic mitigations: active
#
# BGP Sessions:
#   Router sessions: 1/2 established (1 disabled)
#   ○ Router 192.0.2.1 is not connected (max_prefix_latched)
#   ○ 192.0.2.1 - idle (admin_state: max_prefix_latched)
#   ● 192.0.2.2 - established (admin_state: enabled)
#   ○ 192.0.2.3 - active (admin_state: operator_disabled)
#
# Illustrative degraded output:
# Status: degraded
# Reason: flowspec_export_unexported: An active FlowSpec rule is committed to no Established peer; see speaker.flowspec_exports.unexported.
#   FlowSpec unexported 203.0.113.10/32: no_established_peer - No peer session is Established, so no router is sent the route.
# Reason: router_session_down: An enabled router session is not Established; active rules are not applied there. See router_sessions.
# Mode: enforced
# ...
```

`Mode` is the running operation mode, `enforced` or `dry-run`, read from
`GET /v1/config/settings`; `--format json` adds it as `mode`. Status therefore
makes two requests, both readable by any role. When the mode cannot be read,
or takes more than 3 seconds, body included, status prints `Mode: unavailable`, leaves `mode` out of the JSON, warns on
stderr, and still reports the health it read; the exit code follows the
health request alone. When the controller's withdrawal backlog read fails,
status prints `Pending withdrawals: unknown`, never zero; an observed empty
queue prints `0 (oldest: none)`.

`Automatic mitigations` is `active`, `paused since <time>` with the actor and
reason if your role can read them, or `unknown` when the state could not be
read. It is absent with a controller that predates the pause. Pause and resume
with `prefixdctl automation pause` or `automation resume`, or through the
[API](api.md#automation-pause).

`Schema` compares the highest migration recorded in PostgreSQL with the
version the running controller expects, not the CLI's version. If the
controller cannot confirm the applied version, `status` prints `applied
unknown` and JSON keeps `schema.applied: null`. Older controllers omit
`schema`, so their output has no schema line.

If the active count is unknown, `status` prints `Active Mitigations: unavailable`
and JSON reports `active_mitigations: null`. Otherwise human output adds
`(active intent; not confirmed by the router)` to the active count, except in
dry-run mode. The count is stored intent and can include simulated rows; it
does not show that any rule reached the speaker or a router. JSON keeps the
count unchanged.
`Scrubber readiness: unavailable` means the enabled scrubber's profile
read timed out, not that every profile is unready.

A successful empty peer read prints `No BGP peers configured.` followed by a
sentence that names the guide for connecting a router. When health is `degraded`,
status prints one `Reason: <code>: <message>` line
for each entry in the health response's stable `reasons` list (for example
`router_session_down` when active rules reach no Established enabled router, or
`flowspec_export_unexported`). For `flowspec_export_unexported` and
`blackhole_export_unexported`, status also prints one indented line for each
fresh entry (`retained: false`) in the `speaker.flowspec_exports.unexported` or
`speaker.blackhole_exports.unexported` list, with its prefix, bounded export
reason and message (for example `no_established_peer`). It prints at most 32
of these lines per list, then `and N more` for the rest; the full list stays
in `/v1/health/detail`. All reason and export text uses the same
terminal-safe escaping as peer names. `router_sessions` prints
enabled/disabled/established counts and each down enabled peer's name or description and state, including latch states such as
`max_prefix_latched`, `session_crash_latched` and `pfx_ct`. When enabled peers
exist but none is Established, status prints `No router session established`.
`unknown` and `error` router-session reads print distinct unavailable/unknown
lines. The `-f json` output keeps its established fields, including the
additive `reasons` and `router_sessions` fields; the indented export-reason
lines are human-only. A successful health read still exits 0 when status is
`degraded`; exit codes describe request success, not health.

When playbooks only [observe](configuration.md#observe-a-playbook-before-enforcing-it),
status prints `Observing, installs no new rules:` with their names. JSON lists them
in `observing_playbooks`.
`Playbook TTL warning:` identifies each playbook whose FlowSpec first step is
outside the running limits (`playbook_ttl_warnings` in JSON when nonempty).
`Protection warning:` identifies each current inventory and safelist warning,
such as an empty inventory or customers whose addresses in one family are all
safelisted. JSON keeps the list under `protection_warnings`, always present:
`[]` when there are no warnings and `null` when coverage could not be read.
Human output prints `Protection warning: unknown` for `null` and for a
controller that omits the field. Warning text uses the same terminal-safe
escaping as peer names. These warnings do not change `status`, readiness or
exit codes.

In dry-run mode, a simulated mitigation is local intent and is not announced.
The FlowSpec and blackhole export summaries exclude dry-run rows, and
`router_session_down` applies only in enforced mode. With one fresh dry-run
mitigation and no other fault, `prefixdctl status` prints `Status: healthy` and
no `Reason:` lines on either the rustbgpd profile or GoBGP; GoBGP has no export
observer, so it cannot report `flowspec_export_unexported` there. Any
independent degradation reason still appears.

`router_sessions.admin_state` maps each peer name exactly as `bgp_sessions` to
its administrative or latch state: `unspecified`, `enabled`,
`operator_disabled`, `config_admin_down`, `max_prefix_latched`,
`session_crash_latched` or `unknown` for a value this controller does not know
(rustbgpd); GoBGP reports `admin_disabled`, `pfx_ct`, `enabled`, `unspecified`
or `unknown`. The map is omitted when observation is unsupported or failed,
and by controllers that predate it; a successful read with no peers reports
`{}`. When the map is present, status appends `(admin_state: <value>)` to each
BGP session row and shows `unknown` for a peer missing from the map; an older
controller keeps the previous rows. Status JSON includes the map unchanged
under `router_sessions`, while `bgp_sessions` stays the raw FSM state map.

### Inventory import from NetBox

```bash
prefixdctl inventory import netbox [FILE] [--source LABEL] [--base FILE]
prefixdctl inventory import netbox [FILE] --output [--init | --additions-only [--reload] | --reload]
```

Compare with `FILE` (default `inventory.yaml`) without writing. Use table
output. Set `NETBOX_URL` to the HTTPS origin, `NETBOX_SOURCE` or `--source`
to a stable label (lowercase letters and digits only), and exactly one of
`NETBOX_TOKEN_FILE` (private file) and `NETBOX_TOKEN` (v2 token). These settings
are separate from controller authentication. NetBox 4.7 must allow two matching
reads in five minutes. Each request has 30 seconds and 16 MiB; each scan has
4,000 collection pages, 250,000 rows and 256 MiB.

`--base` merges a separate manual inventory. `--output` replaces the whole file
after validation. `--init` permits creation only. `--reload` checks the running
baseline, requests reload after replacement and verifies the result.
`--additions-only` holds edits as well as losses. Without `--reload`, publication
needs no controller credential. For verification and reload use an Admin
credential, not the bootstrap Operator token.
For reviewed losses, add `--accept-removals DIGEST` to `--output`, optionally
with `--reload`, never with `--init` or `--additions-only`. This does not
confirm controller protection loss. See [setup and recovery](../how-to/netbox.md).

### Inventory coverage

```bash
prefixdctl inventory coverage --prefixes announced.txt
prefixdctl inventory coverage --prefixes announced.txt --json
```

Export the prefixes announced at this POP to a file, one IPv4 or IPv6
network per line. Blank lines and text after `#` are ignored. For example:

```text
192.0.2.0/24
2001:db8::/32 # customer networks
```

The command subtracts all customer prefixes from the announced space using
[the running inventory](api.md#config-inventory). Two customers can cover a
network between them. If only `192.0.2.0/25` is covered in the IPv4 example,
the gap is `192.0.2.128/25`. Adjacent gaps combine where possible, even across
input lines. This checks address coverage, not detector visibility or whether
a single customer can authorize a rule for the entire network.

Both formats show the file name and seconds since its last modification.
Check the export date before acting. `--json` (or `-f json`) returns
`file`, `age_seconds` and `uncovered` (an array of CIDRs). Exit 0 means
complete coverage. Gaps produce a report on stdout and exit 1. An empty
list or malformed input also exits 1, without a report. Errors identify
the file and, for a bad prefix or host bits set, the line number.

### Detector watches in status

`prefixdctl status` shows controller uptime and one line per watch with the
longest gap, time watched, last heartbeat and traffic evidence. These ages
are separate from the speaker's uptime and from attack reports. Silence
does not change the status command's exit code. It also opens an
[operational incident](../how-to/alerting.md#when-a-detector-goes-silent), which
health detail and the dashboard show. In JSON, `detector_watches`
is `[]` when off and `null` when not available, including on older controllers.

### Doctor

```bash
prefixdctl doctor
prefixdctl -f json doctor --expect-peer 192.0.2.1=ipv4_flowspec \
  --expect-peer 2001:db8::1=l3vpn_ipv6_flowspec
```

Check [FlowSpec bring-up](api.md#flowspec-bring-up-authenticated) on the
connected controller. The table shows state, check, subject and reason. A
`peer` row adds `admin_state=<value>` when the controller reports the peer's
administrative or latch state; controllers that predate the field omit it, so
older rows and exit codes are unchanged. The table escapes control characters
in displayed report fields. JSON prints the versioned report on stdout,
including the additive `admin_state` on peer checks when present. The CLI
waits up to ten seconds for the request and body. It never falls back to a
weaker check.

On an `export` row with `read_failed` or `export_budget_exhausted`,
`last_complete_read` gives the last successful read time or `none`. In JSON
this is `observed_at` or `null`. It does not date the failure. When the
`roster` row fails as `empty`, the table ends with a line that no router is
configured and names the guide for connecting a router; JSON keeps the `empty`
reason and its fields.

Repeat `--expect-peer ADDR=FAMILY` to check the speaker's configured scope
locally. Use `ipv4_flowspec`, `ipv6_flowspec`, `l3vpn_ipv4_flowspec` or
`l3vpn_ipv6_flowspec`. A missing, disabled or out-of-scope peer fails
`expected_peer`; unread scope stays unobserved. Negotiation is a separate
check. Expectations change the CLI result, not the controller configuration.
Match interface-only peers as `interface:NAME`, for example
`--expect-peer interface:eth0=ipv6_flowspec`. A pass proves neither router
receipt nor enforcement.

The `lease` row reports a check, not a copy of the state. It passes as `live`
only for a held generation with positive remaining time and healthy renewal.
A speaker-confirmed expiry fails as `expired`, ahead of `renewal_stopped`,
`renewal_overdue` and `missing_generation`; those fail ahead of uncertain
evidence. Doctor checks renewal age even while confirmation is pending:
two missed intervals still fail `renewal_overdue` (exit 10). Otherwise
`estimate_lapsed` and `no_generation` are unobserved, as are
standby, dry-run and disabled leases; a `live` snapshot with a zero or missing
countdown is unobserved `estimate_lapsed`. An `unknown` lease fails
`read_failed` for a failed or malformed read, `timeout` for a timeout,
`stale` for evidence that no longer belongs to this controller or held
generation, or `consumed` when transit or an unresolved renewal cap leaves
no safe time. Unsupported reads are unobserved `unsupported`. An elapsed local
estimate alone never fails as `expired`. The report shape and exit codes are
unchanged.

The `detector_heartbeat` check names the source. A missed heartbeat or
stale traffic fails (exit 10). Waiting for a first beat or for counters to
advance, and unknown evidence, are unobserved (exit 11 unless another
check fails). An explicit empty list adds no check. With an older controller,
doctor reports `detector_unavailable` rather than assuming watches are off.
JSON includes the checks, `detector_watches` and controller `uptime_seconds`.

Unlike most read commands, doctor exits 0 only for an all-pass report.
Failures take precedence over missing evidence. Exits 10 and 11 include a
summary on stderr. An idle deployment without an eligible rule, or GoBGP
without export observations, cannot produce an all-pass report. If there
is no report, normal request and usage exit codes apply.

### Check for Updates

```bash
prefixdctl update check
prefixdctl -f json update check
```

Reads the version from the selected controller's public `GET /v1/health`.
No API token or session is needed. The CLI then checks the latest stable
release on `api.github.com`. If it is newer, the CLI reads the current
[upgrade guide](../how-to/upgrading.md#check-for-a-release) from
`raw.githubusercontent.com` to find the first documented step. It does not
install or verify release artifacts.

These requests ignore proxy environment variables, refuse redirects and
allow 10 seconds and 1 MiB per response. For offline networks, compare the
version with a local copy of the guide instead.

`-f json` prints one object. For example:

```json
{
  "status": "update_available",
  "current_version": "0.31.1",
  "latest_version": "0.32.0",
  "release_notes_url": "https://github.com/lance0/prefixd/releases/tag/v0.32.0",
  "upgrade": {
    "guide_url": "https://github.com/lance0/prefixd/blob/main/docs/how-to/upgrading.md#v0311--0320",
    "manual_review": false,
    "step": {
      "from": "0.31.1",
      "to": "0.32.0",
      "more_steps": false
    }
  }
}
```

`upgrade` is present only for `update_available`. When manual review is needed,
`manual_review` is `true`, `reason` explains why, `step` is absent, and
`guide_url` is the general guide. For `same_version` and `ahead`, the report
still names both versions and the release notes link.

`same_version` compares version numbers only. A development build may report
the same number as a release. `ahead` means the controller reports a higher
version than the release. Do not downgrade based on this check.

### Preview a Compose upgrade

```bash
prefixdctl --token-file .prefixd/cli.token update apply 0.32.0 --plan
```

Run the target release's `prefixdctl` from the deployment directory with
Viewer access and local Docker access. Like [update verify](#verify-an-upgrade),
the preview uses cosign 3.1.6 on `PATH` or, if absent, the pinned image in
temporary containers. Docker may cache that verifier. After verifying the
target release, the preview downloads only its controller image if missing
and leaves it in Docker's cache. It runs `prefixd --check` in a temporary
container with no network, the running controller's user and environment,
and its mounts read-only. It checks both signed
releases, the compiled upgrade policy, Compose services, image settings,
configuration, database, disk space and active rules. It reads the running
lease owner from authenticated `GET /v1/health/detail`, so the controller
can record normal token or session use. The database checks are read-only.
With active leased rules, the preview requires `blackhole.lease_seconds` from 20
through 3,360. The lease plus 240 seconds must fit the speaker's 3,600-second maximum.

`-v` shows space and lease measurements. Space estimates reserve one database
size each for WAL and the dump pending a rehearsal. `-f json` separates
`refusals`, `unverified` checks and `errors`. Exit 0 means ready for a
rehearsal, 7 a known refusal, 8 missing evidence without a known refusal,
and 1 a local error. The preview lists manual steps but does not rehearse,
back up, stop or change the deployment.

### Apply or resume a Compose upgrade

```bash
prefixdctl --token-file .prefixd/cli.token update apply X.Y.Z
prefixdctl update back
```

Version 0.32.0 can preview only. Use the target version in place of `X.Y.Z`.
Run from the [bundled Compose installation](../how-to/upgrading.md#upgrade-the-bundled-compose-installation)
on the Docker host. `apply` tests a backup, then asks for the exact target
version before stopping the controller. `--confirm X.Y.Z` replaces typing only
when there are no active rules and no manual steps before the upgrade.
The command changes only the two image pins in `.env`, preserving the file's
owner, group and permissions. Keep `.prefixd/update.json`
for recovery. `back` resumes the recorded attempt, not a downgrade. It restores
the old version before handoff or continues the new version after readiness.
Both commands continue a recorded return unless the restored database has
already migrated again or the new controller became ready.
In either case they continue forward. A proxy warning after completion means
you should check nginx and your public `/v1/ready` endpoint, not repeat the upgrade.
With no recorded attempt, `back` reports the running version from public
health and makes no changes to the deployment. Recovery commands repeat
`--token-file` with the supplied path, never the token.
Use text output for `apply` and `back`. Only the preview accepts `-f json`.
Neither command restores a dump. The controller and dashboard never need the
Docker socket.

Exit 0 means done, 1 means the upgrade failed but a controller answered ready,
7 means refusal or a failure before recording the attempt (including rehearsal),
8 means verification was incomplete and 14 means readiness or upgrade state
could not be confirmed. Follow the printed recovery instructions.

### Verify an upgrade

Run a trusted host copy of `prefixdctl` from the deployment checkout.
[cosign](https://docs.sigstore.dev/cosign/system_config/installation/) checks
the release signature. The command selects one verifier for both releases
and reports it on stderr. Install cosign 3.1.6 on `PATH` or leave it absent
to use the official image by digest. A broken installation or another version
stops the check. For example:

```bash
prefixdctl --token-file .prefixd/cli.token update verify \
  --to v0.32.0 --from-version 0.31.1
```

`--to` takes a stable tag. `--from-version` takes the installed version without
`v`. The command downloads the [manifest and signature](release-manifest.md)
from GitHub, checks the release workflow identity with cosign and independently
resolves the tag to a commit through the GitHub API. It requires an increasing
version and a signed direct path. It does not establish that a release is the
latest or verify the downloaded binaries, SBOM or registry tags.

The report separates `signature`, `tag`, `hop`, `schema`, `speaker`, `platform`
and `host`. Use `-f json` for one object with those fields, `status`, `reason`
and a `plan` array. No commands in the plan run. The plan pins the signed
image digests and names each step with a link to the guide section for that
step. It prints no preflight, backup or container command, because those
depend on the deployment. Confirm that any database dump you take covers the
database your controller actually uses. The verifier leaves deployment images,
containers and `.env` alone and does not connect to PostgreSQL.

The Docker verifier uses the default local socket (`/var/run/docker.sock`).
It ignores `DOCKER_HOST`, Docker contexts and the Docker login. For rootless
Docker, other contexts or SELinux enforcing mode, install cosign 3.1.6 on
the host. Online, Docker has five minutes to pull the missing image from
GHCR (about 70 MB) and keeps it in the local cache.

Each temporary container runs as the calling UID and GID with a read-only
root, no capabilities and no Docker socket. Only fetching Sigstore's public
trust keys (`cosign initialize`) needs network access and a writable private
directory. The signature check (`cosign verify-blob`) reads a private copy of
the evidence and trusted root mounted read-only, with networking disabled.
Online verification needs direct HTTPS access to GitHub and Sigstore, and
to GHCR for signed source images. Proxy variables such as `HTTPS_PROXY` are
ignored. Use offline verification on a proxy-only host. Each online run
fetches fresh Sigstore TUF
metadata once with `cosign initialize` in a temporary home, then verifies every
signature against that trusted root. It never reads or changes `~/.sigstore`,
including a custom mirror set there.

- The usual API credential goes only to the configured controller's
  `/v1/health/detail` request, without redirects. A 401 or 403 reports
  `health detail refused credentials`. An unavailable API leaves controller
  and speaker observations unknown. `schema` shows the signed transition,
  then the applied schema from health detail. It matches only when the
  applied version equals both the serving controller's expected version and
  the signed starting version. Otherwise it reports a mismatch, including
  whether the database is older or newer than the signed start. A missing
  field (an older controller), an unknown applied version or an unavailable
  read leaves it `observed unknown`. A match or mismatch does not change the
  status: the upgrade stays manual only.
- Host checks use the local default Docker context and Compose v2. Run from
  the project root with one `COMPOSE_PROFILES=rustbgpd` or `COMPOSE_PROFILES=gobgp`
  line in `.env`. Use `docker-compose.yml` alone or set
  `COMPOSE_FILE=docker-compose.yml:docker-compose.inventory.yml` in `.env`.
  Unset shell overrides for images, Compose project, files, profile, Docker
  host/context and database password. A different layout needs manual review.
  The controller must use the image entrypoint or exactly `["prefixd"]`.
  Each running container must still run as the user its service sets, and
  its mounts (volume or bind source, target and read-only mode) and network
  mode must match the rendered config. Bind sources compare by physical host
  path. A bind mount that shadows `/usr/local/bin/prefixd` is drift.
- The host check covers the rendered Compose config and the running
  containers' images, users, mounts and network mode. It does not check which
  database the controller uses; the report says so. Re-run the verifier after
  the checkout, or add no override files after it.
- For signed sources the verifier checks the running controller and dashboard
  image IDs against the signed **source** index digest, the selected platform
  manifest digest or that manifest's config digest. Docker image stores differ
  in which ID they expose. The verifier checks both digest links using
  public metadata from GHCR. A missing observation is not a match.
  Releases through 0.29.1 have no signed manifest;
  `unverified source` alone does not mean the host has drifted.

#### Offline verification

Without host cosign, cache the pinned image on the verifying host before
disconnecting. Offline checks never pull an image.

```bash
docker pull ghcr.io/sigstore/cosign/cosign@sha256:7d08ec40d6f6fd9ced81a498c367ee6d4dd90d73218f58a791f78661bdbef769
```

On a trusted connected machine, obtain the two release files and separately
provision the trust material. Use the Sigstore public-good `trusted_root.json`
from a successful `cosign initialize` against the default authenticated TUF
repository. Run it with a scratch home so your own cosign settings are not
changed:

```bash
scratch=$(mktemp -d)
HOME="$scratch" cosign initialize
cp "$scratch/.sigstore/root/tuf-repo-cdn.sigstore.dev/targets/trusted_root.json" trusted_root.json
rm -rf "$scratch"
```

Resolve each tag independently, for example:

```bash
gh api repos/lance0/prefixd/commits/refs/tags/v0.32.0 --jq '{"v0.32.0": .sha}' > tags.json
```

Transfer that JSON object and the trusted root through a trusted channel,
outside the release directory. Never use keys or a commit list supplied by
the release being checked. Refresh both independently: an offline snapshot
cannot detect later key removals or a moved tag. For example:

```bash
prefixdctl -f json update verify --to v0.32.0 --from-version 0.31.1 \
  --bundle-dir /media/releases/v0.32.0 \
  --trusted-root /etc/prefixd/update/trusted_root.json \
  --tags /etc/prefixd/update/tags.json
```

`--bundle-dir` must contain `prefixd-release-manifest.json` and
`prefixd-release-manifest.sigstore.json`. No release or registry request is
made, and only a loopback controller is queried. For a signed source, put its
two files under `--bundle-dir` in a subdirectory named for the source tag
and include that tag in the independent map. Under that subdirectory, supply
both OCI indexes and the selected platform manifests as `blobs/sha256/<hex>`
for image comparison. Missing source evidence leaves the image check unknown.

The verifier only checks that `--trusted-root` looks like a Sigstore trusted
root; cosign decides whether it can use it. Offline, a refusal (7) can also
mean cosign could not load the supplied root. To check whether cosign can load
the root, run cosign directly in the bundle directory and read its error. This
is a diagnostic for the trusted root only. It does not check the release
workflow claims, the tag or the upgrade path, so it does not verify the
release:

```bash
cosign verify-blob --trusted-root /etc/prefixd/update/trusted_root.json \
  --bundle prefixd-release-manifest.sigstore.json \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp '^https://github.com/lance0/prefixd/' \
  prefixd-release-manifest.json
```

A verified path is not permission to replace containers. No current manifest
qualifies an image-only Compose change, even if no migration is needed.
Follow the [upgrade guide](../how-to/upgrading.md#verify-before-upgrading)
and check the [exit code](#exit-codes).

### Peers

```bash
# BGP session status
prefixdctl peers

# Illustrative output:
# PEER                            STATE            ADMIN STATE
# ----------------------------------------------------------------------
# 192.0.2.1                       established      enabled
# 192.0.2.2                       idle             operator_disabled
```

When the controller reports `router_sessions.admin_state`, `peers` adds an
`ADMIN STATE` column with the values described under [Status](#status),
showing `unknown` for a peer missing from the map. A controller that omits the
map keeps the two-column table. The `-f json` output remains the peer-name to
FSM-state map and does not add the administrative state. Unsupported, failed
or empty observations behave as before: failure exits nonzero, and an
observed empty roster prints `No BGP peers configured.`

Peer identifiers retain link-local scope (`fe80::1%eth0`). An interface-only
neighbor has the stable name `interface:eth0`, including before discovery;
an unbound neighbor is never shown as Established. Observation failure remains
a command failure. See [scoped neighbors](speaker-backends.md#scoped-and-interface-only-neighbors).

### Speaker Routes

```bash
prefixdctl speaker list-routes
prefixdctl --format json speaker list-routes
```

Lists the selected speaker's complete local FlowSpec inventory for IPv4 and
IPv6, including untracked rules. It does not list unicast routes or blackholes,
or prove router enforcement. The table shows backend, observation scope,
destination, full match, actions, rate in bits per second and injection owner
(`-` for unleased rules). JSON preserves `backend`, `read_at`, `observation_scope` and
`routes` from the [authenticated API](api.md#local-flowspec-inventory).

rustbgpd observes retained local injection intent; GoBGP observes accepted local
RIB state after import policy. Unsupported observation and failed or partial
reads produce an error on stderr and a nonzero exit status, in both formats.
Only a successful empty read returns `routes: []` in JSON. Reads also work in
dry-run and standby, without a health preflight or route mutations.

---

## Mitigations

### List Mitigations

```bash
# Newest mitigations in every status (up to --limit, default 50)
prefixdctl mitigations list

# Filter by status
prefixdctl mitigations list --status active
prefixdctl mitigations list --status expired

# Rows with a durable withdrawal request that has not completed
prefixdctl mitigations list --status withdrawing

# Filter by customer
prefixdctl mitigations list --customer acme

# Combine filters
prefixdctl mitigations list --status active --customer acme

# Limit results
prefixdctl mitigations list --limit 50

# Produce input only for the one-shot router reader (see prefixd-router-check)
prefixdctl mitigations list --router-check

# Every active mitigation, however many there are
prefixdctl mitigations list --status active --all

# JSON output
prefixdctl -f json mitigations list
```

Without `--cursor`, `--all` or `--router-check`, `list` prints one page.
If the controller reports more matches, stderr suggests `--all`. This
includes `--limit 0`, which prints an empty result even when matches exist.
Older controllers that omit `has_more` give no notice.
Use [paging](#read-more-than-one-page) when you need the complete list.

`--status` names the statuses this version writes: `active`, `expired` and
`withdrawn`. Legacy `pending`, `escalated` and `rejected` are still accepted and
match stored rows, but this version produces none of them. `rejected` is no
longer produced since 0.20.0; rows stored by 0.19 and earlier remain.

`--status withdrawing` requires a controller from 0.31.0 on.
It selects rows with a durable withdrawal request that has
not completed, whatever their stored status. It is a union with stored statuses:
`--status withdrawing` alone selects only rows with a pending request, and
`--status active,withdrawing` selects active rows or rows with a pending request.
`list` prints `withdrawal pending since <time>` under each such row, with
`(<actor>): <reason>` appended for Operator and above unless the reason already
starts with the actor prefix. `get` prints its `Withdrawal: pending since`
line, `Requested by:` and `Reason:` for Operator and above (or a note that they
require that role), and `Operation:`. When the response omits `withdrawal_pending`
(a controller that did not read the ledger), both print `withdrawal state
unknown`. `-f json` preserves the same three-state `withdrawal_pending` field as
the [API](api.md#list-mitigations): absent is unknown, `null` means checked and
none is pending, and an object is pending; `actor` and `reason` are absent below
Operator. A failed ledger read fails the command instead. `status` prints
`unknown` when the backlog count is missing, and renders long oldest ages in
days, hours and minutes. In human output, `list` marks a live enforced row
`active*` and a live dry-run row `active+`, and prints each note once under
the table: `* active intent; not confirmed by the router` and `+ dry run;
nothing sent`. `get` appends the same note to the status, as in
`active (active intent; not confirmed by the router)`. A row is stored before
its announcement and stays active if the announcement fails, so neither note
claims the rule was sent. `-f json` keeps the API status value.

### Get Mitigation

`Policy` shows the admitting playbook and zero-based step, rule and chunk.
A single-action step shows `rule none`. A fallback shows both vectors and
the reason. `Correlation` shows the admission evidence, including the
playbook or global thresholds that gated it, or `disabled`. Manual and older
rows show `unavailable`. A decision the controller could not read shows
`unreadable`, and a field from a newer controller shows `unrecognized` without
failing the command. In JSON, `mitigations list`
returns the [decision summary](api.md#get-mitigation) and `mitigations get`
adds the recorded correlation snapshot.

When the detail response carries `export_evidence`, `get` prints an `Export:`
line before the rule fields. It names when reconciliation read the
speaker's per-peer export, how many Established peers have the rule in their
outgoing BGP table (Adj-RIB-Out), and one indented line for every peer that
does not, with its disposition, reason and detail. Configured peers without an
Established session are listed as sent nothing. Committed means the speaker
placed the route in that peer's Adj-RIB-Out, not that a router received,
installed or enforces it.

The line distinguishes states instead of treating missing information as an
empty peer list: `not_observed` says no reconciliation pass has read export
evidence yet; `historical` says the retained evidence is not current until a
fresh complete read; `unsupported` says this speaker does not report per-peer
export (rustbgpd does, GoBGP does not); `error` says export is unknown; and
`no_local_route` says the speaker holds no local route, which reconciliation
re-adds. When a failed refresh retains the last complete read's peer
rows, `get` prints `At the last complete read, <time>, the rule was in the
outgoing table (Adj-RIB-Out) of X of Y Established peers`, counting `X` from
the committed rows rather than the API's zeroed `counts`, before the peers
that did not have the rule. Without retained peer rows, `get` reports the
last successful read time or says that no read has succeeded yet.
Historical evidence that also failed keeps the historical heading and the
last-complete-read count from its retained rows. An unrecognized status from a
newer controller is printed as unrecognized without failing the command.
Output from the API is escaped for terminal display like other CLI text.
`-f json` keeps `export_evidence` exactly as the API sent it, including unknown
values and added fields, and leaves exit codes unchanged. Older controllers
that omit the field print `Export:         unavailable (this controller did not
report export evidence)` for an active non-dry-run rule; dry-run and terminal
rows omit the line. A null field prints `Export:         unavailable (the
controller sent no export evidence)`.

For a blackhole with [transit providers](../how-to/transit-blackhole.md), `get` prints a
`Providers:` line for each provider, with the state and its text, and `withdraw` prints
the edge routers that may still have the route. `-f json` keeps `upstreams` as sent.
`get` also prints `Updated:` from `updated_at`, which is the value to pass as
`--expected-updated-at` when changing a live upstream blackhole; `-f json` keeps
`updated_at` from the API.

```bash
prefixdctl mitigations get <id>

# Example output:
# Mitigation ID:  01936b8e-7c4d-7000-8000-000000000001
# Status:         active (active intent; not confirmed by the router)
# Export:         the rule is in the outgoing table (Adj-RIB-Out) of 1 of 1 Established peers, read at 2026-01-18T10:31:00Z
# Victim IP:      203.0.113.10/32
# Vector:         udp_flood
# Action:         police
# Match:          udp dst 53
# Scope:          global
# Rate (bps):     10000000
# Customer:       acme
# Reason:         udp_flood to dns (playbook: udp_flood_police)
# Policy:         playbook udp_flood_police, step 0, rule none, chunk 0
# Policy vector:  udp_flood
# Policy reason:  udp_flood matched playbook udp_flood_police
# Correlation:    disabled
# Created:        2026-01-18T10:30:00Z
# Updated:        2026-01-18T10:30:00Z
# Expires:        2026-01-18T10:32:00Z
# Scope Hash:     a1b2c3d4e5f67890
```

`list` ends each row with a `MATCH` column, and `get` prints the same summary
on its `Match:` line: the protocol, then any source prefix, source ports, destination ports,
non-first fragments, packet length
([ADR 028](../adr/028-amplification-matches.md)) and TCP flags. For example:

```bash
prefixdctl mitigations list --status active

# Illustrative MATCH values:
#   udp src 123,389               source ports from a reflection attack
#   udp non-first fragments       the fragment tail of the same attack
#   udp src 11211 len 1000-65535  source port with a packet-length range
#   tcp from 198.51.100.0/24      source prefix
#   tcp dst 80,443                destination ports
#   tcp dst 443 flags SYN !ACK    TCP flags: SYN set, ACK clear
#   any                           every protocol
#   all traffic                   a blackhole
```

`-f json` output includes `src_prefix`, `protocol`, `dst_ports`, `src_ports`, `fragment` and
`packet_length` as the API returns them, and `tcp_flags` when the rule has one.

A blackhole ([ADR 027](../adr/027-blackhole-mitigations.md)) shows
`blackhole` in the `ACTION` column of `list`, and `get` adds its saved route:

```bash
prefixdctl mitigations get <id>

# Illustrative output for a blackhole:
# Mitigation ID:  7f72a903-63d1-4a4a-a5db-0517e0a7df1d
# Status:         active (active intent; not confirmed by the router)
# Victim IP:      203.0.113.10
# Vector:         unknown
# Action:         blackhole
# Blackhole:      drops all traffic to the victim
# Next hop:       192.0.2.66
# Communities:    64496:666 65535:666
# ...
```

The next hop and communities are the route prefixd saved at admission, not
evidence that a router enforces it. `-f json` output includes the same
`blackhole` object as the API. The CLI does not create blackholes. Use
`POST /v1/mitigations` with an Admin token or session.

### Preview or Create Manual FlowSpec

```bash
prefixdctl mitigations preview 203.0.113.10 --protocol udp --dst-ports 53 \
  --action police --rate-bps 8000000 --ttl-seconds 300 --reason "manual drill"
prefixdctl mitigations create 203.0.113.10 --protocol udp --dst-ports 53 \
  --action police --rate-bps 8000000 --ttl-seconds 300 --reason "manual drill"
```

`preview` and `create` need the Operator role or higher; `create --source-only`
needs Admin. `create` sends the same request to the admission preview first and
POSTs creation only after the preview reports `admissible`. For global, VPN
destination and source-only requests, `preview` and `create` print the
controller's `failed_check` and public `reason` on a refused or unavailable
preview when the error code matches the outcome. `create` sends no creation
request after a refusal or an `admissible` answer carrying an error code. The
exit code follows the preview response's HTTP status (see
[Exit Codes](#exit-codes)); a `200` preview body that is not `admissible` also
exits 1. Creation after a passed preview still repeats all admission checks on
the server.

`--ttl-seconds` is required and has no default. The dashboard form starts at 30
minutes instead.

### Extend Mitigation Lifetime

```bash
prefixdctl mitigations extend <id> --ttl-seconds 600 --reason "attack continues"
prefixdctl -f json mitigations extend <id> --ttl-seconds 600 --reason "attack continues"
```

Requests 600 seconds of **remaining lifetime** from the server's update time,
without changing the rule's match or action. Both options are required: TTL
must be positive and the reason must contain text within 1,024 UTF-8 bytes.
The authenticated API identity supplies the actor; there is no operator option.

Table output reports `extended` or `unchanged`, the previous expiry and the saved
expiry. JSON includes `extended`, `previous_expires_at` and `mitigation`.
An unchanged horizon is successful and writes no extension audit. Policy or
safety refusals produce an error and a nonzero exit status in either format.
After an unavailable outcome, inspect the mitigation and audit before retrying.

Only live ordinary FlowSpec rules admitted in enforced mode are eligible;
blackholes and simulations are refused. The server rechecks ownership, safelists
and current policy. Saving a later expiry does not establish router enforcement.
See [extending mitigations](../how-to/extending-mitigations.md) for the full
eligibility and safety contract.

### Change Upstream Providers or End

```bash
prefixdctl mitigations upstreams <id> --upstream transit-b --ttl-seconds 900 \
  --expected-updated-at 2026-12-25T12:00:00.123456Z --reason "Transit link full" \
  --confirm-untested-provider transit-b
prefixdctl mitigations upstreams <id> --ttl-seconds 900 \
  --expected-updated-at 2026-12-25T12:00:00.123456Z --reason "Extend upstream end"
prefixdctl -f json mitigations upstreams <id> --upstream transit-b \
  --expected-updated-at 2026-12-25T12:00:00.123456Z --reason "Transit link full"
```

Supply `--upstream`, `--ttl-seconds` or both. Repeat `--upstream` to add more
providers. It never removes a provider. Omit it to change only the end.

**Adding the first provider can shorten a long local blackhole.** It requires
`--ttl-seconds`, which replaces the old end with the requested time from now,
at most `min(blackhole.max_ttl_seconds, 3600)` seconds. No other change can
shorten the rule. If the rule already has providers, adding another without
`--ttl-seconds` leaves the end unchanged.

Copy `--expected-updated-at` exactly from `updated_at` in `mitigations get`,
including fractional seconds. Do not use a rounded local time or browser date.
`--reason` is required and must contain text within 1,024 UTF-8 bytes.
`--confirm-untested-provider` names an untested provider for the victim's
address family and may be repeated; the controller requires exactly the
untested names being added.

Table output prints the mitigation ID, status, victim, action, `Updated:`,
`Expires:` and the `Providers:` lines; `-f json` prints the controller's
response body with `upstreams`, `updated_at` and any `announcement_outcome`.
A `200` means the change was saved, or that an existing provider and unchanged
end made a no-op. A `202` means the change was saved but the speaker add is not
confirmed. The command exits 0 and warns on stderr. The controller retries the add
automatically while the rule is live. If it was withdrawn or expired, the
warning says so and prefixd does not add it again. Neither answer proves
router delivery.

Only an Admin can change a live, enforced, leased blackhole, local or with
providers. An Operator token gets `403`. To remove a provider, withdraw the
whole rule.

- `409` (exit 1): stale version, dry-run row, pending withdrawal, changed
  customer, route or lease ownership conflict, or a selected provider removed
  from configuration or given a different marker.
- `422` (exit 6): victim no longer in inventory, provider prefix mismatch,
  safelist overlap, invalid TTL or an earlier end outside the exception above.
- `400` (exit 6): unknown provider, duplicate name, bad reason or wrong
  confirmation list.

### Withdraw Mitigation

To undo rules, stop automation or remove prefixd during an incident, see
[The way back](../how-to/way-back.md).

```bash
# Single mitigation; blackholes and FlowSpec rules alike, by ID
prefixdctl mitigations withdraw <id> --reason "false positive"

# Several mitigations; results print after every 20
prefixdctl mitigations withdraw <id1> <id2> --reason "false positive wave"

# Every active mitigation: lists targets, asks for confirmation (--yes without a terminal)
prefixdctl mitigations withdraw --all-active --reason "withdraw all"
prefixdctl mitigations withdraw --all-active --yes --reason "withdraw all"

# JSON on stdout
prefixdctl mitigations withdraw <id> --reason "false positive" -f json
```

`--reason` is required and must contain text of at most 1,024 UTF-8 bytes.
The CLI refuses a blank reason before sending the request. The authenticated
API identity supplies the actor. `--operator` is optional, accepted for older
scripts and ignored; the CLI does not send it.

For a single ID, the command exits 0 only when the controller answers `200`, meaning deletion
completion was committed. A `202` means the withdrawal was saved but completion
is unconfirmed: the command prints to stderr that it is pending, names the
`operation_id` and says that prefixd retries until completion, then exits 1. With
`-f json`, a validated `200` or `202` answer is printed as JSON on stdout,
including `operation_id` for a `202`, and the exit code stays the same; the
table form prints `Withdrawn mitigation <id>` on stdout or the pending notice on
stderr. Failures keep their diagnostic on stderr and print nothing on stdout. A
`503` with `withdrawal: "unknown"` exits 1 with text saying the outcome is
unknown; check the mitigation and audit before retrying. Other errors follow
the [Exit Codes](#exit-codes) mapping for their response status (for example
`400` and `422` use 6, `401` and `403` use 4, and `404` uses 5). Only a
`not_saved` answer with a compatible refusal code says this attempt saved
nothing and sent no delete. A missing or contradictory code leaves the outcome
unknown. A transport failure or unreadable required body stays exit 3; a
connection that was never made says `cannot reach the controller, nothing was
sent` instead of claiming an unknown outcome. See the
[withdrawal API](api.md#withdraw-mitigation) for the four outcomes and the
original immutable actor and reason.

Two or more IDs, or `--all-active`, call `POST /v1/mitigations/withdraw` in
chunks of at most 20 IDs. Duplicate IDs (including case variants) are sent
once. In table format each batch's results print as soon as that batch returns;
`-f json` prints one aggregated document at the end. After a failed batch
request, no further batch is sent and the remaining IDs are reported as
`not_sent` (`Not sent`).

`--all-active` reads this controller's POP from `GET /v1/config/settings`, then
reads every page of active and escalated mitigations for that POP only. It
covers active FlowSpec rules and blackholes at that POP when the list was read;
it does not cover scrubber diversions (use `prefixdctl diversions withdraw`) or
rules added after the list was read. If reading the POP or the list fails,
nothing is withdrawn. When no active mitigations exist at this POP, `--all-active`
prints an empty summary and exits 0 (including with `-f json` and without
`--yes`). Otherwise it lists what it will withdraw and asks for confirmation;
without a terminal it refuses with exit 2 unless `--yes` is given, and with
`-f json` without `--yes` it prints `{"targets": [...]}` and exits 2 without
prompting (even on a terminal). After `--all-active`, if `/v1/automation`
reports `active`, stderr prints a one-line reminder that new detector reports
can add rules again; a failed check says nothing and never blocks withdrawal.
Exit codes:

- `0`: every requested mitigation was withdrawn (or `--all-active` found none).
- `9`: partial success (at least one withdrawn, others pending, refused,
  rate-limited (`429`) on a later batch, or not sent, and no unknown outcome).
- `1`: at least one mitigation had an unknown outcome (lost commit reply,
  omitted item, malformed response or `500`/`503`), all were pending,
  rate-limited (`429`) or standby/unavailable (`503`) on the first batch, or a
  local request/URL error occurred before sending. A lost answer is never
  reported as success.
- `3`: controller unreachable or response cut off in transport.
- `4`: `401` or `403` on any request (wrong role; Operator or Admin required).
- `6`: `400`/`422` or every requested mitigation was refused (`not_saved` on
  `200`/`400`/`422`).
- `2`: invalid arguments, or `--all-active` with targets and without `--yes` in
  `-f json` or without a terminal.

See the [withdrawal API](api.md#withdraw-mitigation) and
[bulk withdrawal API](api.md#bulk-withdraw-mitigations).

---

## Automation

Pause and resume automatic detector mitigations at this controller's POP over
`/v1/automation`, `/v1/automation/pause`, `/v1/automation/review` and
`/v1/automation/resume` ([Automation Pause](api.md#automation-pause)).

```bash
# Show whether automation is active or paused (Viewer role or higher)
prefixdctl automation status

# Pause automatic mitigations at this POP (Admin role)
prefixdctl automation pause --reason "bad detector reports"

# Review held events and resume (Admin role; --yes required without a terminal)
prefixdctl automation resume --reason "detector fixed"
prefixdctl automation resume --yes --reason "detector fixed"
```

- `automation status` prints the POP state, revision and (for Operator and
  above) who paused and why. It exits 0 when active or paused, 1 when the state
  is `unknown` (`503`), 3 on transport error and 4 on `401`/`403`.
- `automation pause --reason TEXT` commits a durable pause. An already-paused
  POP exits 0 and reports that the original actor and reason stayed. If
  `local_drain` is `unknown`, it prints the saved pause on stdout, warns on
  stderr and exits 9. It exits 1 when the change is not confirmed (`503`), 3 on
  transport error, 4 on `401`/`403` (Admin required) and 6 on `400`/`422`.
  Pause sends no revision, so an emergency pause is never refused.
- `automation resume [--reason TEXT] [--yes]` always reads and displays
  `GET /v1/automation/review` before resuming; it never skips the review.
  Without `--yes` it prompts on a terminal in table format and exits 2 without
  a terminal; with `-f json` and no `--yes` it prints the review JSON and exits
  2 without prompting (even on a terminal). It reads the review once and sends
  that pause's revision with `POST /v1/automation/resume`; the controller
  decides whether it is still the same pause. If another pause replaced it,
  the answer is `409 conflict_automation_revision` and nothing is written. The
  CLI then reads `GET /v1/automation` once to show that the pause is another
  one, who started it and when; if that read fails or answers `unknown`, it
  names `prefixdctl automation status`. That refusal exits 1.

All three subcommands support `-f json` and redact configured credentials from
both stdout and stderr.

---

## History

These commands read what the controller recorded. They change nothing. Times
are UTC. A `-` in a table marks a field the row does not have. `-f json` prints
each row with every field the [API](api.md) returned.

### List Events

```bash
# Newest detector events
prefixdctl events list

# What one detector sent, and what was refused
prefixdctl events list --source fastnetmon --outcome guardrail_rejected,safelisted

# One address, over one day
prefixdctl events list --search 203.0.113.10 \
  --start 2026-12-21T00:00:00Z --end 2026-12-22T00:00:00Z

# Bans that list one rule
prefixdctl events list --mitigation-id 660e8400-e29b-41d4-a716-446655440001
```

```bash
prefixdctl events list --limit 2

# Example output from a dry-run controller:
# ID                                    INGESTED             SOURCE           VICTIM_IP           VECTOR              ACTION  OUTCOME                 REASON
# ------------------------------------------------------------------------------------------------------------------------
# e8427eaf-8917-40b8-9708-5b1bde8172ca  2026-12-21T23:26:12  detector_a       203.0.113.14        udp_flood           ban     dry_run                 -
# 476bec29-5991-4bbf-87de-43996a27c47c  2026-12-21T23:26:12  detector_a       203.0.113.13        udp_flood           ban     dry_run                 -
#
# Count: 2
# next_cursor: e1.MjAyNi0xMi0y...
```

`--source` and `--vector` match exactly. `--outcome` takes the comma-separated
[event outcomes](api.md#list-events). `--mitigation-id` takes a rule UUID and
lists only bans whose `outcome_mitigation_ids` contains it. `--search` finds
part of an IP address or event ID. For an unban, `REASON` also names the rules
it kept, as `kept <id>`. With `-f json` they are in `kept_mitigation_ids`.

### Show an Event

`events show <id>` reads one event and the attack it opened with
`GET /v1/events/{id}` in one request. It changes nothing.

```bash
prefixdctl events show 550e8400-e29b-41d4-a716-446655440000
```

```text
Event ID:          550e8400-e29b-41d4-a716-446655440000
External ID:       fm-evt-1234
Source:            fastnetmon
Victim IP:         203.0.113.10
Vector:            udp_flood
Protocol:          17
Action:            ban
Event time:        2026-01-18T10:29:58Z
Ingested:          2026-01-18T10:30:00Z
Confidence:        0.95
Bps:               1200000000
Pps:               800000
Destination ports: [53,123]
Outcome:           mitigated
Reason:            -
Mitigation IDs:    660e8400-e29b-41d4-a716-446655440001

Attack:            open, coverage all
Rules live:        1
Rules refused:     0
Next rule ends:    2026-01-18T10:32:00Z
Closes at:         2026-01-18T16:30:00Z

Live rules:
MITIGATION_ID                         ACTION    EXPIRES_AT                    AUTOMATIC_STOP_AT             RENEWAL_BLOCKED_REASON
------------------------------------------------------------------------------------------------------------------------
660e8400-e29b-41d4-a716-446655440001  police    2026-01-18T10:32:00Z          2026-01-18T16:30:00Z          -
Rules are controller intent, not proof of router enforcement.
```

Both times are UTC. `EXPIRES_AT` is the rule's current deadline.
`AUTOMATIC_STOP_AT` is the stop renewal holds the rule to: the capped stop of
the winning attack while a rule can still be renewed, or the rule's actual
expiry when nothing can move it. `RENEWAL_BLOCKED_REASON` is `-` when nothing
blocks renewal, including while waiting for half the TTL and on the normal last
step. Otherwise it is one of:

| Reason | What blocks renewal |
|--------|---------------------|
| `blackhole` | Blackhole rules are not renewed |
| `withdrawal_waiting` | An unban is waiting for the hold deadline |
| `paused` | Automation is paused |
| `safelisted` | A safelist entry covers the victim |
| `ownership_conflict` | Another rule owns it, or ownership is ambiguous |
| `policy_changed` | Current policy no longer selects the rule |
| `no_renewing_attack` | No open attack can renew it |
| `limit_reached` | The maximum-age or lifetime limit stops it |

The attack counts every rule that holds it, not only the up-to-20 live rules
listed on the page. When more exist, the output says `Showing N of M live
rules.` and `Rules live` gives the total. An attack with no live rule prints
`Live rules: none`; an event that opened no attack at this POP, or whose ban is
still being answered, prints `-` on its `Attack:` line. A dry-run event labels
the outcome `dry run; nothing sent`.

With `-f json` the command prints the controller's whole event object unchanged,
including `attack.rules[].automatic_stop_at` and
`attack.rules[].renewal_blocked_reason`. List pages do not include those two
fields. Rules shown here and their times are controller intent, not proof of
router enforcement.

### Preview an Event

`events preview` tests one sample ban against the loaded playbooks or a draft.
An `outgoing_only` sample prints `outgoing only: no destination rule` and exits 1.
It needs the Operator role or above. `--file` takes the JSON body of
[`POST /v1/events/preview`](api.md#preview-an-attack-event), or `-` for standard
input:

```bash
prefixdctl events preview --file request.json
```

This is the output for the
[example request](configuration.md#test-playbooks-before-you-save-them) on a
dry-run controller with the shipped inventory:

```text
Policy and current checks only. Ingest checks again.
Nothing was saved, and nothing was sent to the speaker or a router.

Tested:       draft playbooks, version 42c77a6567d4
Controller:   iad1 (dry-run), read 2026-12-22T04:45:18.589657469Z
Inventory:    owned, customer cust_example, service svc_dns
Result:       a playbook was selected

Playbooks for udp_flood:
  1. large_udp_flood  selected

Rules, in admission order:
  1. police 203.0.113.10/32 udp dst 53 to 5000000 bps, TTL 300 s: passed

Not checked: quotas, safelist, pause, existing rules, pending rules, diversions, correlation group, detector credentials, adapter mapping, duplicates, speaker, router
```

If the service's [allowed ports](configuration.md#allowed-ports) in the inventory
leave out some of the sample's destination ports, the output lists them with the
protocol, such as `Ports not allowed for UDP by this service's inventory: 443`.
`Ports left out` lists allowed ports over the limit of eight. If no port is allowed, the output says that
prefixd refuses such a ban and never makes a rule for all ports instead.

The command sends the file as written, up to 1 MiB, in one request. `-f json`
prints the controller's whole report.

It exits 0 only when a playbook was selected and every rule passed its check. If
no playbook matches, or the sample or any rule is refused, it prints the report
and exits 1 with the reason on stderr. A refused request, such as an invalid
draft, exits 6 and lists each error. An unavailable controller or a reply it
can't read also exits nonzero; see [exit codes](#exit-codes).

### List Audit Entries

```bash
# Newest audit entries; needs the operator role or above
prefixdctl audit list

# The history of one mitigation
prefixdctl audit list --target-type mitigation \
  --target-id 7f72a903-63d1-4a4a-a5db-0517e0a7df1d

# All recorded creations for this address by one operator
prefixdctl audit list --action create --actor-type operator --actor-id jsmith \
  --victim-ip 192.0.2.4 --all

# Entries that record this operation
prefixdctl audit list --operation-id 7f72a903-63d1-4a4a-a5db-0517e0a7df1d
```

```bash
prefixdctl audit list --limit 2

# Example output from a dry-run controller:
# TIME                 ACTOR                 ACTION                    TARGET_TYPE   TARGET_ID                             REASON
# ------------------------------------------------------------------------------------------------------------------------
# 2026-12-21T23:26:12  anonymous             create                    mitigation    ece61959-06e3-41ec-bc94-e57d29e4e852  udp_flood to unknown service (playbook: udp_flood_test)
# 2026-12-21T23:26:12  anonymous             create                    mitigation    9df3f31b-8f06-41d3-8fcb-dbe2dfba8c52  udp_flood to unknown service (playbook: udp_flood_test)
#
# Count: 2
# next_cursor: a1.MjAyNi0xMi0y...
```

`REASON` is the reason in the entry's details, when it has one. Use `-f json`
for the complete details.

`--search 203.0.113.10` works like `--victim-ip 203.0.113.10`. Both include
withdrawals and expirations linked to that address through the mitigation.
Use `-f json` to see the resolved `victim_ip`. For text other than an address
or network, `--search` matches a literal substring of the audit ID, action,
actor or target, ignoring ASCII case. Combine any
[audit filters](api.md#list-audit-entries) with `--start`, `--end` and
`--all`. The export walks live pages, not a snapshot.

### Signal Groups

```bash
# Newest signal groups
prefixdctl signal-groups list

# Open groups for one vector
prefixdctl signal-groups list --status open --vector udp_flood

# One group and the events in it
prefixdctl signal-groups show 550e8400-e29b-41d4-a716-446655440000
```

```bash
prefixdctl signal-groups list --limit 2

# Example output from a dry-run controller:
# ID                                    CREATED              STATUS    VICTIM_IP           VECTOR              SOURCES  CONFIDENCE  CORROBORATED
# ------------------------------------------------------------------------------------------------------------------------
# aa3cc55a-9d6f-44c6-88dc-c4a837b38acb  2026-12-21T23:26:12  resolved  203.0.113.14        udp_flood           1        0.9         yes
# 089678bd-d76f-4e21-a8df-fc7978152c3a  2026-12-21T23:26:12  resolved  203.0.113.13        udp_flood           1        0.9         yes
#
# Count: 2
# next_cursor: s1.MjAyNi0xMi0y...
```

```bash
prefixdctl signal-groups show aa3cc55a-9d6f-44c6-88dc-c4a837b38acb

# Example output from a dry-run controller:
# Signal group ID: aa3cc55a-9d6f-44c6-88dc-c4a837b38acb
# Status:          resolved
# Victim IP:       203.0.113.14
# Vector:          udp_flood
# Confidence:      0.9
# Sources:         1
# Corroborated:    yes
# Playbook:        udp_flood_test
# Mitigation ID:   ece61959-06e3-41ec-bc94-e57d29e4e852
# Created:         2026-12-21T23:26:12.859726545Z
# Window ends:     2026-12-21T23:31:12.859726545Z
#
# EVENT_ID                              INGESTED             SOURCE           ROLE           CONFIDENCE  WEIGHT
# ------------------------------------------------------------------------------------------------------------------------
# e8427eaf-8917-40b8-9708-5b1bde8172ca  2026-12-21T23:26:12  detector_a       primary        0.9         1.0
```

`--status` is `open`, `resolved` or `expired`. `SOURCES` counts distinct
sources. `CORROBORATED` says whether the group met its corroboration
requirements, not whether a mitigation exists; `show` prints the linked
mitigation ID.

### Read more than one page

`events list`, `audit list`, `signal-groups list` and `mitigations list` share
these options:

| Option | Description |
|--------|-------------|
| `-l, --limit` | Most rows to print (default 50). With `--all`, rows per request (default 1000). The controller sends at most 1000 rows per page |
| `--cursor` | Continue from a `next_cursor` value. An empty value starts at the first page |
| `--all` | Read every page, starting at `--cursor` when given |

`events`, `audit` and `signal-groups` also take `--start` (inclusive) and
`--end` (exclusive), both RFC 3339 times.

When more rows exist, `events`, `audit` and `signal-groups` listings without
`--all` print `next_cursor: e1.MjAyNi0x...` (for example) on stderr.
For `mitigations list`, pass `--cursor ''` to start with a cursor instead
of the `--all` suggestion. Keep the same filters for every page.
If stderr cannot take a cursor, the command exits 1. The suggestion alone
never changes the exit code. Neither changes the table or JSON on stdout.

To save every row, use `--all` and keep the file only if the command succeeds:

```bash
prefixdctl -f json events list --all > events.partial &&
  mv events.partial events.json
```

`--all` prints each page as it arrives, so a long history does not have to fit
in memory. This is a live traversal, not a snapshot. Rows that become visible
above a visited cursor need a fresh listing, and retention may remove rows
during the walk. A status or outcome filter can also gain or lose rows as they
change.

If a later page fails, the command says `output is incomplete after N rows` on
stderr, with the cursor to continue from, and exits with the code of the request
that failed. A page with no complete answer within 120 seconds counts as a
failed request, with exit code 3. The command checks each page before it prints
any of it. A page that contradicts itself or repeats a cursor stops the listing
the same way with exit code 1. The table then has no `Count:` line, and the JSON
array is left unclosed so that a parser rejects it. `mitigations list` without
`--cursor` or `--all` has the same deadline but skips the page checks.

When the reader closes the pipe, as `head` does, the command stops and exits 0.

---

## Operators

### Create Operator

Operator commands connect directly to PostgreSQL and require `DATABASE_URL`.
They are the path for automation that manages operators: the API's operator
routes need a signed-in session and refuse every API token.
Omit `--password` to enter and confirm the password on a controlling terminal.
Both entries are hidden. A mismatch asks again; cancellation creates no operator.
Without a terminal, the prompt fails; `--password` requires an explicit value
for noninteractive use.
An explicit value can appear in shell history and process arguments.

```bash
# Hidden interactive password and confirmation
prefixdctl operators create --username admin --role admin

# Explicit value (consider shell history and process visibility)
prefixdctl operators create --username jsmith --role operator --password "$OPERATOR_PASSWORD"

# Roles: admin, operator, viewer
```

Usernames must match `^[A-Za-z0-9_-]{1,64}$` and must not be `prefixdctl`,
`anonymous` or `mtls-client` in any case, the rule the API and the `operators`
table enforce, so a username cannot look like a `token:` actor or the actor
prefixd records for the CLI, `none` mode or an mTLS client.

Passwords must be 8 to 256 bytes, the same rule the API enforces. Prompted
passwords are hashed exactly as typed (leading and trailing spaces are kept).

Creating an operator writes an `operator.create` audit row in the same
transaction, with actor `prefixdctl`, target type `operator`, the new operator's
ID, and its username and role in details. The row never records the password or
hash.

### List Operators

```bash
prefixdctl operators list
prefixdctl --format json operators list
```

The table lists ID, username, role, creation time, last login and **Created by**
for each local account. The creator is the local Admin's username or the
directory Admin's permanent `oidc:<account_id>`. **Not recorded** means no
creator was stored, including for accounts created with the CLI. JSON returns
an array with `id`, `username`, `role`, `created_at`, `created_by` and
`last_login`. A missing creator is `null`, not the name of a person or tool.

---

## API Tokens

Token commands connect directly to PostgreSQL and require `DATABASE_URL`, like
`operators`. Database access already outranks Admin. Each command writes its
audit row (`api_token.create` or `api_token.revoke`) in the same transaction,
with actor `prefixdctl`. Tokens are global to the database; see
[API tokens](api.md#api-tokens) for scopes, POP binding and expiry.

### Create Token

```bash
# Detector token bound to a source and a POP
prefixdctl tokens create --name fnm-pop1 --scope ingest --source fastnetmon --pop iad1

# Automation token that expires
prefixdctl tokens create --name ci-deploy --scope operator --expires-in 90d
```

| Option | Description |
|--------|-------------|
| `--name` | `^[a-z0-9][a-z0-9-]{0,57}$`; never reused, revoked tokens included |
| `--scope` | `ingest`, `operator` or `admin` |
| `--source` | Required for `ingest`, refused otherwise |
| `--pop` | Accept the token only on controllers with this POP |
| `--expires-in` | A number and `s`, `m`, `h` or `d`, such as `90d`; default never |

The token is shown once. In table format the details go to stderr and only the
secret to stdout, so `(set -C; umask 077; prefixdctl tokens create ... > ops.token)`
stores just the token in a new private file. `set -C` keeps an existing file,
which may hold a working token; remove an empty file left by a failed create
before you retry. `-f json` prints the token record with
a `token` field.

### List Tokens

```bash
prefixdctl tokens list
prefixdctl tokens list --created-by jsmith
```

Lists every token, revoked ones included, with scope, source, POP, creator,
creation, last use, expiry and revocation. No secret or hash is printed.
The dashboard's [API tokens table](../how-to/deployment.md#create-api-tokens)
also flags tokens that expire within 14 days or expired recently.
`--created-by` filters by creator: the Admin username for tokens created through
the API, or `prefixdctl`.

Deleting or demoting an operator does not revoke the tokens they created. To
offboard someone, list their tokens with `--created-by` and revoke or rotate
each one.

### Verify Token

```bash
# On the Compose stack, in the controller service, with the secret on stdin
docker compose exec -T prefixd-rustbgpd prefixdctl tokens verify < .prefixd/fastnetmon.token
# Token 'fastnetmon-20261116-110148': scope ingest, source fastnetmon, pop any, active
docker compose exec -T prefixd-rustbgpd prefixdctl --format json tokens verify < .prefixd/cli.token
```

Like the other `tokens` commands it needs database access (`DATABASE_URL`), so
run it where the controller runs, not on a detector host; use `prefixd-gobgp`
with the `gobgp` profile. It reads a secret from `--token-file` or stdin, never
from the command line, and looks its hash up in this database and prints the token's name, scope, source, POP and
status (`active`, `revoked` or `expired`); `-f json` prints the record with a
`status` field. It never prints the secret or its hash. It exits 1 for an
unknown, revoked or expired token and for malformed input, and writes nothing,
`last_used_at` included. `scripts/compose-bootstrap.sh` uses it to check the
token files it keeps.
The hash lookup has a three-second limit. A database timeout does not tell
you whether the token is valid.

### Revoke Token

```bash
prefixdctl tokens revoke fnm-pop1
```

Revocation takes effect on the next request. Revoking a revoked token changes
nothing; an unknown name exits 1.

To rotate a token, use the [Rotate API Token](api.md#rotate-api-token) endpoint.
It issues a replacement under a new name with the same scope, source and POP.
Install it on every client, reload each and verify authenticated delivery before
revoking the old one. A last-use stamp does not prove every client switched.

If a token leaked, revoke it first, then review `prefixdctl audit list --all` for actor `token:<name>` to find what it did, including configuration changes such as alerting destinations, playbooks and correlation settings, and undo them.

---

## Safelist

The safelist prevents mitigations on protected IPs (infrastructure, etc.).

### List Safelist

```bash
prefixdctl safelist list

# Example output:
# PREFIX          REASON              ADDED BY    ADDED
# 10.0.0.1/32     Router loopback     admin       2026-01-15
# 10.0.0.2/32     DNS resolver        admin       2026-01-15
```

### Add to Safelist

Requires an Admin token or session; an Operator or Viewer token gets `403`
(exit code 4).

```bash
prefixdctl safelist add 10.0.0.1/32 --reason "router loopback"

# Example output:
# Withdrawn mitigation 7f72a903-63d1-4a4a-a5db-0517e0a7df1d
# Added 10.0.0.1/32 to safelist
# Covered host FlowSpec rules are not withdrawn.

# The complete response body as JSON
prefixdctl -f json safelist add 10.0.0.1/32 --reason "router loopback"
```

The authenticated API identity is recorded as `added_by`. `--operator` is
optional, accepted for older scripts and ignored.

The entry is saved before covered withdrawals run. The request withdraws
overlapping blackholes and non-host FlowSpec rules, and active scrubber
diversions for covered addresses begin draining on the next 5-second scrubber
pass and stay `withdrawing` until their
[absence is confirmed](../how-to/scrubber-diversion.md#read-the-evidence-and-failure-state). Table
output lists each withdrawn mitigation ID on stdout and notes that covered host
FlowSpec rules are not withdrawn. If the response carries `withdrawal_error`, the command prints
the warning on stderr, adds the host FlowSpec note there, and exits 9; stdout
still lists any mitigation IDs that finished withdrawing. Inspect active
mitigations before treating the address as clear. `-f json` prints the whole
response body on stdout and uses the same exit code. A response without
`withdrawal_error` is a complete add. Controllers v0.20 and older answer with
an empty body; that is also a complete add with no withdrawal details, and
`-f json` prints `{}` on stdout. A malformed non-empty body exits 1, and the
entry may still be saved; check `prefixdctl safelist list` and
`prefixdctl mitigations list --status active --all`. A transport failure while
reading the success body, such as a cut-off response, exits 3 with the same
hint.

A lost safelist `COMMIT` reply answers `500 mutation_outcome_unknown`. The
command exits 1, says the outcome is unknown, and tells you to check the entries
and covered rules first with `prefixdctl safelist list` and
`prefixdctl mitigations list --status active --all` before retrying. Other
failures keep the ordinary status and exit code.

A non-host addition is refused with `409 protection_loss_unconfirmed` and exit
code 12 unless it carries the digest of the reviewed change when it covers a
default route, contains a whole customer prefix or all assets of a customer
with no prefix in that family, would remove at least 10% of eligible addresses
or customers in either family, or would remove a customer's last eligible
address. A single host needs no confirmation. Host bits do not narrow a
network: `203.0.113.10/2` covers `192.0.0.0/2`.

```bash
prefixdctl safelist add 198.51.100.0/24 --reason "provider block" \
  --confirm-protection-loss <digest>
```

Nothing is saved on the refusal. The command names the rule that refused the
change, the IPv4 and IPv6 changes, the affected customers (capped at ten names
and identifiers, escaped for the terminal, with an omitted count) and the exact
shell-safe command that confirms the same request. `Reason:` describes the
controller's `details.reason`: `whole_prefix` for a default route, a whole
customer prefix or all assets of an asset-only customer, `customer_loss` when
a customer loses its last eligible address, and `coverage_loss` when the
removal reaches 10% of eligible addresses or customers in either family.
An earlier approval that no longer matches the request or baseline is refused
even if the change falls below the thresholds (`change_no_longer_risky`).
The JSON body carries that state in
`details.stale`, independent of `details.reason`. The retry command repeats the
endpoint, format, prefix and reason, but never a token, session cookie or URL
userinfo; run it with the same credentials still available in the environment.
If an argument contains terminal controls or invisible formatting characters,
the CLI withholds the retry command. Review the arguments and use `-f json`
to read the digest without copying unsafe text into a terminal.
With `-f json`, the controller's refusal body stays on stdout and the same error
goes to stderr. A later change to the running
inventory, the safelist, the prefix or the reason changes the digest; preview
again and confirm the new digest. Editing a configuration file does not. Older controllers do not ask.

### Remove from Safelist

Requires an Admin token or session; an Operator or Viewer token gets `403`
(exit code 4).

```bash
prefixdctl safelist remove 10.0.0.1/32
```

An entry that is still under `safelist.prefixes` in `prefixd.yaml` comes back
when the controller restarts, or when a standby that started after the deletion
with the old list first takes over. Remove it from every controller's file and
restart such standbys.

A lost safelist delete `COMMIT` reply answers `500 mutation_outcome_unknown`.
The command exits 1, says the outcome is unknown, and tells you to check the
entries and covered rules first with `prefixdctl safelist list` and
`prefixdctl mitigations list --status active --all` before retrying. Other
failures keep the ordinary status and exit code.

---

## Operations

### Reload Configuration

Hot-reload inventory, playbooks, correlation and alerting without restarting.
The reload is all or nothing. It requires an Admin token or session; an
Operator or Viewer token gets `403` (exit code 4). `Restart required:` lists
changed `prefixd.yaml` keys that apply only after a restart, and appears only
when there are any:

```bash
prefixdctl reload

# Example output:
# Reloaded: inventory, playbooks, correlation
# Restart required: timers.reconciliation_interval_seconds
# Timestamp: 2026-11-14T12:00:00.000000+00:00
```

When the reload switched a playbook to
[observe](configuration.md#observe-a-playbook-before-enforcing-it), a
`Now observing:` line names what may answer its reports instead and how many of
its live rules stay in place. If more than one playbook moved, or others
changed in the same edit, a line says that the list may be incomplete.

`Protection IPv4:` and `Protection IPv6:` lines report the addresses and
customers added to and removed from protected eligibility by the reload;
`Affected customers:` lists at most ten names and identifiers, escaped for the
terminal, and `Affected customers omitted:` gives the rest. JSON carries the
same values under `protection`. Older controllers omit both.

A reload that would remove protection from a large share of addresses or
customers, or empty the inventory, is refused with `409
protection_loss_unconfirmed` and exit code 12 until confirmed with the digest
from the refusal:

```bash
prefixdctl reload --confirm-protection-loss <digest>
```

The whole reload is refused: inventory, playbooks, correlation and alerting
files stay as they were running, including unrelated edits, while the files on
disk keep the operator's edits. The error names the reason, the changes, the
affected customers and the exact shell-safe retry command with the endpoint and
format, without repeating credentials or URL userinfo. `Reason:` describes the
controller's `details.reason`: `empty_inventory` for an inventory that would
have no eligible addresses, `coverage_loss` for a removal reaching 10% of
eligible addresses or customers in either family. A stale approval keeps the
actual trigger in `details.reason` and sets `details.stale`. Even if the
proposal falls below the thresholds (`change_no_longer_risky`), the old
digest cannot authorize it. To keep the old inventory, restore `inventory.yaml`
and reload to apply the other edits. `-f json` keeps the controller's refusal
body on stdout. A reload initiated by a scheduled script therefore exits 12
instead of 0 or 1, and must confirm the printed digest or investigate the
change. A file edit or another operator's change invalidates the digest;
preview again.

When a file is unreadable or invalid, nothing is published and the command exits nonzero:

```text
error: 422 Unprocessable Entity: reload failed: playbooks.yaml is invalid: <loader error>; running configuration unchanged
```

### Show Applied Migrations

```bash
# Requires DATABASE_URL to be set
prefixdctl migrations
```

If the database has no `schema_migrations` table, the command exits 1, writes
the error to stderr and leaves stdout empty, including with `-f json`.

### Roll back a database

`prefixdctl rollback` prepares a restored copy of the final 0.29.1 (schema 027)
backup for startup after 0.30.0 (schema 028). The direct 028 → 027 pair is the
only pair it handles. It never restores a backup, drops a database, runs
migrations, starts a controller, rewrites configuration or calls a speaker.
Follow the operator procedure in [rollback 0.30.0 to
0.29.1](../how-to/upgrading.md#rollback-0300-to-0291). Run the **new 0.30.0**
`prefixdctl` for every form.

```bash
# Locked comparison and preview only; no durable change or sequence allocation.
prefixdctl rollback

# Fresh locked comparison; apply all target changes in one transaction if safe.
prefixdctl rollback --commit

# Strictly read-only convergence check after known commit and old startup.
prefixdctl rollback verify

# JSON output; --format goes before the subcommand.
prefixdctl --format json rollback
prefixdctl --format json rollback --commit
prefixdctl --format json rollback verify
```

There is no `--force`, selective POP, route-only or access-only form. Passing
`--commit` before or after `verify` is invalid usage, exit 2.

Stop all controllers, standbys, detector deliveries, maintenance jobs and other
writers, and keep both databases isolated. Confirm the final backup's origin,
time and digest independently: a rehearsal or earlier dump can pass the same
checks. Set these variables through your secret store, not command-line
arguments:

- `PREFIXD_ROLLBACK_SOURCE_URL`: the stopped newer primary (028), never written.
- `DATABASE_URL`: the restored primary (027), never the source.

The two must be distinct databases; the same cluster, another disk or another
host is supported. Use trusted, protected connections pinned to individual
PostgreSQL sessions. Transaction pooling and read replicas are unsuitable; a
read replica is not an authoritative stopped source. The maintenance role needs
full visibility, permission to lock the tables, and the privileges for the
proposed changes on the restore, including ownership of both sequences. Ensure
neither database nor driver logging records bind values or raw errors. Database
commands need no API token, ignore token files, and make no HTTP call.

**Preview and commit locks.** Preview and commit open one direct connection per
database, source first then target, in READ COMMITTED with bounded connection,
lock, statement and total waits. They try the migration advisory lock and every
registered POP's controller fence, refusing immediately when one is busy,
stabilize bindings, then lock the remaining tables in fixed order: `SHARE` on
the source and preview, `SHARE ROW EXCLUSIVE` on the target for commit. They
reread data after locking. Preview rolls both transactions back, never calls
`nextval`, `ALTER SEQUENCE` or `setval`, and allocates no sequence value.
Commit revalidates the comparison, applies every target write in **one**
transaction, leaves the source read-only, and inserts one `rollback.apply` audit
receipt last. Any failed check or write rolls everything back.

**Commit outcomes.** `--commit` prints `rollback applied` with the receipt UUID
only after a known successful commit. Running it again after success checks the
receipt and exact postconditions and prints `already applied; 0 changes` without
writing. If the connection is lost after COMMIT is sent, the result is
`rollback commit outcome unknown` and exit 1; it is neither success nor failure.
Keep both databases isolated and never start 0.29.1 on an unknown outcome.
Repeat the same `prefixdctl rollback --commit`: under both sets of locks it
checks the receipt and postconditions, reporting `already applied; 0 changes`
if committed, planning again from scratch if there is no receipt and all
blockers clear, and refusing on a mismatched receipt.

**Verify is read-only.** `verify` uses two bounded REPEATABLE READ READ ONLY
snapshots on source and target. It is only the convergence check after a known
successful commit and old-controller startup. It checks `pg_locks`: at least
one registered POP must hold its target fence, as must every POP with a
live rule, unfinished withdrawal or outstanding diversion. A POP with a
deadline, pending operation or diversion to drain in the receipt must hold
its fence even after that work finishes. If a required fence is missing,
check the named controllers and rerun `verify`. Other unfenced bindings
appear in `warnings` with the POP and message `no active controller` and do
not change the exit code. A held source fence blocks verification.
A missing fence or pending route does not suppress access failures. Check
all reported blockers before retrying.
A lock does not prove controller identity. Verify
never takes a controller fence or write lock, repairs data, advances a sequence
or inserts an audit row. The old controller may reconcile the target while
verification runs. A missing or mismatched receipt exits 1. For an unknown
commit, repeat `prefixdctl rollback --commit` while both databases remain
isolated and controllers stopped. Rerun `verify` after convergence; do not use `--commit`
to clear pending work.

**Output.** Table and JSON carry the same stable fields: `mode` (`preview`,
`commit` or `verify`), `result`, `notice`, `activity`, `next_action`,
`source_version`, `target_version`, `times`, `counts`, `blockers`, `warnings`,
`per_pop`, `desired`, `outstanding`, `may_be_withdrawn_early`,
`sequence_floors` and `receipt_id`. Blockers carry a fixed safe message and an
optional safe ID. `times` uses UTC at microsecond precision and includes the
latest target audit timestamp, event ingestion and mitigation creation and
update separately (null if empty), their maximum, source 028 `applied_at`,
comparison, target and host clocks, latest forced deadline, and target
transaction time. Output labels these **activity, not backup time**. Counts
show source-only operators and tokens that will not transfer, even with no
live rules. During verification, `desired` lists surviving mitigation IDs
by POP. `outstanding` lists due mitigation IDs, pending withdrawal operation
IDs and undrained diversion IDs by POP. Diagnostics go to stderr; a failure
never prints a success result. No rule bodies, endpoints, reasons, actor
text, tokens, hashes, session data or raw database errors are printed.

- Compare activity times, IDs, counts and omissions with the backup record.
  Review proposed expiries by POP, outstanding withdrawals, account changes,
  session and sign-in purges, and the next values for both counters. New
  operators and tokens on the source do not transfer. Confirm that a surviving
  local Admin can sign in on the source before shutting it down.
- The comparison includes finished mitigations, withdrawals and diversions by
  their stored fields, even if a POP has moved or retired, and counts finished
  records found only on the source. `acknowledgments_lost` counts mitigation
  acknowledgments missing from the restore, including those made after
  withdrawal or expiry; changing or removing an existing acknowledgment blocks.
  If either side still has live intent or pending work, the comparison also
  checks rules and speaker bindings.
- **May be withdrawn early** lists surviving rules whose last detector event
  changed after the backup, except when the restored event came from the
  FastNetMon host adapter. A missing event also raises the warning. An old
  Alertmanager resolve or FastNetMon hostgroup unban could end an extended rule.
  Watch these IDs after reopening alert delivery and create a manual rule if one
  is withdrawn while the attack continues. The warning does not change `mode`,
  `result` or the exit code, and the receipt records these IDs for repeat
  checks.
- A preview with no blockers exits 0, **not** permission to start the old
  controller. A blocker or runtime failure exits 1 with nothing written.
  Enforce the clock gate before starting each old controller; the command
  refuses observed clock skew of an hour or more or a host clock at or before
  the latest forced deadline. Discard queued detector deliveries from before the
  rollback instead of replaying them.

### Send a Corroborating Signal

Post a [corroborating signal](../how-to/detectors/corroborating-signals.md)
from a source configured with `mode: corroborating` in
`correlation.yaml`. Useful for ad-hoc testing or for coarse telemetry
scripts that don't carry a victim `/32`.

```bash
prefixdctl send-corroborator \
  --source router-cpu \
  --pop iad1 \
  --customer-id cust_42 \
  --confidence 0.6 \
  --vector udp_flood
```

At least one of `--customer-id`, `--pop`, `--service-id`, `--interface`
is required. The source's configured `match_dimensions` determine which
of these the server actually accepts. JSON output mode
(`prefixdctl -f json send-corroborator …`) returns the raw response
including `signal_id` and `attached_group_ids`. The command posts to an ingest
route, so `PREFIXD_TOKEN` must be an ingest token bound to `--source`, or an
Admin's; an operator token gets 403.

---

## Output Formats

### Table (default)

Human-readable tables:

```bash
prefixdctl mitigations list

# ID        STATUS    CUSTOMER  DESTINATION       ACTION    TTL
# abc123    Active    acme      203.0.113.10/32   police    45s
# def456    Active    acme      203.0.113.20/32   discard   120s
```

### JSON

Machine-readable JSON:

```bash
prefixdctl -f json mitigations list

# [
#   {
#     "id": "abc123",
#     "status": "active",
#     "customer_id": "acme",
#     "dst_prefix": "203.0.113.10/32",
#     "action": "police",
#     "rate_bps": 10000000,
#     "ttl_remaining_seconds": 45
#   }
# ]
```

---

## Request Deadlines

`prefixdctl` closes a request whose controller or proxy does not answer. Reads
use one default deadline; state changes use a longer one because the controller
may spend a 5 second database budget per lifecycle turn, a 3 second guarded
speaker call and, for bulk withdrawal, up to 20 rules in one request.

| Command kind | Limit | On timeout |
|--------------|-------|------------|
| Reads not listed below (`status`, `peers`, `mitigations get`, `events show`, `signal-groups show`, `safelist list`, `scrubbers list`, `diversions list`/`get`, `speaker list-routes`, `automation status`, previews) | 15 seconds per request, connecting, headers and body included | Exit 3 with `request failed` |
| Paged listings (`events list`, `audit list`, `signal-groups list`, `mitigations list`, and the active list read by `mitigations withdraw --all-active`) | 120 seconds per page, body included; each page is a separate request | Exit 3; `--all` prints `output is incomplete` and the cursor to continue |
| `status` settings read | 3 seconds; the health detail read uses the 15 second default | Warns and keeps the health request's exit code |
| `mitigations list --router-check` | 15 seconds for the health read, 30 seconds together with the rules read | Exit 3 after the health read, exit 1 with `router check listing timed out` after both |
| `doctor` | 10 seconds per request | Exit 3 with `doctor request failed` |
| Changes (`mitigations create`, `extend`, `upstreams`, `withdraw`, `safelist add`/`remove`, `reload`, `scrubbers arm`, `diversions create`/`withdraw`, `automation pause`/`resume`, `send-corroborator`, `inventory import netbox --reload`) | 180 seconds per request, connecting, headers and body included; bulk `mitigations withdraw` sends at most 20 IDs per request | Exit 3 with an unknown outcome and the command that shows the real state; bulk `mitigations withdraw` still prints its summary with withdrawn, unknown and not sent counts |
| `automation` active warning after withdrawal | 3 seconds | Ignored; never blocks withdrawal |
| `update check` | 10 seconds per release or health request | Exit 1 |
| `update verify` | 5 seconds for health detail, 20 seconds for release requests and Docker commands, 300 seconds for configuration and signature captures | Exit 7 or 8 |
| `inventory import netbox` | 30 seconds per NetBox page, 300 seconds for both scans, 15 seconds for each controller read, 30 seconds for the reload with its check | Import failure, or `reload uncertain` with the candidate left on disk |
| `rollback` | 5 seconds to connect, 120 seconds before commit, 30 seconds for commit and 30 seconds per statement | Exit 1 |
| Local commands (`version`, `operators`, `tokens`, `migrations`) | No controller request | Local command's own exit code |

---

## Exit Codes

| Code | Meaning |
|------|---------|
| 0 | Success |
| 1 | Any other failure, including a response this table does not name, a local validation or safety refusal, an invalid URL or request before sending, a parse error, a database error, or any `update check` failure; stderr carries the error |
| 2 | Invalid command-line usage, such as an unknown command, a missing argument, or a token and a session cookie together |
| 3 | Could not send the request or get the response headers, or a successful response's body that the command needs could not be read; includes a connection failure, timeout, redirect failure or TLS certificate failure. A change that never connected says nothing was sent; a failure after sending or following a redirect keeps its unknown outcome |
| 4 | The controller answered `401 Unauthorized` or `403 Forbidden` |
| 5 | The controller answered `404 Not Found` |
| 6 | The controller answered `400 Bad Request` or `422 Unprocessable Entity` |
| 7 | `update verify` refused the release or the upgrade is manual only |
| 8 | `update verify` could not complete independent verification |
| 9 | Partial success: `safelist add` saved with `withdrawal_error`, `automation pause` saved with `local_drain: unknown`, or bulk `mitigations withdraw` withdrew some rules while others were pending or refused (with no unknown outcomes) |
| 10 | `doctor`: at least one check failed |
| 11 | `doctor`: no check failed, but at least one was unobserved |
| 12 | `reload`, `safelist add` or an import reload received `409 protection_loss_unconfirmed`; stderr names the impact and confirming command. Import restores the previous file first. |
| 13 | `inventory import netbox` held removals or a timer batch with edits; no file changed |

[Doctor](#doctor) uses the report verdict even on HTTP 200. Otherwise the
codes come from the command's own failure, the HTTP response status, or the
transport error, not from the error text. Any failure sending a request or
waiting for response headers, including a server closing before headers or a
redirect that loops or is refused, uses code 3. A change whose connection was
never made — refused, no route, name lookup failure, TLS handshake failure, or a
connect timeout reported as a connect error — exits 3 with `cannot reach the
controller, nothing was sent` and is not an unknown outcome. A redirect followed
before a later connection failure, or a timeout after connecting, still leaves
the outcome unknown. A builder error before anything is sent, such as an invalid
URL, uses code 1. Once a response status arrives, it
decides the exit code: 401 and 403 use 4, 404 uses 5, 400 and 422 use 6, other
error statuses use 1, and a successful response whose body the command does not
use uses 0, even if the error or unused body is cut off. Code 3 remains for a
successful response whose body the command needs and cannot read; invalid JSON
in a body that did arrive uses code 1. A command that makes more than one
request uses the exit code of the request that failed. `status` is the
exception: its `GET /v1/config/settings` read only supplies the mode, so a
failure or timeout there warns and leaves the exit code to the health request.

`mitigations withdraw` is also an exception for a `202`: that response is
saved work still pending, not completion, so the command exits 1 and its text
distinguishes the pending answer from an unknown `503` and from other failures.
`mitigations upstreams` exits 0 on a `202` because the saved change is durable,
but prints a warning on stderr that the add is not confirmed.
`safelist add` and `safelist remove` exit 1 for a lost `COMMIT` reply
(`500 mutation_outcome_unknown`) and name the entries and covered rules to
check before retrying.

`safelist add` exits 9 on partial success: the `201` may save the entry while
`withdrawal_error` says covered mitigations were not all withdrawn. Stderr
carries the warning, stdout lists withdrawn mitigation IDs, and `-f json`
prints the response body.

`safelist add`, `reload` and import reloads exit 12 only for a `409` whose body carries the
documented `protection_loss_unconfirmed` code with a complete digest, reason and
impact. A different conflict keeps exit 1, and a malformed refusal keeps the
ordinary failure code without printing a confirming command.

`prefixdctl rollback` uses only exit codes 0, 1 and 2. It exits 0 only for a
successful safe preview, `rollback applied`, `already applied; 0 changes`, or
converged `rollback verified`. It exits 1 for every runtime failure, including
missing or invalid env vars, connection/TLS or permission errors, busy locks or
fences, validation or refusal, timeout, unknown commit outcome and pending or
failed verification. Invalid command-line usage, including `--commit` with
`verify` in either order, exits 2. Database failures never use codes 3 through
6. See [Roll back a database](#roll-back-a-database).

`update check` exits 0 for a completed comparison, including `update_available`,
`same_version` and `ahead`. It exits 1 only when it cannot read a valid
controller version or the published release, including a connection failure or
an HTTP error, so a timer or script can distinguish "checked and found a newer
release" from "could not check". It does not use codes 3 through 6. See
[Check for Updates](#check-for-updates).

`update verify` reserves 0 for a verified and qualified upgrade. It uses 1
for operational errors, 2 for usage and 3 for a release download transport
failure. Read the report on stdout: 7 with `refused` means stop; 7 with
`manual only` includes the guide and digest pins, not replacement commands.
A definite tag mismatch or a signature that fails against the supplied
trust material is a refusal (7). An unconfirmed tag, wrong cosign version,
unavailable verifier, failed image pull, container crash or timeout, unreachable
Sigstore TUF repository or malformed offline root means incomplete verification
(8). Offline, 7 can also mean cosign could not use a supplied trusted root that
passed the shape check. A host cosign crash or verification timeout is an
operational error (1). Neither a refusal nor incomplete verification produces a plan.
Controller observation errors appear in the report rather than using codes 4
through 6.

Stderr still carries the HTTP status for API errors and the controller's error
message. When a 403 response carries no message, stderr names it as a permission
denial. Every 401 says what to do next, whether or not the response carries a
message. Sent without a token or session cookie, where a blank one counts as
none, it ends with the hint `set PREFIXD_TOKEN or PREFIXD_TOKEN_FILE to an API
token, or --session-cookie`. Sent with one, it says `the API token was rejected`
or `the session cookie was rejected`, without printing the credential. If the
controller's message repeats the token or cookie, stderr shows `[redacted]`
instead.

---

## Examples

### Respond to False Positive

```bash
# Check mitigation details
prefixdctl mitigations get abc123

# Withdraw if false positive
prefixdctl mitigations withdraw abc123 --reason "customer confirmed legitimate traffic"

# Add to safelist to prevent future mitigations
prefixdctl safelist add 203.0.113.10/32 --reason "high-traffic legitimate service"
```

### Monitor During Attack

```bash
# Watch active mitigations
watch -n 5 'prefixdctl mitigations list --status active'

# Check BGP session health
prefixdctl peers

# Get detailed status
prefixdctl status
```

### Automation

To act on a list, save it and check it first. A command that reads the list
from a pipe can act on part of it before the listing fails.

This counts the active mitigations and writes their IDs to a private directory.
`$dir/ids` exists only when the listing succeeded and every row has a valid ID:

```bash
dir=$(mktemp -d) &&
  prefixdctl -f json mitigations list --status active --all > "$dir/active.json" &&
  jq -rs '.[0] | map(.mitigation_id | if test("^[0-9a-f-]{36}$") then . else error("bad ID") end) | .[]' \
    "$dir/active.json" > "$dir/ids.partial" &&
  mv "$dir/ids.partial" "$dir/ids" &&
  ACTIVE=$(wc -l < "$dir/ids") &&
  echo "Active mitigations: $ACTIVE, saved in $dir"
```

Review `active.json` before you withdraw anything, and remove IDs you want to
keep from `ids`. Mitigations can start, expire or change between the listing and
the withdrawals. This withdraws the reviewed IDs one at a time:

```bash
if [ -f "$dir/ids" ]; then
  failed=0
  while IFS= read -r id; do
    prefixdctl mitigations withdraw "$id" --reason "bulk cleanup" < /dev/null || {
      echo "Not confirmed withdrawn: $id" >&2
      failed=$((failed + 1))
    }
  done < "$dir/ids"
  echo "Withdrawals not confirmed: $failed"
  [ "$failed" -eq 0 ]
else
  echo "No checked list; nothing was withdrawn" >&2
  false
fi
```

Run `rm -r "$dir"` when you are done.

## Scrubber profiles and diversions

`prefixdctl scrubbers list` inspects readiness. `scrubbers arm PROFILE --revision
REVISION` explicitly re-arms a profile after a completed drain. `diversions
preview --file REQUEST.json` returns the complete match/target confirmation;
`diversions create --file REQUEST.json --confirmation VALUE` records that manual
intent. `diversions list`, `diversions get ID` and `diversions withdraw ID
--reason TEXT` inspect and drain it; the reason is recorded in the audit log.
These commands print JSON. A failed `diversions withdraw` reads the response's
`withdrawal` marker: `not_saved` reports that nothing was saved, `pending`
reports that the withdrawal is saved and completion is unconfirmed, and
`unknown` requires checking the diversion and audit before retrying. A missing
marker, a `not_saved` marker without a code and status that confirm a
[diversion refusal](api.md#manual-scrubber-diversion), and an unreadable
success answer are reported as unknown. For a profile
with a [return leg](../how-to/scrubber-diversion.md#add-a-symmetric-return-leg),
`scrubbers list` includes each profile's `return_leg`, and a pair's preview and
diversion output include `return_rule` and `return_export_observation`. The
preview confirmation then covers both legs; pass it to `create` unchanged.

For VPN diversion, the file must use a named-scope envelope:

```json
{
  "scope": "TRANSIT",
  "diversion": {
    "profile": "scrubber-v4",
    "scope": {"dst_prefix": "203.0.113.10/32", "protocol": 6, "dst_ports": [443]},
    "ttl_seconds": 60,
    "reason": "Confirmed attack"
  }
}
```

Use a profile configured for that scope and address family. The CLI sends VPN
files to `/v1/vpn/diversions/preview` and `/v1/vpn/diversions`; creation repeats
the preview and requires the same complete confirmation, including RD and RTs.
A missing scope acknowledgment, a changed confirmation or an unavailable
controller stops creation. It never retries through a global endpoint.
Plain global request files retain their existing format and endpoint.

Writes require an administrator. Supply an Admin-scope API token through
`--token-file` or `PREFIXD_TOKEN_FILE`, or an authenticated administrator
session through `--session-cookie` or `PREFIXD_SESSION_COOKIE`. The session
value is a complete Cookie header and is hidden from help output: sign in with
[`POST /v1/auth/login`](api.md#login) and copy the session cookie it sets. With
a cookie, unset `PREFIXD_TOKEN` and `PREFIXD_TOKEN_FILE` for the command, because
`prefixdctl` refuses both credentials together. An Operator-scope token can only
read profiles and diversions. See [manual scrubber diversion](../how-to/scrubber-diversion.md).

## Manual VPN FlowSpec

`prefixdctl mitigations preview VICTIM` and `mitigations create VICTIM` accept
`--scope`, `--protocol`, `--src-prefix`, `--dst-ports`, `--action discard|police`,
`--rate-bps`, `--ttl-seconds` and `--reason`. TTL and reason are explicit.
Scoped creation repeats a scope-aware preview and never falls back to global.

For source-only, omit VICTIM and use `--source-only --scope NAME --src-prefix CIDR`.
Creation also needs `--confirm-destination-any`; preview does not. Family/RD/RT
appear in mitigation and local inventory output. See the
[VPN procedure](../how-to/vpn-flowspec.md) for authorization and receiver limits.

### TCP flags

`mitigations preview` and `mitigations create` accept `--tcp-flags-set` and
`--tcp-flags-not-set`, each a comma-separated list of `fin`, `syn`, `rst`,
`psh`, `ack`, `urg`, `ece` and `cwr`, with `--protocol tcp`. For example,
`--tcp-flags-set syn --tcp-flags-not-set ack` matches connection-opening SYNs.
They send one [`tcp_flags`](api.md#tcp-flags-matches) match and are refused with
`--source-only`. Create requires the controller preview to acknowledge the
exact match, so a controller that ignores the field cannot admit a wider rule.

### VPN DSCP marking

`mitigations preview` and `mitigations create` accept `--action mark --dscp N`
for a named VPN destination scope. `N` is an integer from 0 through 63.
`--rate-bps` is refused with marking, and `--dscp` is refused for other actions.
A source-only or global marking request fails locally. Create requires the
controller preview to acknowledge both action `mark` and the exact DSCP.
Mitigation detail and speaker inventory show the saved DSCP. Marking cannot
use lifetime extension in this slice; let it expire or withdraw by ID.
