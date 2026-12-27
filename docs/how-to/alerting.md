# Alerting

prefixd can post a notification when a mitigation is created, withdrawn or
expires, or when an open attack is unprotected or nears its automatic stop. It
sends them to Slack, Discord, Microsoft Teams, Telegram, PagerDuty, Opsgenie or
a generic HTTPS webhook. Alerts are one-way: nobody can acknowledge,
extend or withdraw a mitigation from a chat message. Delivery is best effort;
see [current limits](#current-limits).

Use the dashboard, the API or the audit log as the record of what happened.
An alert tells someone to look.

## Quick path: Slack in five steps

This path uses the Compose stack from the
[quickstart](../tutorials/quickstart.md) and the `rustbgpd` profile. For GoBGP,
replace `prefixd-rustbgpd` with `prefixd-gobgp`.

1. In Slack, create an incoming webhook for your alert channel and copy its URL;
   see [Slack](#slack).
2. Add the URL to `.env` in the repository root:

   ```bash
   SLACK_WEBHOOK_URL=https://hooks.slack.com/services/T000/B000/XXXX
   ```

3. Pass the variable to the controller in `docker-compose.override.yml`. Compose
   reads this file automatically; if `.env` sets `COMPOSE_FILE`, add
   `docker-compose.override.yml` to that list.

   ```yaml
   services:
     prefixd-rustbgpd:  # or prefixd-gobgp
       environment:
         SLACK_WEBHOOK_URL: ${SLACK_WEBHOOK_URL:?set SLACK_WEBHOOK_URL in .env}
   ```

4. Write `alerting.yaml` with this content and copy it into the configuration
   volume as shown in [write alerting.yaml with Compose](#write-alertingyaml-with-compose):

   ```yaml
   destinations:
     - type: slack
       webhook_url_env: SLACK_WEBHOOK_URL
   ```

5. Recreate the controller so it gets the new variable, check that it started,
   then [send a test alert](#send-a-test-alert):

   ```bash
   docker compose --profile rustbgpd up -d
   docker compose logs --tail 20 prefixd-rustbgpd
   ```

If the controller refuses the configuration, it exits and names the file, the
destination and the key; see [troubleshooting](#troubleshooting).

## Where the configuration lives

prefixd reads alert destinations from `alerting.yaml` in its configuration
directory, `/etc/prefixd`. Without that file, it uses the `alerting` section of
`prefixd.yaml`. A present `alerting.yaml` replaces the inline section
completely; the two are never merged.

| | `alerting.yaml` | Inline `alerting` in `prefixd.yaml` |
|---|---|---|
| Read at | Startup and [reload](../reference/configuration.md#hot-reload) | Startup; reload compares it with the running copy (equal adopts `prefixd.yaml` as the save source, different needs a restart or `alerting.yaml`) |
| Written by the dashboard editor | Yes | No; the first editor save creates `alerting.yaml`, which then wins |
| Compose location | `prefixd-config` volume | `configs/prefixd.yaml` (GoBGP: `configs/prefixd-gobgp.yaml`) in the checkout, mounted read-only |
| systemd location | `/etc/prefixd/alerting.yaml` | `/etc/prefixd/prefixd.yaml` |

Use `alerting.yaml`. The file has two keys:

```yaml
destinations:
  - type: slack
    webhook_url_env: SLACK_WEBHOOK_URL
  - type: pagerduty
    routing_key_env: PAGERDUTY_ROUTING_KEY
    events:
      - mitigation.created
      - mitigation.withdrawn
      - mitigation.expired
# Optional. Events for destinations without their own events list; empty or
# absent sends every event.
events:
  - mitigation.created
  - mitigation.withdrawn
```

Each secret is written inline or through its `*_env` key, never both. A
`*_env` key names an environment variable in the controller's environment.
prefixd reads it when it sends an alert and never writes its value to
`alerting.yaml` or returns it from the API. Prefer `*_env`: the file then holds
no secret, and backups or copies of `/etc/prefixd` leak nothing. The
[configuration reference](../reference/configuration.md#alert-destination-secrets)
lists every secret key.

The process environment is fixed when the controller starts. Adding a variable
or changing its value needs a controller restart; a reload is not enough.
prefixd does not expand `${VAR}` placeholders and refuses a value written
entirely as `${...}`.

### Write alerting.yaml with Compose

The initializer does not seed `alerting.yaml`, and editing a file in the
checkout does not change the volume. Stream your local file into the volume as
the controller's user, keeping a backup of any existing file:

```bash
docker compose exec -T prefixd-rustbgpd sh -ec '
  umask 077
  temporary=$(mktemp /etc/prefixd/.alerting.XXXXXX)
  trap "rm -f \"$temporary\"" EXIT
  cat > "$temporary"
  if [ -e /etc/prefixd/alerting.yaml ]; then
    cp /etc/prefixd/alerting.yaml /etc/prefixd/alerting.yaml.bak
  fi
  mv "$temporary" /etc/prefixd/alerting.yaml
' < alerting.yaml
```

Read the running file back with
`docker compose exec -T prefixd-rustbgpd cat /etc/prefixd/alerting.yaml`.

If you changed only the file and every variable it names is already set, apply
it with **Playbooks** > **Reload** in the dashboard or `prefixdctl reload`.
Reload needs an Admin token or session; the bootstrap `.prefixd/cli.token` is
an Operator token and gets `403`. If you added a variable, recreate the
controller instead.

### Pass variables with Compose

The shipped Compose file forwards only `RUST_LOG` and `DATABASE_URL` to the
controller. Other `.env` entries reach it only when you
name them in the controller's `environment`, as in step 3 of the
[quick path](#quick-path-slack-in-five-steps). Add one line per variable:

```yaml
services:
  prefixd-rustbgpd:  # or prefixd-gobgp
    environment:
      SLACK_WEBHOOK_URL: ${SLACK_WEBHOOK_URL:?set SLACK_WEBHOOK_URL in .env}
      PAGERDUTY_ROUTING_KEY: ${PAGERDUTY_ROUTING_KEY:?set PAGERDUTY_ROUTING_KEY in .env}
```

The `:?` form makes Compose stop with that message when the variable is missing
from `.env`, instead of passing an empty value that the controller then refuses.
Run `docker compose --profile rustbgpd up -d` after each change.

### Pass variables with systemd

The shipped unit reads `/etc/default/prefixd`, the root-only controller
environment file; see [Systemd Service](deployment.md#systemd-service).
Add one line per variable:

```bash
SLACK_WEBHOOK_URL=https://hooks.slack.com/services/T000/B000/XXXX
PAGERDUTY_ROUTING_KEY=your-integration-key
```

Write `alerting.yaml` to `/etc/prefixd/` with the same owner as the rest of
that directory, so dashboard saves can replace it. Then restart:

```bash
sudo systemctl restart prefixd
sudo journalctl -u prefixd -n 20
```

## Destinations

Each section gives the platform-side steps, then the `alerting.yaml` entry.
Platform menus change; each section links to the platform's own instructions.
prefixd's tests check the payload each destination builds, not delivery to a
live account, so send a [test alert](#send-a-test-alert) after setup.
Put each variable in `.env` and the override file for Compose, or in
`/etc/default/prefixd` for systemd, as described above.

### Slack

1. Follow Slack's
   [incoming webhooks guide](https://docs.slack.dev/messaging/sending-messages-using-incoming-webhooks/):
   create a Slack app, turn on **Activate Incoming Webhooks**, select
   **Add New Webhook to Workspace** and pick the channel.
2. Copy the URL, which starts with `https://hooks.slack.com/services/`.

```yaml
destinations:
  - type: slack
    webhook_url_env: SLACK_WEBHOOK_URL
```

An app's webhook always posts to the channel chosen when it was created. Slack
documents that the payload cannot override it, so the optional `channel` key is
legacy-only: prefixd still sends it for older custom integrations, but it does
not move app webhook messages. Create one webhook per channel instead.
Slack revokes webhook URLs it finds published, so keep the URL out of
repositories.

### Discord

1. Open **Server Settings** > **Integrations** > **Webhooks** and select
   **New Webhook**. This needs the Manage Webhooks permission; see Discord's
   [intro to webhooks](https://support.discord.com/hc/en-us/articles/228383668-Intro-to-Webhooks).
2. Choose the channel, then **Copy Webhook URL**. It looks like
   `https://discord.com/api/webhooks/<id>/<token>`.

```yaml
destinations:
  - type: discord
    webhook_url_env: DISCORD_WEBHOOK_URL
```

Messages are posted as `prefixd`, whatever name the webhook was given.

### Microsoft Teams

Microsoft retired Office 365 connectors in Teams, including connector-based
incoming webhooks, in May 2026. Use a Workflows webhook; see Microsoft's
[incoming webhook guide](https://learn.microsoft.com/en-us/microsoftteams/platform/webhooks-and-connectors/how-to/add-incoming-webhook).

1. In Teams, open **More options (...)** next to the channel and select
   **Workflows**.
2. Choose the **Send webhook alerts to a channel** template, confirm the team
   and channel, and select **Save**.
3. Copy the webhook URL from the workflow's details.

```yaml
destinations:
  - type: teams
    webhook_url_env: TEAMS_WEBHOOK_URL
```

prefixd posts a `message` with one Adaptive Card 1.4 attachment, the format
Microsoft's Workflows examples use. It sends no Microsoft sign-in token, so the
workflow must accept requests from anyone with the URL. The templates limited
to specific people or to people in your organization need a sign-in token. A
workflow belongs to the user who created it; add a co-owner so it keeps
working when that user leaves.

### Telegram

1. Message [@BotFather](https://t.me/BotFather), send `/newbot` and follow the
   prompts. Copy the bot token, which looks like `123456789:AA...`; see
   Telegram's [bot tutorial](https://core.telegram.org/bots/tutorial).
2. Add the bot to the group, or as an administrator to the channel. Bots
   cannot start a conversation. In a group, send a command addressed to the
   bot, such as `/start@your_bot_username`: by default a bot in a group sees
   only commands and replies; see Telegram's
   [bot FAQ](https://core.telegram.org/bots/faq#what-messages-will-my-bot-get).
   In a channel, post any message.
3. Find the chat ID with the Bot API's
   [`getUpdates`](https://core.telegram.org/bots/api#getupdates). Group and
   channel IDs are negative, often starting with `-100`. Enter the token at the
   hidden prompt, since `.env` does not set shell variables:

   ```bash
   read -rs TELEGRAM_BOT_TOKEN
   curl -s "https://api.telegram.org/bot${TELEGRAM_BOT_TOKEN}/getUpdates" |
     jq '.result[] | (.message // .channel_post).chat | {id, title}'
   ```

```yaml
destinations:
  - type: telegram
    bot_token_env: TELEGRAM_BOT_TOKEN
    chat_id: "-1001234567890"
```

Quote `chat_id`: it is a string of at most 64 bytes, and startup refuses an
unquoted number with `invalid type, expected a string`. It has no `*_env` form
because it is not a secret. A public channel's `@channelname` also works.

### PagerDuty

1. In PagerDuty, open **Services** > **Service Directory**, select the service,
   then the **Integrations** tab and **Add another integration**.
2. Choose **Events API V2** and select **Add**.
3. Copy the integration's **Integration Key**, which the Events API calls the
   routing key; see PagerDuty's
   [services and integrations](https://docs.pagerduty.com/incident-management/services/services-and-integrations).

```yaml
destinations:
  - type: pagerduty
    routing_key_env: PAGERDUTY_ROUTING_KEY
    events:
      - mitigation.created
      - mitigation.withdrawn
      - mitigation.expired
```

`mitigation.created` triggers an incident whose deduplication key is the
mitigation ID. `mitigation.withdrawn` and `mitigation.expired` resolve it with
the same key, so include all three events or incidents stay open.
`event.not_owned` groups warnings by network and detector. The deduplication
key stays the same across restarts. Close the incident by hand.
`attack.unprotected` groups warnings by POP and customer in the same way and
has no resolve. `attack.ending` uses one deduplication key per POP, mitigation
ID and automatic stop; it has no resolve, so close the incident by hand.
`event.outgoing_only` triggers an incident whose deduplication key is the
stored event ID and has no resolve; close it by hand. `events_url` defaults to
`https://events.pagerduty.com/v2/enqueue`. An account
in PagerDuty's EU service region sets
`events_url: "https://events.eu.pagerduty.com/v2/enqueue"`.

### Opsgenie

Atlassian ended Opsgenie sales in June 2025 and ends support on April 5, 2027.
Existing accounts work until then.

1. Open **Settings** > **Integrations**, search for **API** and name the
   integration. On plans without that page, open **Teams**, select the team,
   then **Integrations** > **Add integration**.
2. Expand **Steps to configure the integration**, copy the API key and select
   **Turn on integration**; see Atlassian's
   [API integration guide](https://support.atlassian.com/opsgenie/docs/create-a-default-api-integration/).

```yaml
destinations:
  - type: opsgenie
    api_key_env: OPSGENIE_API_KEY
    region: us  # or eu
```

`region: eu` sends to `api.eu.opsgenie.com`; anything else is refused. prefixd
creates an alert whose alias is the mitigation ID. A later
`mitigation.withdrawn` or `mitigation.expired` closes that alert through
Opsgenie's close API, using the same alias. It never creates an alert, so a
destination whose filter lists only withdrawal or expiry opens no alerts at
all. To alert only on new mitigations, send only `mitigation.created` there.

`event.not_owned` uses the same network and detector key as PagerDuty for
its alias. Close the alert by hand. `attack.unprotected` uses one alias per POP
and customer, also closed by hand. `attack.ending` uses one alias per POP,
mitigation ID and automatic stop, and is never closed by prefixd.
`event.outgoing_only` creates an alert whose alias is the stored event ID and
is never closed by prefixd; close it by hand.

Opsgenie accepts create and close requests with HTTP 202 and processes them
later. For withdrawal, expiry and creation, prefixd treats the 202 as delivery
and does not wait for the outcome, so closing an alert someone already closed
by hand is not an error. Like every destination, they retry only after a
connection failure, a 5xx or a 429; any other rejection fails at once. Only the
[test alert](#send-a-test-alert) polls Opsgenie's
[request status API](https://docs.opsgenie.com/docs/alert-api): it waits for
the create to succeed before closing, then waits for the close. Each action
has a 10-second deadline, and status responses are limited to 16 KiB.

### Generic webhook

Use a generic destination for any HTTPS endpoint that accepts JSON.

```yaml
destinations:
  - type: generic
    url_env: ALERT_WEBHOOK_URL
    secret_env: ALERT_WEBHOOK_SECRET
    headers:
      X-Team: noc
```

prefixd POSTs the alert as JSON with `Content-Type: application/json` and
`User-Agent: prefixd-webhook/1.0`:

```json
{
  "event_type": "mitigation.created",
  "severity": "warning",
  "title": "Mitigation Created",
  "message": "discard mitigation for 203.0.113.10 (udp_flood) in iad1",
  "source": "prefixd",
  "timestamp": "2026-11-15T12:00:00Z",
  "mitigation_id": "0b7e6a52-6f1e-4a3b-9c1d-2f5a8e4b7c90",
  "victim_ip": "203.0.113.10",
  "customer_id": "cust_example",
  "vector": "udp_flood",
  "action_type": "discard",
  "pop": "iad1",
  "actor_type": "detector",
  "actor_id": "fastnetmon"
}
```

Fields without a value, such as `customer_id` for an address with no customer,
are left out. With `secret` or `secret_env`, prefixd adds
`X-Prefixd-Signature: sha256=<hex>`, the HMAC-SHA256 of the raw request body
keyed by the secret. Verify it against the exact bytes received before parsing.
`url` and `url_env` are alternatives; `secret` is optional. `headers` values
are stored as written and have no `*_env` form, so don't put credentials there
when the signature can do the job.

## Use the dashboard editor

Open **Settings** > **Alerts**. Anyone signed in can see one line per
destination with the news it gets. Select a line for its details. Secrets never
appear: the details say **Set**, or name the variable that holds the secret.
The controller does not tell whether a generic webhook has a signing secret, so
the page says that too. It also keeps no record of deliveries, so only a
[test](#send-a-test-alert) shows whether a destination works. Editing and
testing need the admin role.

1. Select **Add destination** and the platform, or open a destination and
   select **Edit**.
2. Fill in the fields. A secret you type is saved inline in `alerting.yaml`.
3. Under **Its own choice of news**, choose events for this destination. With
   nothing chosen it gets what **News for all destinations** says.
   Check **Problems in prefixd itself** on each destination that should receive
   [operational incidents](#send-operational-incidents).
4. Select **Save all**, review the masked changes in the dialog, and confirm. The
   controller merges `***` secrets with the running
   destinations, validates the whole configuration, writes `alerting.yaml` at
   mode `0600` (or preserves the existing file's mode), keeps the previous
   file as `alerting.yaml.bak` without widening its mode, and applies it at
   once. A save makes the controller's user the file owner and its primary
   group the group owner unless the directory is setgid; see
   [keeping configuration file access](upgrading.md#keep-configuration-file-access-after-upgrading).
   The audit log records the change and who made it.

The field of an existing secret is empty; leave it empty to keep the stored
value. **Remove** beside an HMAC secret takes it away. An event in the file that
prefixd never sends, or that the dashboard does not know, stands under
**Others** and can be cleared.
If the controller refuses a save, each reason stands at its destination and
field.
The editor cannot add a `*_env` key or point one at a new destination, because
that would let an administrator send any controller variable, such as
`DATABASE_URL`, to a URL of their choosing. Write `*_env` keys in
`alerting.yaml` on the controller host. The editor keeps an existing one, and
can change its events, as long as the destination's type, variable and
`chat_id`, `events_url`, `region` or generic `url` stay the same.

The same operations are available as `GET` and `PUT /v1/config/alerting`; the
`PUT` requires the opaque `revision` returned by `GET`. A missing revision is
`400 validation_failed`. A stale revision, hand-edited file or inline alerting
that differs from the running copy returns `409 conflict_config_revision` with
`details.reason`: `version_changed` means fetch and review, `file_changed`
means reload and then fetch, and `restart_required` means restart the
controller or put the alerting you want in `alerting.yaml` and reload. See the
[API reference](../reference/api.md#alerting-config).

## Choose events per destination

prefixd sends these events:

| Event | Sent when |
|-------|-----------|
| `mitigation.created` | A new mitigation is admitted, from a detector or by hand. Also sent in dry-run. Not sent when an event extends an existing mitigation. |
| `mitigation.withdrawn` | An operator withdraws a mitigation, a detector sends an unban, a safelist addition withdraws one, or the controller completes a pending withdrawal. |
| `mitigation.expired` | A mitigation's TTL expires and the controller withdraws it. Expiry needs the running controller. |
| `event.outgoing_only` | A detector reported a ban as outgoing only, so the controller stored it without a rule. Sent when a new report is stored; a duplicate sends nothing. A lost database reply can lose the alert. |
| `event.not_owned` | A stored ban matched no customer. No rule was created. The warning names the address, network, detector and reported rates. |
| `attack.unprotected` | An open attack has no live rule, has some rules refused and at least one still live, or is `unknown` whether or not it has a live rule. Not while a scrubber diversion [protects the address](#open-attacks-without-a-rule). Sent once per attack for its current live-rule state, independently of `attack.ending` and alert subscriptions. Only for sources with [`reports_end: true`](../reference/configuration.md#open-attacks). |
| `attack.ending` | A live rule of an open attack is due when at most 15 minutes remain to its automatic stop and at least half of the interval from its start has passed. One message per rule at this POP while the stop stays the same, never grouped. Only for sources with [`reports_end: true`](../reference/configuration.md#open-attacks). Also ten minutes before the end of a [blackhole at transit providers](#blackholes-at-transit-providers), with or without an attack. |

### Rules close to automatic stop

`attack.ending` warns that automatic protection for an open attack's live rule
is about to stop. The warning gives the address, vector, action, automatic
stop in whole UTC seconds, any reason renewal is blocked and the action that
works for the rule, naming the rule's mitigation ID when extension is the
remedy. A normal last step has no blocked reason. The incident key keeps the
exact stop, including fractions of a second. This is controller intent, not
router enforcement.

- The warning is due when at most 15 minutes remain to the automatic stop and
  at least half of the interval from the rule's start to that stop has passed.
  The start is `created_at` unless renewal is blocked, when it is `updated_at`.
  Count from `created_at` even after a renewal moved the deadline. A 120-second
  blackhole warns after 60 seconds if the attack is still open. It is due on the
  next complete pass once the time has come. Renewal can move `expires_at`
  without moving the automatic stop; the warning follows the stop.
- When the rule can still be extended, the warning says to extend the live
  enforced FlowSpec rule by ID with `POST /v1/mitigations/{id}/extend`,
  `prefixdctl mitigations extend <id>` or **Extend lifetime** on the rule page.
  The attack age does not cap an operator extension, so the normal last step
  without a lifetime cap, `no_renewing_attack` and the attack age limit all
  point to extension. A true extension also clears a deferred unban hold; a
  pending withdrawal refuses extension. For a rule at
  `guardrails.max_lifetime_seconds`, a blackhole or a dry-run simulation,
  extension is refused or provides no protection: the warning says what can be
  done after the rule stops instead. At the lifetime cap a person can create a
  new rule after it stops; a blackhole is not renewed and a new rule can be
  created after it stops; a simulation needs enforced mode for protection.
- Each complete pass queues unprotected summaries first, then up to eight
  ending warnings, earliest stop first and then rule ID. If more are due,
  each warning says how many are waiting at this POP. Check **Rules** for live rules and
  open the attack details in **Reports** for individual deadlines. A backlog
  can delay a warning past the usual 15-minute mark.
- prefixd remembers only the last stop it warned about for each live rule at
  this POP. An unchanged stop does not warn again. If a pause triggers a
  warning for an earlier stop and resuming restores the original stop, that
  stop warns again when due, under its original incident key.
- The rule is marked as warned only after a destination took the message into
  its queue. A message that no destination could queue, such as a full queue,
  is tried again on the next pass; a delivery failure after queueing does not
  send it again. The state is in memory, bounded to live rules and removed when
  the rule is gone. After a restart or takeover it may send once more under the
  same incident key. If no destination accepts `attack.ending`, no state grows.
- `attack.ending` and `attack.unprotected` are independent. A destination gets
  each event it subscribes to; a due ending does not replace or suppress
  `attack.unprotected`, so one attack can produce both messages when both are
  true. If no destination subscribes to `attack.ending`, prefixd reads no rule
  outlook and sends no ending; `attack.unprotected` is unaffected.
- A failed attack read skips both alerts and preserves their history. A
  failed deadline read skips only `attack.ending`. It neither forgets earlier
  endings nor marks new ones as sent. `attack.unprotected` still reports
  attacks from the complete attack read.
- Observing playbook trials create no live rule and never warn. A dry-run rule
  warns with the usual dry-run marker and uses the dry-run advice, not
  extension.

#### Blackholes at transit providers

A live [blackhole at transit providers](transit-blackhole.md) has its own warning. It
comes ten minutes before the end of the rule, or at once if less is left, also without
an open attack and for every source. It replaces the warning above for this rule:

```text
prefixd withdraws this blackhole at 10:32 UTC. Traffic to the address can return after that. We cannot see if the attack has ended.
```

It comes once for each end; another end warns again, and after a restart or takeover it
can come once more under the same incident key. A dry-run rule and a rule that waits for
its withdrawal send none. If its database read fails, the next pass tries again.

#### What the text says

The warning text states which happens when the rule stops. When the attack
closes at the same automatic stop, it says no further alert will come and that
a detector still seeing the attack after that time must report it under a fresh
event ID; a person can create a new rule after the rule stops. When the attack
outlives the rule, it says the attack stays open without this rule after the
stop and gives the attack's closing time.

A detector that still sees the attack after it closes must report it under a
fresh event ID; the old ID stays a duplicate until event cleanup. Otherwise a
person can create a new rule after the rule stops.

### Open attacks without a rule

`attack.unprotected` is one message per customer with a count and up to ten
attacks: address, vector, source, time of the first report and the reason. The
first message is sent within about five seconds. More attacks of the same
customer within five minutes wait for one summary. The same attack is not
repeated while its live-rule status is unchanged, except once more when it
loses its last live rule. The metric `prefixd_open_attacks` is the reminder.
Delivery is at most once: a message that no destination could queue is tried
again, but a failed send is not.

prefixd creates no rule for these attacks and extends none. Open **Reports**
in the dashboard, filter on open attacks without a rule, and create a manual
mitigation where one is still needed.

- An `unknown` attack is reported whether or not it has a live rule. A partly
  refused attack with at least one live rule is reported too. Both are reported
  once per attack for that state, independently of `attack.ending` and of
  whether any destination subscribes to it; a destination subscribed to both
  can receive both messages for one attack.
- There is no message when a person withdrew the rule, when no playbook matched,
  when corroboration is missing or for a safelisted address. `event.not_owned`
  covers addresses outside the inventory.
- There is no message while a [scrubber diversion](scrubber-diversion.md)
  protects the address: its announcement is confirmed locally, its profile is
  armed and ready, and it matches all traffic of the attack's protocol to the
  address in the scope of detector rules. When that ends, for whatever reason,
  the attacks that are still open are reported, usually within ten seconds.
- Any other diversion silences nothing. The message says that it is not
  confirmed yet, is no longer confirmed, is being withdrawn, or covers only part
  of the attack's traffic, for example because it names ports. An attack whose
  diversion covered a part is reported once more when the diversion ends.
- While a diversion for the address is not `withdrawn`, prefixd refuses every
  other rule there, also a manual one. Withdraw the diversion or wait until its
  withdrawal is complete, then create the mitigation.
- If the diversions cannot be read, the attacks are reported as if there were
  none.
- One pass sends at most eight messages. Other customers wait for the next pass,
  five seconds later.
- After a restart or a takeover, each customer with such an attack is reported
  once more under the same incident key. A failed attack read sends nothing.

### Uncovered addresses

For `event.not_owned`, check the address against customer inventory. Add
missing coverage, or mute reports for the address at the detector if it
isn't yours. A personal notification mute doesn't change shared destinations.

The first confirmed ban starts one hour of silence for the same detector
and IPv4 /24 or IPv6 /48. IPv4-mapped addresses use the IPv4 /24. Repeats
do not extend the hour. Only a matching destination starts the window;
failed delivery still counts. Reload keeps the last 4,096 network and source
pairs in memory. A new pair at capacity evicts the oldest. Eviction or a
restart can allow an earlier warning, but resending a completed event ID
from the same source never sends another. A lost database reply can lose
a warning. The events list and `prefixd_events_not_owned_total` still
record repeated bans independently of alert suppression.

Filters still accept `config.reloaded` and `guardrail.rejected` so
configuration files written by older releases keep loading, but prefixd sends
no alert for either and the editor does not offer them. `mitigation.escalated`
was removed and is refused in a file or editor save, at the top level or on a
destination, naming the key and what to do: remove it and list the events the
filter should keep. Clearing a list can widen delivery. `test` is not a
filter value: the test alert ignores filters, and a file or editor save that
lists `test` is refused. `operations.degraded` and `operations.recovered` are
not filter values either; a file or editor save that lists them is refused
with guidance to set [`operations: true`](#send-operational-incidents)
instead.

Add `event.outgoing_only`, `event.not_owned`, `attack.unprotected` and
`attack.ending` separately to explicit `events` lists to receive those
warnings. A destination with an explicit list that omits `attack.ending` does
not receive it.

A destination with a nonempty `events` list receives only those events. A
destination whose list is absent or empty, including `events: []`, uses the
top-level `events` list, and an empty or absent top-level list means every
event. Emptying a destination's list does not silence it. For example, page only on new mitigations and
send everything to chat:

```yaml
destinations:
  - type: pagerduty
    routing_key_env: PAGERDUTY_ROUTING_KEY
    events: [mitigation.created, mitigation.withdrawn, mitigation.expired]
  - type: opsgenie
    api_key_env: OPSGENIE_API_KEY
    region: eu
    events: [mitigation.created]
  - type: slack
    webhook_url_env: SLACK_WEBHOOK_URL
```

There is no switch to pause a destination; remove it to stop its alerts.

## Send operational incidents

The active enforced controller records an operational incident for its POP when
withdrawals stay pending, the speaker's session state can't be read,
reconciliation passes keep failing, or a
[watched detector](../reference/configuration.md#detector-heartbeats) goes
silent. The dashboard banner and health detail
always show it. A destination also receives it once it sets
`operations: true`:

```yaml
destinations:
  - type: pagerduty
    routing_key_env: PAGERDUTY_ROUTING_KEY
    events: [mitigation.created, mitigation.withdrawn, mitigation.expired]
    operations: true
  - type: slack
    webhook_url_env: SLACK_WEBHOOK_URL
```

`operations` defaults to `false`, and it is the only switch. Event filters,
the destination's own and the top-level list, don't select operational
incidents and don't block them. A destination without `operations: true`
receives none, even with no filter at all.

| Event | Sent when | Severity |
|-------|-----------|----------|
| `operations.degraded` | An incident opens, and again when a cause joins or clears while it stays open | warning |
| `operations.recovered` | The controller resolves the incident | info |

| Cause | Plain text in the alert |
|-------|-------------------------|
| `withdrawal_pending` | pending withdrawals |
| `speaker_observation` | speaker session state unreadable |
| `reconciliation_failing` | reconciliation passes failing |
| `router_session_down` | router session down |
| `detector_silent` | detector heartbeat missing |
| `detector_traffic_stale` | detector traffic counters not advancing |

The message reads `Operations degraded at pop-a: pending withdrawals, speaker
session state unreadable`, or `Operations recovered at pop-a: pending
withdrawals, speaker session state unreadable` (naming the causes that ended so
one class recovering does not read like an all-clear while the other class is
open). A POP can hold
two open operational incidents at once: one `controller` incident
(`withdrawal_pending`, `speaker_observation`, `reconciliation_failing`,
`router_session_down`) and one
`detector` incident (`detector_silent`, `detector_traffic_stale`). Every alert
for one incident carries the same `incident_id` and `incident_kind`. PagerDuty
uses `incident_id` as the deduplication key and Opsgenie as the alert alias, so
controller and detector faults open and resolve separate provider pages. Within
one class, a cause change updates that class's incident: PagerDuty deduplicates
it into the open alert and Opsgenie increments the alert's count, and both keep
the original summary. Read the current causes on the dashboard or in the latest
chat or webhook alert. Mitigation incidents keep their mitigation ID, so the
two never collide. The generic webhook adds `incident_id`, `incident_kind`,
`causes`, `causes_text`, `opened_at` and, on recovery, `resolved_at` to the
usual JSON:

```json
{
  "event_type": "operations.degraded",
  "severity": "warning",
  "title": "Operations Degraded",
  "message": "Operations degraded at pop-a: pending withdrawals",
  "source": "prefixd",
  "timestamp": "2026-01-15T10:30:00Z",
  "pop": "pop-a",
  "incident_id": "6f1c2a7e-0d4b-4d8e-9a51-3c2b7f0e8d11",
  "incident_kind": "controller",
  "causes": ["withdrawal_pending"],
  "causes_text": ["pending withdrawals"],
  "opened_at": "2026-01-15T10:29:30Z"
}
```

prefixd sends an operational alert only after the incident change commits,
and never from a standby or a dry-run controller. A controller that takes over
adopts the open incident without sending it again, and sends
`operations.recovered` when it resolves it.

Delivery is at most once. prefixd keeps no record of which destination
received which incident, so an alert lost to a controller crash, a full
destination queue or a delivery that fails after its
[retries](#current-limits) is not sent again. If `operations.degraded` is lost,
the dashboard still shows the incident and a later `operations.recovered` still
arrives. If `operations.recovered` is lost, close the PagerDuty incident or
Opsgenie alert by hand. A row closed by hand with the
[upgrade guide's SQL](upgrading.md#operations-incidents-and-migration-031)
sends no `operations.recovered`, so close the provider incident too.
PagerDuty and Opsgenie also leave every `event.outgoing_only` incident open for
a person to close; prefixd sends no resolve for it. The same holds for
`attack.unprotected` and `attack.ending`.

Dashboard notification mutes and quiet hours for `operations.degraded` and
`operations.recovered` apply to dashboard toasts only; they don't change what
alert destinations receive.

### When a detector goes silent

A source with a [heartbeat interval](../reference/configuration.md#detector-heartbeats)
opens an incident when it misses that interval, at the next check. Checks run
every five seconds after the first reconciliation pass. One silent source is
enough, even if others still check in. With `heartbeat_traffic: true`, counters
that stop advancing for the interval open the same incident with their own
cause. The incident and its alerts change no rule.

The alert names up to three sources with their limits and counts the rest:

```text
Operations degraded at pop-a: detector heartbeat missing. fastnetmon missed its
90 s heartbeat; check process, path and token
```

```text
Operations degraded at pop-a: detector traffic counters not advancing. Heartbeat
received from fastnetmon; no counter progress for 90 s; check the flow export
to the detector
```

`causes` and `causes_text` never contain a source name. If more sources join a
cause that is already open, no new alert is sent: see **Detectors** or
`prefixdctl status` for the current list.

A cause clears once every affected source has been healthy without a break for
60 seconds or two reconciliation intervals, whichever is longer. A beat that
comes too late starts that time again, and a longer interval alone clears
nothing: the source must check in again. After a restart, a takeover or a failed
token-store lookup, prefixd no longer knows which source failed: the incident
stays open until **every** watched source has checked in again, or every source
with `heartbeat_traffic` has reported progress.

An automation pause does not stop these alerts. For maintenance on a detector,
remove its heartbeat settings on all controllers and reload. The incident then
clears after the same time, and `operations.recovered` adds that a detector
check was removed and the recovery of that detector is not confirmed. If the
incident was open across a restart or takeover, it adds instead that the failed
detector is not known, or both if a check was removed since.

Detector incidents use the `detector` class (`incident_kind: "detector"`) and
keep their own `incident_id` separate from `controller` faults
(`withdrawal_pending`, `speaker_observation`, `reconciliation_failing`,
`router_session_down`). While
a silent detector holds its page open, a controller failure opens a second
PagerDuty or Opsgenie page, and resolving one class closes only its own page.

### When a router session goes down

A router peer that prefixd has seen enabled and Established is remembered per
POP and registered speaker target in PostgreSQL across controller restarts and
takeovers. If that peer later leaves Established (including rustbgpd max-prefix
or crash latches and GoBGP `pfx_ct`) across successive fresh reconciliation
reads spanning at least a minute (60 seconds or two reconciliation intervals,
whichever is longer), prefixd adds `router_session_down` to the POP's
`controller` incident even when no mitigation rule is active. A peer that
never connected stays visible in health detail and `prefixdctl doctor`, but
does not open an incident.

One cause covers all confirmed-down peers at the POP and lists the count with
up to 32 sorted peer addresses (and descriptions when reported). A state is
shown only when a latch or prefix-count limit keeps the session down
(`max_prefix_latched`, `session_crash_latched`, or `pfx_ct`); live BGP states
such as `active`, `connect`, `idle` and `opensent` stay in `router_sessions`:

```text
Operations degraded at east: router session down. Router sessions at east: 2 down (192.0.2.1 (edge-1), 192.0.2.2: max_prefix_latched)
```

Additional routers going down, recovering, or entering a latch while
`router_session_down` is already open update the incident's `detail` text
without sending another page; ordinary BGP state changes do not update the
incident.
A failed, partial, stale or unsupported peer read, or an unrecognized admin
state, neither opens nor clears an outage and leaves any open incident intact.
Pausing automation does not mute router session alerts, and the alert makes no
claim about installed rules or router enforcement.

Each confirmed outage clears after the same hold of fresh Established reads. A
neighbor that is administratively disabled or absent from complete successful
inventories for that hold retires instead and forgets its armed state, so a
re-added neighbor must establish again before alerting. Removing the last
confirmed peer clears `router_session_down`, sending `operations.degraded` if
another controller cause remains open or `operations.recovered` when the
incident resolves:

```text
Operations recovered at east: router session down. Router sessions at east: 2 established again; 1 disabled, 1 removed.
```

Disabled and removed peers are never reported as established again or healthy.
If the controller moves to a different speaker target while
`router_session_down` is open, the cause clears after the hold without
reporting earlier sessions as established again (`no down sessions tracked on
this speaker target; recovery is not confirmed`).

## Send a test alert

Sign in as an administrator, open **Settings** > **Alerts** and select **Send a
test message**. It sends real messages to all destinations together, as they are
saved and not as in an open draft. The answer then stands at each destination.
From a shell, with the shipped `credentials` authentication:

```bash
curl -sS -c cookies.txt -X POST http://localhost/v1/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"username":"admin","password":"your_password_here"}'
curl -sS -b cookies.txt -X POST http://localhost/v1/config/alerting/test | jq
```

An admin API token works instead of the cookie; pipe
`printf 'header = "Authorization: Bearer %s"\n' "$PREFIXD_TOKEN"` to
`curl -K -` so the token stays off the command line. `prefixdctl` has no test
command.

```json
{
  "results": [
    {"index": 0, "destination": "slack", "status": "ok", "error": null},
    {"index": 1, "destination": "pagerduty", "status": "error", "error": "pagerduty returned HTTP 400 (response body omitted)"}
  ]
}
```

The test is sent as a `test` event titled **Test Alert** at `info` severity, for
`203.0.113.1`, `udp_flood`, `discard`, customer `test_customer` and POP `test`.
It reaches every configured destination, whatever its event filter or
`operations` setting, and
`results` lists one entry per destination: `index` is the destination's position
in the running configuration, counted from 0, which identifies its line in the
dashboard. The dashboard keys each result by `index`, not by the entry's position
in the `results` array. The request waits for every delivery,
including [retries](#current-limits), so a failing destination can hold it for
up to about 36 seconds (66 seconds for two-action PagerDuty/Opsgenie tests).

A test opens a real PagerDuty incident and a real Opsgenie alert, keyed by a
`prefixd-test-<UUID>` ID that is unique to the invocation and stable across its
retries. The PagerDuty incident pages the service's on-call responders before
prefixd resolves it moments later, so warn them before testing. prefixd
confirms creation and closure of the Opsgenie alert. Concurrent test
invocations cannot resolve one another. The result is an error if either the
create or the follow-up resolve fails. A failed or timed-out test can leave an
incident open; check the provider before retrying if cleanup could not be
confirmed.

## What alerts look like

Every alert has a title, a severity, a one-line message and the mitigation's
details.

| Event | Title | Severity | Message |
|-------|-------|----------|---------|
| `mitigation.created` | Mitigation Created | warning | `discard mitigation for 203.0.113.10 (udp_flood) in iad1` |
| `mitigation.withdrawn` | Mitigation Withdrawn | info | `Withdrawn discard for 203.0.113.10` |
| `mitigation.expired` | Mitigation Expired | info | `TTL expired for 203.0.113.10 (udp_flood)` |
| `event.outgoing_only` | Outgoing-only Report | warning | `Outgoing-only report from fastnetmon for 203.0.113.10: <reason>. Some detectors, such as FastNetMon Community, report this host once and stay silent until its ban ends, so a later incoming attack may go unreported.` |
| `event.not_owned` | Uncovered Address | warning | `No customer covers 203.0.113.10 in 203.0.113.0/24. Report from fastnetmon: 100000 pps, 1000000000 bps. Add the address to inventory or mute it at the detector if it is not yours. Further reports for this network from this source stay silent for one hour.` |
| `attack.unprotected` | Attack Without a Rule | warning | `1 open attack at iad1 without a complete set of rules, for customer <id>.` Then one line per attack and what to do |
| `attack.ending` | Mitigation Ending | warning | `Mitigation for 203.0.113.10 (udp_flood) at iad1: discard, automatic stop 2026-01-18 10:32:00 UTC.` Then any blocked reason and the action that works for the rule; see [rules close to automatic stop](#rules-close-to-automatic-stop). [Blackholes at transit providers](#blackholes-at-transit-providers) have their own text |
| `operations.degraded` | Operations Degraded | warning | `Operations degraded at iad1: pending withdrawals` |
| `operations.recovered` | Operations Recovered | info | `Operations recovered at iad1: pending withdrawals` |

| Destination | Format |
|-------------|--------|
| Slack | Header, message, then severity, event, victim IP, vector, customer and POP fields, a timestamp and the mitigation ID |
| Discord | Embed colored orange for warning and green for info, with victim IP, vector, action, customer and POP |
| Microsoft Teams | Adaptive Card with the title colored by severity, the message and a fact list that includes the mitigation ID |
| Telegram | HTML message with a colored circle for severity, the details and a UTC timestamp |
| PagerDuty | Event with summary `<title>: <message>`, severity and the details in `custom_details` |
| Opsgenie | Alert with priority P3 for warning and P5 for info, tags `prefixd` and the event, and the details |
| Generic | The JSON [shown above](#generic-webhook) |

Operational alerts carry the POP and incident ID instead of mitigation
details; Slack, Discord, Teams and Telegram show the incident ID, and PagerDuty
and Opsgenie add `incident_id`, `incident_kind`, `causes`, `opened_at` and
`resolved_at` to their details. Customer and POP appear only when the
mitigation has them.

Platforms limit text length. Long alert text is cut on a UTF-8 character
boundary to these documented limits: Opsgenie's message to 130 characters,
PagerDuty's summary to 1,024 characters, a Slack section text to 3,000
characters and each field to 2,000, a Discord embed to 4,096 characters and
each field value to 1,024 with 6,000 across the embed, and a Telegram message
to 4,096 characters. Opsgenie keeps the full message in its description.
PagerDuty adds the full message as `custom_details.report` when the summary is
shortened. Teams limits a message to 28 KB.

Outgoing-only alerts name the source, the address and both rate pairs from the
stored reason in the message and carry the address as `victim_ip`; they have no
mitigation ID and key PagerDuty and Opsgenie by the event ID. For FastNetMon,
incoming bits are an upper bound for a truncated Mbit/s value, so `999999 bps`
means under 1 Mbit/s; see the
[FastNetMon guide](detectors/fastnetmon.md#outgoing-reports).

A dry-run mitigation's alerts say so: the title starts with `Dry Run: `, the
message ends with `— dry run, not announced`, and the generic webhook JSON adds
`"dry_run": true`. Chat, incident and webhook payloads carry the same marker in
their details, and Opsgenie adds a `dry-run` tag, so an operator cannot mistake
a simulation for an announced rule. Alerts do not prove router enforcement.

### Who created or ended a mitigation

`source` stays `prefixd`. The optional `actor_type` and `actor_id` identify
the action in this alert. A withdrawal names whoever requested it, even if
the controller restarted before completing it. Look up the mitigation ID in
the audit log for the original creator.

| `actor_type` | `actor_id` |
|---|---|
| `operator` | Audit name for a manual action, such as `alice` or `token:noc`. |
| `detector` | Bound source from the audit entry's `details.source`, even when an administrator submitted the event. A held unban keeps that source when the hold ends. |
| `system` | `scheduler` for TTL expiry, `safelist-recheck` for a safelist match, `source-safety-recheck` for source protection, or `inventory-recheck` for lost destination ownership. |

For an older pending withdrawal without a saved detector source, the alert
uses the recorded audit actor. Test and operational alerts omit both fields.
Chat shows `By alice (operator)`, `By fastnetmon (detector)` or
`By scheduler (system)`. Slack includes the same information in the
screen-reader fallback. Opsgenie close notes end with `By alice (operator).`
The mitigation ID still pairs the incident with its resolution.

Generic webhooks, PagerDuty custom details and Opsgenie details keep names
searchable. For example, `jane.doe@example.org` stays `jane.doe@example.org`.
prefixd removes control characters and limits names to 1,024 UTF-8 bytes,
the maximum event source length. Treat names as untrusted text when forwarding
them to another service.

Chat formatting applies only to the displayed name. Slack uses plain text,
Teams escapes Markdown and Telegram uses HTML-escaped code. Discord and
Slack's fallback replace embedded backticks with `ˋ` inside code spans.
Discord shortens a long name with `…` if the label would exceed the
1,024-character field limit.

## Rules prefixd enforces

Startup, [reload](../reference/configuration.md#hot-reload) and the dashboard
editor apply the same checks, and refuse the whole configuration if any
destination fails:

- Slack, Discord and Teams `webhook_url`, PagerDuty `events_url` and generic
  `url` must be `https://` URLs of at most 1024 bytes. The host cannot be
  `localhost`, a name under `.localhost`, or a literal private, loopback,
  link-local, multicast, broadcast, unspecified or documentation address.
  Public hostnames and public IP literals are accepted.
- These are text checks only; prefixd does not resolve names to check them.
  Restrict the controller's egress if a destination name could resolve to an
  internal address; see
  [alert destination URLs](../reference/configuration.md#alert-destination-urls).
- Alert deliveries follow no redirects. A 3xx response fails the delivery at
  once and is not retried. The error says the destination answered with a
  redirect and that the final URL must be configured. Neither the configured
  URL nor the `Location` header appears in the error, test result or log,
  because both can hold secrets. Set each destination to its final URL.
- Each destination needs its secret, inline or through `*_env`, but not both.
  The generic `secret` is optional.
- A `*_env` variable must be set and nonempty in the controller's environment.
  Its value gets the URL checks above.
- Telegram needs `chat_id`, at most 64 bytes. Opsgenie `region` must be `us` or
  `eu`.
- No value may be written entirely as `${...}`.

Refusals name the file, the destination's position and type, and the key or
variable. They never include a secret or a URL.

Run `prefixd --check` before a restart to see every refusal without stopping
the controller; see
[configuration validation](../reference/configuration.md#validation).

### Unknown keys

A key prefixd does not recognize, such as `chanel:` for `channel:` or `event:`
for `events:`, is ignored, so the destination behaves as if the
key were absent. Startup and reload log a warning naming the file and the key
path, such as `destinations[0].chanel` in `alerting.yaml` or
`alerting.destinations[0].chanel` inline in `prefixd.yaml`, and `prefixd --check`
prints the same key. Correct the spelling and reload the configuration.
The warning never includes the value.

## Troubleshooting

### The controller exits at startup

The log names the file and the problem. For example, a variable missing from
the controller's environment:

```text
Error: failed to load /etc/prefixd/alerting.yaml: alerting: destination[0] (slack): webhook_url_env names environment variable 'SLACK_WEBHOOK_URL', which is not set or empty
```

A URL that fails the rules:

```text
Error: failed to load /etc/prefixd/alerting.yaml: alerting: destination[1] (discord): webhook_url must use https
```

`destination[N]` counts from 0 in file order. Startup prints every error, one
per line. For a missing variable, check
`.env`, the override file and `docker compose config`, or
`/etc/default/prefixd`, then restart. For a URL, fix the value at its source.

In Compose the controller restarts in a loop, so `docker compose exec` may not
reach it. Write the corrected file through a one-off container that mounts the
same volume, with the write steps from
[write alerting.yaml with Compose](#write-alertingyaml-with-compose):

```bash
docker compose run --rm --no-deps -T --entrypoint sh prefixd-rustbgpd -ec '
  umask 077
  temporary=$(mktemp /etc/prefixd/.alerting.XXXXXX)
  trap "rm -f \"$temporary\"" EXIT
  cat > "$temporary"
  mv "$temporary" /etc/prefixd/alerting.yaml
' < alerting.yaml
```

### Reload fails

`POST /v1/config/reload` returns `422` with
`reload failed: alerting.yaml is invalid; running configuration unchanged; see
controller log`. The controller logs the detail under `reload_config failed`,
in the same form as a startup refusal.
The running alert configuration stays as it was.

### The test alert returns an error

The HTTP `error` field has the form
`<type> returned HTTP <status> (response body omitted)`.

A redirect has the form
`<type> answered with a redirect (HTTP <status>); configure the final URL for this destination`.

Platform HTTP errors expose only the destination type and numeric status. Raw
response bodies are neither read nor included in test results or delivery logs,
so echoed credentials, control characters and large bodies cannot leak there.
A redirect error names neither the configured URL nor the `Location` header.
Opsgenie success/status JSON is bounded to 16 KiB and never echoed on failure.

| Error | Likely cause |
|-------|--------------|
| `3xx` redirect error | The destination answered with a redirect; set its final URL instead of the redirecting URL. Some receivers, such as a Google Apps Script web app, accept the POST and then answer 302 to a one-time URL. Do not configure that URL; put a relay that answers 2xx in front of it |
| `400` from Slack, Discord or Teams | The platform rejected the payload; check the provider configuration and logs |
| `401` or `403` | Wrong or revoked key or webhook, a Teams workflow that requires sign-in, or a turned-off Opsgenie integration |
| `404` | Deleted webhook, workflow or channel, or a mistyped URL |
| `429` | The platform is rate limiting; see below |
| `... request failed: ...` | prefixd could not connect; check DNS, egress firewall and proxies from the controller host |

A proxy in front of prefixd can give up first. Destinations are tested
concurrently, and each can take up to 36 seconds, or 66 for PagerDuty and
Opsgenie, while it retries. A full test therefore waits for the slowest
destination and can outlast a 60-second upstream read timeout, nginx's default,
and the client sees `504` while the controller is still sending. The shipped
nginx configuration allows longer. Raise the proxy's read timeout for `/v1/`,
or read each destination's outcome under `alert delivery failed` in the
controller log.

### Nothing arrives

- Run a test alert. It reaches every configured destination, so an empty
  `results` list means no destination is configured.
- Check the event filters for the event you expected. Withdrawal and expiry go
  only to destinations that list them, or to all when no filter applies.
- Search the controller log for `alert delivery failed`, which names the
  destination type and the error, and for
  `dropping alert delivery because destination queue is saturated`.
- Watch `prefixd_alerts_sent_total{destination,status}`, where `status` is
  `success` or `error`, and `prefixd_alerts_dropped_total{destination}`. The
  sent counter counts each final delivery outcome, not each attempt; the
  dropped counter counts deliveries refused because that destination's queue
  was full. Labels name only the platform type, never its URL, token or
  configured name.
- A Slack app webhook ignores `channel`; look in the channel it was created for.
- prefixd names each key it does not know in a startup or reload warning and
  ignores it, so a misspelled optional key, such as `event:` for `events:`,
  has no effect. Correct the spelling and reload the configuration; see
  [unknown keys](#unknown-keys).
- `mitigation.expired` needs the running controller. If prefixd was stopped when
  a TTL passed, the alert is sent when it returns and expires the mitigation.

### Rate limits

Platforms throttle webhooks. Teams Workflows limits follow the workflow's
Power Automate performance profile; see the
[Teams connector limits](https://learn.microsoft.com/en-us/connectors/teams/).
Slack, Discord and Telegram apply their own limits. An attack wave that creates many mitigations sends one alert per
mitigation to each destination. A throttled post counts as a failure and is
retried as described under [current limits](#current-limits). To cut volume, send only `mitigation.created` to
busy chat channels, or point busy events at a generic webhook that aggregates.

## Current limits

- **One way only.** Chat replies, reactions, and PagerDuty or Opsgenie
  acknowledgements do not change a mitigation.
- **No durable delivery.** A post that fails with a connection error, a 5xx or
  a 429 is retried twice, after 2 and then 4 more seconds, each HTTP call with
  a 10-second timeout; an Opsgenie test also retries a confirmation timeout.
  Any other 4xx, a 3xx redirect, and a secret whose environment variable is
  unset or empty, fails at once. Opsgenie bounds each action to 10 seconds, including the
  test's polling; a test has two actions. After that the delivery is dropped
  and logged. Each configured destination has its own in-flight limit of
  `max(1, 64 / configured destinations)` deliveries, keeping total in-flight
  deliveries at or below 64, or one per destination when more than 64 are
  configured. A full destination drops only that alert's delivery to it,
  counted by `prefixd_alerts_dropped_total{destination}` and logged; other
  destinations still receive the alert. Alerts waiting in memory are lost when
  the controller restarts. A durable outbox with retry and dead-letter
  visibility is planned.
- **Trigger and resolve ordering is best effort.** For PagerDuty and Opsgenie,
  a withdrawal, expiry or `operations.recovered` stops pending retries of that
  mitigation's or incident's trigger at the same destination, and the resolve
  waits for a trigger request already in flight before it is sent. Operational
  alerts are handed to alerting in commit order. Reloading or saving alerting
  settings preserves this order even if destinations move or filters change.
  A destination matches by provider, PagerDuty events URL or Opsgenie region,
  and inline key or environment variable name, so rotating an inline key or
  renaming its environment variable replaces the destination. Removing or
  replacing a destination stops pending trigger retries; it does not redirect
  them or close incidents at the old destination. A request already sent can
  still arrive after a timeout. Ordering is in memory and per process: it
  resets on controller restart and is not shared between controllers,
  including on failover to a standby. Chat and generic destinations do not
  order their messages.
- **No router evidence.** An alert reports the controller's decision, not that
  a router installed or enforced the rule.
