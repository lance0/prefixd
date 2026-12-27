# Run prefixd with rustbgpd

This walkthrough starts a local controller and dashboard with rustbgpd as the
speaker. Docker Engine and Docker Compose with profiles are required. The default
uses the controller and dashboard release pinned in `docker-compose.yml`; no Rust
or JavaScript toolchain is needed. For a production install,
[verify the signed release manifest](../how-to/upgrading.md#verify-a-signed-release)
and pin its image digests before starting. See
[image publication](../how-to/deployment.md#image-publication-and-selection)
for the architectures each release publishes. Run commands from the repository
root. To follow a released version, check out its tag after cloning
(`git fetch --tags && git checkout <tag>`); the stack then uses that tag's
configuration and image pins. On a clean machine, these steps took about two
minutes from the clone to a rule at the speaker
([dated run](../reference/qualification/cold-start-2026-12-23.md)).

## Start and log in

The stack publishes the dashboard and API on host port 80 and BGP on port 179.
If either port is in use on this host, change it before the `up` command; see
[host ports](#host-ports).

```bash
git clone https://github.com/lance0/prefixd.git
cd prefixd
scripts/compose-bootstrap.sh env rustbgpd
```

Start the stack:

```bash
docker compose --profile rustbgpd up -d --pull always --no-build
docker compose --profile rustbgpd ps
scripts/compose-bootstrap.sh rustbgpd
```

The script waits until the controller has started, which can take a few
seconds.

Then open the dashboard at <http://localhost> in a browser, for example with
`xdg-open http://localhost` on Linux or `open http://localhost` on macOS.

There is no default or shared credential; the bootstrap script creates each
one.

- **PostgreSQL.** First setup records `PREFIXD_POSTGRES_MAJOR=18` in `.env`.
  Existing installations without that line stay on 16. Follow the
  [migration guide](../how-to/upgrading.md#postgresql-16-to-18) to switch.
- **Database password.** Compose refuses to start without
  `POSTGRES_PASSWORD`. `scripts/compose-bootstrap.sh env rustbgpd` writes a
  random one into `.env`, mode 0600, before the first start. It keeps a
  password `.env` already sets, so a rerun on a running stack succeeds. If
  `.env` has no password, it refuses when a PostgreSQL volume already exists,
  because that database keeps the password it was created with. It also
  refuses while `POSTGRES_PASSWORD` is exported in your shell, which would
  override `.env` for every Compose command; keep it unset.
- **The speaker profile.** The same command records
  `COMPOSE_PROFILES=rustbgpd` in `.env`, so plain `docker compose` commands,
  such as `ps`, `logs` and `down`, act on the controller and speaker too. A
  rerun keeps the line. It refuses when `.env` already records another
  profile, or while `COMPOSE_PROFILES` is exported in your shell with another
  value, which would override `.env`. An explicit `--profile`, as in the
  commands here, replaces it for that one command.
- **The first Admin.** `scripts/compose-bootstrap.sh rustbgpd` runs
  `prefixdctl` inside `prefixd-rustbgpd`, which already has `DATABASE_URL`.
  It runs `prefixdctl operators create --username admin --role admin` at a
  hidden password prompt, unless an Admin already exists. Enter the password
  twice to confirm it, then sign in to the dashboard with that account. One
  local account with a password is all a single operator needs.
  [Directory sign-in (SSO)](../how-to/oidc.md) is optional. If the password is
  forgotten, follow [Forgotten password](../how-to/deployment.md#forgotten-password).
- **A detector token.** An ingest token bound to the `fastnetmon` source, in
  `.prefixd/fastnetmon.token`. It can post events as `fastnetmon` and nothing
  else.
- **A CLI token.** An operator token for `prefixdctl`, in `.prefixd/cli.token`.

The `.prefixd` directory is mode 0700 and each token file 0600, owned by you;
Git and Docker builds ignore it and `.env`. Each token's name is recorded next
to it, in `cli.token.name` and `fastnetmon.token.name`. The script never prints
a token or puts one on a command line, and one run at a time holds a lock in
`.prefixd`. Rerunning it keeps existing token files and resets their mode to
0600. It checks each file with `prefixdctl tokens verify`, which reads the
secret on stdin, and stops with an error if the token no longer exists, is
revoked or expired, or does not match the file's recorded name, scope and
source.
`docker compose down -v` deletes the tokens with the database, so delete
`.prefixd` too before bootstrapping again. To replace one token, delete its two
files, rerun, and revoke the old token with `prefixdctl tokens revoke`. To mint
tokens by hand instead, see [create API tokens](../how-to/deployment.md#create-api-tokens).

Run the CLI in the controller with the operator token, read on stdin:

```bash
docker compose exec -T -e PREFIXD_TOKEN_FILE=/dev/stdin prefixd-rustbgpd prefixdctl status < .prefixd/cli.token
```

Compose sets `PREFIXD_API=http://127.0.0.1:8080` in the controller, so
`prefixdctl` there reaches the controller's own listener.
`PREFIXD_TOKEN_FILE=/dev/stdin` reads the token from the redirected file, so it
never enters the container's environment, a command line or the Docker API.
`status` shows the running mode, `enforced` or `dry-run`. Without a token,
`prefixdctl` exits 4 with `401 Unauthorized` and a hint to set
`PREFIXD_TOKEN` or `PREFIXD_TOKEN_FILE`. A missing or wrong client token never stops or restarts the
controller, and it never affects the rules the controller holds.

The shipped main config enables credentials, enforced operation and
[leased FlowSpec](../reference/configuration.md#leased-flowspec). What a stopped
controller leaves at the speaker, including the different behavior of leased
FlowSpec and unleased blackholes, is in
[controller stop and failure behavior](../reference/speaker-backends.md#controller-stop-and-failure-behavior).
The sample inventory/playbooks are examples: adapt them to
your network before sending real attack events. A healthy local API or speaker
is not proof of a BGP session or router enforcement.

## Rehearse one detector event in dry-run

Send one event as the detector would, then withdraw it, without announcing
anything.

**Rehearse only on a fresh stack that has never announced a rule.** Switching
a live enforced stack to dry-run is not a safe pause:

- **rustbgpd.** Dry-run never renews the injection lease, so every leased rule
  the enforced run announced lapses within one lease, 60 seconds by default.
- **GoBGP.** The rules stay announced, and dry-run cannot withdraw them.

To rehearse against a stack that already enforces, follow
[dry-run rollout](../cookbook/dry-run-rollout.md) and the
[upgrade guide](../how-to/upgrading.md#pending-withdrawals-and-rollback) first.

Set `mode: dry-run` on line 2 of `configs/prefixd.yaml`, then recreate the
controller so it reads the edited file, wait up to two minutes for it to answer
`/v1/health`, and confirm the mode before sending anything. The recreate
command pauses for about 5 seconds while the controller runs its configured
shutdown drain; the wait starts after it returns.

```bash
docker compose --profile rustbgpd up -d --no-build --force-recreate --no-deps prefixd-rustbgpd
for i in $(seq 60); do curl -fs http://localhost/v1/health && break; sleep 2; done
docker compose exec -T -e PREFIXD_TOKEN_FILE=/dev/stdin prefixd-rustbgpd prefixdctl status < .prefixd/cli.token
```

The wait prints nothing while nginx answers `502` for the controller being
recreated, then the health response. The output must include `Mode: dry-run`.
If it still says `enforced`, stop: the controller did not read the edited
file.

Post a ban with the detector's ingest token. curl reads the header from a
config on stdin (`-K -`), so the token stays off the command line:

```bash
printf 'header = "Authorization: Bearer %s"\n' "$(cat .prefixd/fastnetmon.token)" |
  curl -sS -K - -X POST http://localhost/v1/events \
    -H 'Content-Type: application/json' \
    -d '{"timestamp":"'"$(date -u +%Y-%m-%dT%H:%M:%SZ)"'","source":"fastnetmon",
         "victim_ip":"203.0.113.10","vector":"udp_flood","bps":5000000000,"confidence":0.9}'
```

`confidence: 0.9` is sent so one `fastnetmon` event meets the shipped
`min_sources: 1` and `confidence_threshold: 0.5`; omitted or null confidence
counts as 0.0 and records the event as `awaiting_corroboration` with a `reason`
instead of creating a mitigation.

A response with `"status":"accepted"` and a `mitigation_id` means inventory,
policy and guardrails created a mitigation: the sample inventory owns
`203.0.113.10`, and the sample `udp_flood` playbook polices it.
`awaiting_corroboration` means the signal group is below its effective
thresholds and its `reason` names the failed comparisons;
`accepted_no_mitigation` means the address is not in the loaded inventory;
`accepted_no_playbook` means no playbook matched the vector. List it, and
confirm that the speaker holds no rule:

```bash
docker compose exec -T -e PREFIXD_TOKEN_FILE=/dev/stdin prefixd-rustbgpd prefixdctl mitigations list < .prefixd/cli.token
docker compose exec -T -e PREFIXD_TOKEN_FILE=/dev/stdin prefixd-rustbgpd prefixdctl speaker list-routes < .prefixd/cli.token
```

Withdraw it as the detector would, with an unban that names the victim:

```bash
printf 'header = "Authorization: Bearer %s"\n' "$(cat .prefixd/fastnetmon.token)" |
  curl -sS -K - -X POST http://localhost/v1/events \
    -H 'Content-Type: application/json' \
    -d '{"timestamp":"'"$(date -u +%Y-%m-%dT%H:%M:%SZ)"'","source":"fastnetmon",
         "victim_ip":"203.0.113.10","vector":"unknown","action":"unban"}'
docker compose exec -T -e PREFIXD_TOKEN_FILE=/dev/stdin prefixd-rustbgpd prefixdctl mitigations list < .prefixd/cli.token
```

The unban answers `"status":"withdrawn"` with the mitigation's ID, and the list
shows it as `withdrawn`. An operator withdraws with
`prefixdctl mitigations withdraw <id> --reason <text>` instead.

Return to enforced operation: restore `mode: enforced` (for example with
`git checkout configs/prefixd.yaml`), recreate the controller and wait for
health with the same commands, and check that `status` shows `Mode: enforced`. Enforced startup
refuses to run while a rehearsal mitigation is still live: the controller
exits, and Compose restarts it until that mitigation's TTL (120 seconds for the
sample playbook) has passed. Withdraw it first, or stop the controller and run
`prefixd --retire-dry-run-intent` once, as
[switch to enforced](../cookbook/dry-run-rollout.md#5-switch-to-enforced)
describes.

## Build from source

For local development, build the same controller and dashboard images with local
tags. This compiles Rust and the frontend and can take longer than the prebuilt
quickstart:

```bash
export PREFIXD_IMAGE=prefixd:local
export PREFIXD_DASHBOARD_IMAGE=prefixd-dashboard:local
docker compose --profile rustbgpd build
docker compose --profile rustbgpd up -d --pull missing --no-build
```

The controller Dockerfile pins Rust 1.99.1 on Debian trixie by image digest.
This records the container build toolchain. Native builds require Rust 1.94 or
later; see [contributing](../../CONTRIBUTING.md) for the locked compiler checks.
Cargo builds use three jobs by default.

The image overrides apply equally to the initializer and either controller
profile. Use the same values for later Compose commands. To return to published
images, unset both variables and repeat the prebuilt startup command.

Compose defaults both application images to the release tag in
`docker-compose.yml`, which `scripts/release-prepare.sh` bumps with the version.
`PREFIXD_IMAGE` and `PREFIXD_DASHBOARD_IMAGE` override them; use matching
references. The `main` and `latest` tags follow the main development branch and
move; they are development channels, not stable aliases. For a controlled
deployment, override both with the published commit tags or release references
you have qualified; see
[image publication](../how-to/deployment.md#image-publication-and-selection).

## Configure the edge

[rustbgpd](https://github.com/lance0/rustbgpd) is the preferred speaker: a Rust
BGP daemon that prefixd drives over its gRPC API. Its
[documentation](https://github.com/lance0/rustbgpd/blob/main/docs/README.md)
covers peer and policy settings beyond this example.

`configs/rustbgpd.toml` adapts the released rustbgpd DDoS example: both IPv4 and
IPv6 FlowSpec, explicit reject-import/permit-export policy, and no unicast/RTBH
family. It has no active neighbor; uncomment its example `[[neighbors]]` block
and replace the documentation address `192.0.2.1` and AS numbers with your edge
router. Configure that router to accept the selected FlowSpec families and
appropriate import policy. Check the config before restarting the speaker:

```bash
docker compose run --rm --no-deps rustbgpd rustbgpd --check --strict /etc/rustbgpd/config.toml
docker compose --profile rustbgpd restart rustbgpd
```

The local RPC socket is private to rustbgpd, the controller and the initializer.
Both long-running processes use UID/GID 999; the directory is 0700 and socket
0600. No bearer token or management TCP listener is needed for this owner-only
path. Remote deployments use [verified mTLS](../reference/speaker-backends.md#remote-mtls).

## Configuration and persistence

By default, the initializer seeds **missing** inventory, playbook and correlation
YAML files from the image into the `prefixd-config` named volume. It preserves
existing edits on subsequent starts. The directory stays writable for
administrator saves, backups and atomic renames. Dashboard playbook, correlation
and alerting editors write there. Editing `configs/inventory.yaml` in the checkout
does not change this volume, even after a container or host restart.

The profile overlays only its main configuration read-only:
`configs/prefixd.yaml` for rustbgpd, `configs/prefixd-gobgp.yaml` for GoBGP.
These select the same POP but different immutable speaker targets. Restart the
controller after main-config changes. Choose one inventory workflow below.

### Host-managed inventory

To use `configs/inventory.yaml` directly, enable the supplied
[`docker-compose.inventory.yml`](../../docker-compose.inventory.yml) overlay.
It mounts only inventory read-only, for either speaker profile. Playbooks,
correlation and alerting keep their writable volume storage. The dashboard can
display inventory but does not edit it.

For an existing deployment, preserve its active inventory before switching if
you want to keep it; the overlay will hide the volume's copy. Back up the host
file, then export the running inventory **before enabling the overlay**:

```bash
cp configs/inventory.yaml configs/inventory.yaml.bak
docker compose exec -T prefixd-rustbgpd cat /etc/prefixd/inventory.yaml > configs/inventory.yaml
```

Edit `configs/inventory.yaml` for your network. The file must already exist and
be readable by UID/GID 999 inside the container. A missing source fails mounting
instead of being created as a directory. Add the following setting to your
existing `.env` file (create it if absent), so later Compose commands keep using
the same overlay:

```dotenv
COMPOSE_FILE=docker-compose.yml:docker-compose.inventory.yml
```

Validate the merged Compose configuration, then create or recreate the
controller to apply the mount:

```bash
docker compose --profile rustbgpd config --quiet
docker compose --profile rustbgpd up -d --no-build --force-recreate prefixd-rustbgpd
docker compose exec -T prefixd-rustbgpd cat /etc/prefixd/inventory.yaml
```

For GoBGP, replace `rustbgpd` with `gobgp` in these commands. Use the profile
already selected for the deployment. Confirm your customers and prefixes appear
under **Inventory → Customer inventory**. Inventory records ownership and service
context; loading prefixes does not start traffic monitoring or create mitigations.

After later edits, use **Playbooks → Reload** and confirm success. Editors that save
by replacing the file can leave a single-file bind mount pointing at the old
copy. If the container's `cat` output differs from the host file, repeat the
`up --force-recreate` command above, then verify the loaded customer inventory.
Reload does not rebind a replaced host file.

Removing the `COMPOSE_FILE` setting and recreating the controller returns to the
preserved volume inventory, which may be older. To carry host edits back, first
copy `configs/inventory.yaml` to `inventory.local.yaml`. After switching back,
skip the initial export in the volume workflow below, stream that saved file
into the volume and reload.

### Volume-managed inventory

Without the overlay, inspect or edit the persisted inventory as follows. For
GoBGP, replace `prefixd-rustbgpd` with `prefixd-gobgp`.

```bash
docker compose exec -T prefixd-rustbgpd cat /etc/prefixd/inventory.yaml > inventory.local.yaml
# Edit inventory.local.yaml, then stream it back as the controller's UID 999.
docker compose exec -T prefixd-rustbgpd sh -ec '
  umask 077
  temporary=$(mktemp /etc/prefixd/.inventory.XXXXXX)
  trap "rm -f \"$temporary\"" EXIT
  cat > "$temporary"
  cp /etc/prefixd/inventory.yaml /etc/prefixd/inventory.yaml.bak
  mv "$temporary" /etc/prefixd/inventory.yaml
' < inventory.local.yaml
```

After the write, sign in to the dashboard as an administrator, open
**Playbooks** and select **Reload**. Confirm that the reload succeeds before relying on the new
inventory. This request uses your authenticated browser session.

## Choose GoBGP instead

For a **fresh** deployment:

```bash
scripts/compose-bootstrap.sh env gobgp
docker compose --profile gobgp up -d --pull always --no-build
scripts/compose-bootstrap.sh gobgp
docker compose exec -T -e PREFIXD_TOKEN_FILE=/dev/stdin prefixd-gobgp prefixdctl status < .prefixd/cli.token
```

The rehearsal works the same way, on a fresh stack only: edit
`configs/prefixd-gobgp.yaml`, recreate `prefixd-gobgp`, and run the CLI there.
Use `--profile gobgp` and `prefixd-gobgp` wherever the rustbgpd commands above
name `--profile rustbgpd` and `prefixd-rustbgpd`.

GoBGP and the controller share the network of the small `gobgp-net` container;
management listens only on `127.0.0.1:50051` there. After a change to
`configs/gobgp.conf`, run `docker compose restart gobgp`; the controller keeps
running and announces its rules again.
Do not select both profiles. Profile selection does not transfer an existing
database's speaker ownership binding, and the bootstrap refuses to change the
profile `.env` records.

## Stop and start the stack

`docker compose down` stops and removes every container of the deployment: the
controller, the speaker, `init` and, on GoBGP, `gobgp-net` too, because `.env`
records the profile. It keeps the named volumes, so `docker compose up -d --no-build` brings back the
same mitigations, operators, tokens and audit history. `down -v` also deletes
those volumes: configuration, state and history. Do not use it as an upgrade or
speaker-switch procedure. Check that nothing of the deployment is left running:

```bash
docker compose down
docker compose ps --all
```

`ps --all` must list no container. A `down` stops the speaker, which forgets
its rules, so routers lose them until the controller's first pass after `up`
announces every active mitigation again; nothing is announced in between.
TTLs keep running: a mitigation that expired while the stack was down is
withdrawn, not announced. The first pass logs each re-announced FlowSpec rule:

- **rustbgpd:** `repairing local announcement` with `reason` `missing`, once
  per rule. A restart of only the controller logs `re-adding leased FlowSpec
  rule` with `reason` `lease re-add` instead, for each rule rustbgpd still
  holds. What a controller stop leaves at the speaker is in
  [controller stop and failure behavior](../reference/speaker-backends.md#controller-stop-and-failure-behavior).
- **GoBGP:** `repairing local announcement` with `reason` `missing`, once per
  rule. That is expected after a speaker restart.

To replace only the controller and keep the speaker's sessions and rules, see
[controller restart](../how-to/upgrading.md#controller-restart). To undo rules,
pause automation or remove prefixd completely, see
[The way back](../how-to/way-back.md).

## Verify and troubleshoot

```bash
docker compose logs prefixd-rustbgpd rustbgpd
docker compose exec rustbgpd rbgp --addr unix:///run/rustbgpd/grpc.sock health
docker compose exec rustbgpd rbgp --addr unix:///run/rustbgpd/grpc.sock neighbor
```

For GoBGP:

```bash
docker compose logs prefixd-gobgp gobgp
docker compose exec gobgp gobgp neighbor
docker compose exec gobgp gobgp global rib -a ipv4-flowspec
```

nginx serves HTTP/WebSocket on port 80. BGP port 179 is published by `rustbgpd`,
or by `gobgp-net` for GoBGP; Prometheus publishes 9091 and Grafana 3001 on host loopback only. PostgreSQL,
controller HTTP and speaker management are not published separately. Public
application proxies block metrics. Use HTTPS at the public ingress for a
remote deployment. The running controller enforces TTLs. For what a controller
stop, crash loop, PostgreSQL outage or speaker restart leaves at the speaker,
see [controller stop and failure behavior](../reference/speaker-backends.md#controller-stop-and-failure-behavior).

### Host ports

`docker-compose.yml` fixes the host ports, and no setting changes them. If one
is already in use, change it in a Compose override file after
`scripts/compose-bootstrap.sh env <profile>` and before you start the stack.
Compose reads `docker-compose.override.yml` from the repository root after
`docker-compose.yml`, and `!override` replaces a service's port list
instead of adding to it. For example, to serve the dashboard and API on port
8080 and, for a local trial with no router, not publish BGP port 179:

```yaml
# docker-compose.override.yml
services:
  nginx:
    ports: !override
      - "8080:80"
  rustbgpd:
    ports: !reset []
  gobgp-net:
    ports: !reset []
```

The `!override` and `!reset` tags need Docker Compose 2.24.4 or later; check
with `docker compose version`. On older Compose, upgrade it, or instead change
the ports in a copy of `docker-compose.yml`, list that copy in place of
`docker-compose.yml` in `COMPOSE_FILE` in `.env`, and make the copy again
after each checkout update.

Prometheus and Grafana take the same form, with their container ports 9090
and 3000; keep the `127.0.0.1:` prefix so they stay on loopback, for example
`"127.0.0.1:9092:9090"`. A router peers with the speaker on port 179, so
before you peer with one, restore that mapping or use the
[router overlay](#peer-with-a-router). Check the merged configuration; it
needs the password that `scripts/compose-bootstrap.sh env <profile>`
writes, and without it fails with `required variable POSTGRES_PASSWORD is missing`:

```bash
docker compose --profile rustbgpd config nginx rustbgpd | grep -E '^  (nginx|rustbgpd):|published'
```

For GoBGP:

```bash
docker compose --profile gobgp config nginx gobgp-net | grep -E '^  (nginx|gobgp-net):|published'
```

It must print `published: "8080"` under `nginx` and no port under the speaker,
`rustbgpd` or `gobgp-net`.
Then use your port wherever this guide uses `http://localhost`, such as
`http://localhost:8080`.

If `.env` sets `COMPOSE_FILE`, as the
[host-managed inventory](#host-managed-inventory) overlay does, Compose reads
only the files it lists: add `docker-compose.override.yml` to the end of that
list.

### Peer with a router

Uncomment the example `[[neighbors]]` block in `configs/rustbgpd.toml`, or in
`configs/gobgp.conf` for GoBGP, and put in your router's address and AS. On the
router, limit what it accepts from prefixd first: see
[router configuration](../how-to/deployment.md#router-configuration).

How the speaker container reaches the network depends on where the router is:

| Router | Use |
| --- | --- |
| eBGP, on the host's own subnet | [`docker-compose.router.yml`](../../docker-compose.router.yml), below |
| eBGP, one or more hops away | the published port, with eBGP multihop on the router |
| iBGP, at any distance | the published port |
| Any router with an IPv6 BGP session | `docker-compose.router.yml`; the published port carries IPv4 sessions only |

A router sends eBGP packets with TTL 1 unless you configure multihop, and
Docker's published port is one hop more than that. The router sees the speaker
answer, but the host drops the router's own packets, so the session never
reaches `Established`. The overlay puts rustbgpd on the host's network instead.

Add the file to `COMPOSE_FILE` in `.env`; if that line already exists, append
`:docker-compose.router.yml` to it:

```dotenv
COMPOSE_FILE=docker-compose.yml:docker-compose.router.yml
```

With or without the overlay, recreate the speaker now; it does not notice a
changed file by itself. Then look at the session:

```bash
docker compose up -d --no-build --force-recreate rustbgpd
docker compose exec rustbgpd rbgp --addr unix:///run/rustbgpd/grpc.sock neighbor
```

For GoBGP, the first command is
`docker compose --profile gobgp up -d --no-build --force-recreate gobgp`.

On the router, the neighbor address is the host's own address on that subnet.
Recreating the speaker ends its BGP sessions and withdraws its rules; prefixd
announces active mitigations again.

With the overlay:

- rustbgpd listens on port 179 on every address of the host. Docker no longer
  manages access to that port, so allow it in the host's firewall, from your
  routers only. Nothing else on the host may use port 179.
- Its metrics listener is on the host's `127.0.0.1:9179`. Management stays on
  the private Unix socket.
- The container starts as root, keeps only the capability to bind port 179,
  and runs rustbgpd as UID 999.

The overlay needs Docker Compose 2.24.4 or later and covers the rustbgpd
profile. For GoBGP, see
[GoBGP next to the router](../how-to/deployment.md#gobgp-next-to-the-router).

Adding `docker-compose.router.yml` to `COMPOSE_FILE` causes
`prefixdctl update verify` to report `drift: unsupported Compose layout or override`;
verify signed releases with
[`scripts/release-manifest.py verify-release`](../how-to/upgrading.md#verify-a-signed-release)
instead.

To watch a FlowSpec rule arrive at a receiving FRR router without containerlab
or a separate router, use the [FRR lab overlay](../how-to/frr-lab.md).

## Next steps

Adapt the sample policy to your network, then connect a signal source:

1. **Map your address space.** Choose host-managed or volume-managed inventory in
   [configuration and persistence](#configuration-and-persistence). Each
   customer lists its prefixes, and each service lists its assets and allowed
   ports. See the [inventory reference](../reference/configuration.md#inventoryyaml).
2. **Review playbooks.** As an administrator, open **Playbooks**.
   Each playbook matches a vector, and the controller applies its first step's
   action and TTL. See [step selection](../reference/configuration.md#step-selection).
3. **Rehearse.** Run a [manual mitigation and withdrawal](../cookbook/manual-mitigation.md),
   or switch to [dry-run](../cookbook/dry-run-rollout.md) before you connect a
   detector. Never switch a stack that has announced rules to dry-run: on
   rustbgpd its leased rules lapse within a minute, and on GoBGP they stay
   and dry-run cannot withdraw them.
4. **Connect a detector.** Use the [FastNetMon](../how-to/detectors/fastnetmon.md)
   notify script, [Alertmanager](../how-to/deployment.md#alertmanager-setup), or a
   [generic webhook adapter](../how-to/detectors/generic-webhook.md). The
   bootstrap's `.prefixd/fastnetmon.token` is ready for FastNetMon; mint one
   ingest token per other detector source, as in
   [create API tokens](../how-to/deployment.md#create-api-tokens). On this
   stack a detector reaches prefixd through nginx at `http://<host>` on port
   80; the controller's port 8080 is not published.
5. **Peer with your routers.** Uncomment the example neighbor in
   `configs/rustbgpd.toml` (or `configs/gobgp.conf`), replace its address and AS,
   and configure FlowSpec import on the router. An eBGP router on the host's own
   subnet also needs the [router overlay](#peer-with-a-router). See
   [router configuration](../how-to/deployment.md#router-configuration)
   and the [speaker semantics and qualification limits](../reference/speaker-backends.md).
