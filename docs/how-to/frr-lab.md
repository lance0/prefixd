# Watch a FlowSpec rule at FRR

Add one FRR router to the local Compose stack and watch a manual FlowSpec rule
arrive in its BGP table and leave again. This uses a lab speaker configuration,
the `rustbgpd` or `gobgp` profile, and a single override file. Containerlab is
not needed.

FRR stores received FlowSpec routes in its BGP table. It does not program a
dataplane or filter traffic here, so the output is control-plane evidence only.
The overlay does not publish BGP ports on the host or edit your configuration
files; it is enabled only when you select `docker-compose.lab.yml`. Use it on a
fresh test stack only: it removes the speaker's published BGP port 179, so on a
stack with real routers it would drop their sessions. It needs Docker Compose
2.24.4 or later because it uses `!reset`.

## Start the stack with the overlay

From the repository root, start a fresh quickstart stack as usual, then select
the overlay for the commands in your shell. The following uses the `rustbgpd`
profile; for GoBGP, use `gobgp` in the profile and service names as noted below.

```bash
scripts/compose-bootstrap.sh env rustbgpd
export COMPOSE_FILE=docker-compose.yml:docker-compose.lab.yml
docker compose --profile rustbgpd up -d --pull always --no-build
docker compose --profile rustbgpd ps
scripts/compose-bootstrap.sh rustbgpd
```

The overlay adds `frr` at `192.0.2.1` on a private lab network and places the
selected speaker at `192.0.2.2`; it removes the speaker's host port 179. It
mounts `lab/compose/rustbgpd.toml` or `lab/compose/gobgp.conf`, which keep the
peer `192.0.2.1` (AS 65001) active, so no config file changes are needed. The
shipped speaker configs comment out that example neighbor. For GoBGP, use
`scripts/compose-bootstrap.sh env gobgp`
and `scripts/compose-bootstrap.sh gobgp`, and replace `--profile rustbgpd`
with `--profile gobgp` and `prefixd-rustbgpd` with `prefixd-gobgp` below,
including the teardown command.

Check that the session is established:

```bash
docker compose exec frr vtysh -c "show bgp neighbors 192.0.2.2" | grep "BGP state"
```

It prints `BGP state = Established`. The FlowSpec table starts empty:

```bash
docker compose exec frr vtysh -c "show bgp ipv4 flowspec"
```

```text
No BGP prefixes displayed, 0 exist
```

## Create a rule

Create a discard rule for the sample DNS address, reading the operator token
from the quickstart's `.prefixd/cli.token`:

```bash
MITIGATION_ID=$(
  docker compose exec -T -e PREFIXD_TOKEN_FILE=/dev/stdin prefixd-rustbgpd \
    prefixdctl mitigations create 203.0.113.10 --protocol udp --dst-ports 53 \
    --action discard --ttl-seconds 300 --reason "lab FlowSpec check" \
    < .prefixd/cli.token | jq -r .mitigation_id
)
echo "$MITIGATION_ID"
```

The command substitution stores the new mitigation ID for the withdrawal, and
`echo` prints it as a check that it is not empty. Read FRR's table again:

```bash
docker compose exec frr vtysh -c "show bgp ipv4 flowspec"
```

The table now contains the rule, for example:

```text
     Network          Next Hop            Metric LocPrf Weight Path
 *>   to 203.0.113.10/32 proto = 17  dstp = 53                                         0 65010 i

Displayed 1 routes and 1 total paths
```

`203.0.113.10/32` is the destination, `proto = 17` is UDP, and `dstp = 53` is
the destination port. This summary table does not show the action; the detail
view does:

```bash
docker compose exec frr vtysh -c "show bgp ipv4 flowspec detail json"
```

Its output includes `"ecomlist":"FS:rate 0.000000"` for this discard rule. If
the table stays empty, check `show bgp neighbors 192.0.2.2`: a peer AS mismatch
leaves the session out of `Established`.

## Withdraw the rule

```bash
docker compose exec -T -e PREFIXD_TOKEN_FILE=/dev/stdin prefixd-rustbgpd \
  prefixdctl mitigations withdraw "$MITIGATION_ID" --reason "lab check complete" \
  < .prefixd/cli.token
```

It prints `Withdrawn mitigation <id>`. FRR's table is empty again:

```bash
docker compose exec frr vtysh -c "show bgp ipv4 flowspec"
```

```text
No BGP prefixes displayed, 0 exist
```

## Tear down

The overlay is selected by `COMPOSE_FILE`, so tear down with the same variable
set:

```bash
docker compose --profile rustbgpd down --volumes
unset COMPOSE_FILE
```

`down --volumes` deletes the lab database and its volumes; remove `.prefixd`
before bootstrapping again. Use `down` without `--volumes` to keep the
database. If you added `COMPOSE_FILE` to `.env` instead of exporting it, remove
that line before using the normal stack again.
