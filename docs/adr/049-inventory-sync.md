# ADR 049: Import inventory from NetBox

**Accepted for slice 1, 2026-12-23.** Later slices remain proposals.

## Decision

Run `prefixdctl inventory import netbox` outside the controller. Preview by default
against `inventory.yaml` or a positional path. `--output` writes additions and
changes, holding removals for review. The controller needs no NetBox credential,
poller or new write API.

## Which records count

Require `API-Version: 4.7` on each page, a stable patch version from `/api/status/`
and known field schemas. Use the [REST contract](https://github.com/netbox-community/netbox/blob/v4.7.8/docs/integrations/rest-api.md)
and the 4.7.8 serializers for [tenants](https://github.com/netbox-community/netbox/blob/v4.7.8/netbox/tenancy/api/serializers_/tenants.py),
[prefixes and addresses](https://github.com/netbox-community/netbox/blob/v4.7.8/netbox/ipam/api/serializers_/ip.py)
and [services](https://github.com/netbox-community/netbox/blob/v4.7.8/netbox/ipam/api/serializers_/services.py).

Check the exact tag slug `prefixd-protect` locally on each object. No inherited tags, custom fields,
roles or inferred tiers. Reject broken selected relationships.

* `/api/tenancy/tenants/`: one customer per tagged tenant with selected prefixes.
  Use `nb-<source>-t<id>` and `name` for display. Pin each source to one installation.
  Review restores, ID reuse or installation changes as a new baseline.
* `/api/ipam/prefixes/`: require active, canonical IPv4 or IPv6 CIDR, a selected
  tenant and `vrf: null`. There is no VRF in a prefixd lookup. Reject selected
  VRFs, missing tenants, duplicates and intersecting selected networks, even
  within one tenant. A selected child can stand alone. Selecting a parent
  covers every address beneath it, including untagged children. Inspect the
  global lists of child prefixes, addresses and ranges (`/api/ipam/ip-ranges/`),
  including untagged rows. Reject a different tenant. A null tenant on an
  untagged child, address (tagged or not) or range inherits the selected
  prefix's tenant within that prefix. Report counts by object type. Each
  selected prefix still needs an explicit tenant. A missing field is not
  null. Untagging a child cannot carve a hole.
* `/api/ipam/services/`: use `nb-<source>-s<id>` and `name`. Require explicit
  `ipaddresses`, never all addresses on the parent. Resolve each ID through
  `/api/ipam/ip-addresses/`. Require a tagged active global address inside a
  selected prefix of its own tenant. All bindings must agree on one tenant.
  Strip the mask for `assets[].ip`. Reject unbound tagged addresses and any
  repeated asset IP: the inventory index holds one service per address.
* Split 4.7 `port_mappings` into sorted unique TCP and UDP ports (1 through
  65535). Reject empty mappings and unsupported protocols. Legacy `protocol`
  and `ports` can both be null. [Allowed ports](../reference/configuration.md#allowed-ports)
  filter reported mitigation candidates. An absent protocol list imposes no
  restriction. Show that effect in the diff.

Source `lab`, tenant 1 (Example), two active global prefixes, `192.0.2.53/24`
and service 1 (DNS, TCP/UDP 53), all tagged, produce:

```yaml
customers:
  - customer_id: nb-lab-t1
    name: Example
    prefixes: [192.0.2.0/24, "2001:db8::/48"]
    services:
      - service_id: nb-lab-s1
        name: DNS
        assets:
          - ip: 192.0.2.53
        allowed_ports:
          tcp: [53]
          udp: [53]
```

## What a read proves

Use verified HTTPS GET only, no redirects or URL credentials. Grant full view access.
Read a write-disabled v2 bearer token from a private file or environment, never argv.
Never emit headers, response bodies or tokens. Bound time, bytes, pages and rows.

Read each collection in ID order from `offset=0` with a positive `limit`.
Require a constant count, strictly increasing IDs, contiguous offsets and a
final null `next` at exactly that count. Validate origin, path and query before
requesting the next page. Reject a loop, premature empty page, malformed row,
failed request or missing reference. Cursor `start` has no count in 4.7.
Repeat the entire read and compare canonical inputs, including IDs, tags,
relationships, timestamps and fields used for validation. Abort on any change.

On 2026-12-23, two NetBox 4.7.7 (API 4.7) scans with a write-disabled token
matched the example, excluding untagged `198.51.100.0/24`. At `limit=1`, changing
the `/24` to `/25` after page one left the count at three and the first scan
stale. The repeat saw `/25` and rejected the pair.

Both reads can miss rows. A wrong tag or hidden foreign child can make a foreign
prefix eligible for bans. ADR 046 cannot catch this. Check each tag, review the
first dry run and log each diff.

## Compare before replacing

Merge `--base manual.yaml` customers, refusing ID, prefix or asset collisions.
Reserve `nb-<source>-` for generated IDs so manual losses remain distinguishable.
Sort by ID and address. Validate both last output and candidate with the controller
parser. Only an operator may create a missing file with `--init` after preview.

Compare old and new address unions per customer and family. List old minus
new as CIDRs: replacing a `/24` with its lower `/25` loses the upper `/25`.
Also compare customer IDs, service IDs within customers and asset IPs within
services. Show renames and port changes. Count lost eligible ports as removals
(absent list means all ports). A new binding can restrict an address previously
covered only by an unrestricted prefix. Hold that loss too. Include manual rows
so dropping the base cannot erase them.

List missing generated entries under **no longer in NetBox** (possibly hidden).
Show manual losses separately. On any loss, print the full diff and its digest,
leave the whole file intact and exit **13**, even for a mixed batch. Only an
operator may rerun with `--accept-removals <digest>`. Bind the digest to the
source, previous file, base, candidate and ordered losses. Repeat both reads
and refuse a mismatch. Replace the entire file in one rename, so a transfer
never produces two claims. Never pass approval or initialization from a timer.

| Case | Result before approval |
|---|---|
| Token sees fewer rows | Hold missing entries (13). Broken references fail validation. |
| Page lost | Gap or count mismatch aborts. A consistent omission still cannot remove rows. |
| Tenant renamed | Same ID, update display name. |
| Hand-written customer moved to NetBox | New ID. Do it without live rules: see [ADR 046](046-protection-loss.md#amendment-2026-12-24-a-changed-customer-id). |
| `/24` split into two `/25`s for one tenant | Equal coverage, replace together without approval. |
| Prefix moves from A to B | Hold A's loss (13). Keep A alone until approval. |
| Untagged parent | Import only tagged children. Hold any uncovered part of a previous parent. |
| Last output deleted by hand | Stop. Restore from backup or review a fresh initialization. |

## Publish and reload

Use one writer per target. On a timer use `--additions-only`: hold losses as
above and skip batches with edits to existing rows. Log actor, source, diff
and outcome. Alert on failure or held changes. For a permitted change, save
the old file as `<file>.bak`, sync a temporary file beside the target, rename
it over the target and sync the directory. Preserve owner, group and permissions
on both files or stop before replacement. Initialize with mode 0644.
Use a writable view of the Compose volume
or a directory mounted read-only by the controller. A [single-file bind](../tutorials/quickstart.md#host-managed-inventory)
can retain the old inode. A database fence does not copy files to a standby.

`--additions-only` restricts changes, not credentials. Keep publication offline
unless `--reload` explicitly opts into controller checks and an Admin reload.
Before either reload workflow, require the running inventory to match the previous
file. After publication, request an unconfirmed reload and check the running
inventory against the candidate. The API cannot inspect a pending disk file.
Keep initialization offline. Exclude other edits and restarts:
reload covers other files and startup only warns. Restore on definitive rejection.
Propagate [ADR 046](046-protection-loss.md) refusal with impact and exit **12**.
Never confirm from a timer. After a crash or ambiguous reply reconcile disk and running state.

## Delivery and pass criteria

1. **Usable import.** Ship tenants, prefixes, services, assets, base, preview,
   held removals and atomic output together. Reproduce the example on repeat
   runs and exercise the table. Reject stale approval, selected VRFs, foreign
   addresses or ranges, duplicate assets, manual collisions, changed pages,
   timeouts and bad TLS without writing. Seed a token and prove no disclosure.
   Interrupt publication: only complete files survive. Prove additions reload,
   timers never confirm, and refusal restores the file and returns 12.
2. **Other sources.** Fill gaps in the [YAML reference](../reference/configuration.md#inventoryyaml)
   if a phpIPAM, Nautobot or CSV script cannot reproduce the example from it alone.
3. **Remote apply** if operators lack filesystem access. Pair admin
   `PUT /v1/config/inventory` with `prefixdctl inventory apply -f`. Require
   durable storage, validation, fencing, serialized disk and memory revision
   checks, audit and ADR 046. Stale, standby or refused writes change nothing.
4. **Safelist separately.** Exemptions span POPs. Require distinct tags, role
   mapping and reviewed, revision-checked transactions. Preserve manual pins
   even on shared entries. Reject empty results or excessive fractional loss
   per source and overall by family before counting additions. Keep ADR 046.
