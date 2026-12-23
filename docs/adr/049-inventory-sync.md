# ADR 049: Import inventory from NetBox

**Proposed, 2026-12-23. Not implemented.**

## Decision

Start with `prefixdctl inventory import netbox` on the operator's timer.
Show a diff against the deployed inventory. On request, write a candidate
`inventory.yaml` in a staging directory outside the controller's config tree.
Keep deployment and `prefixdctl reload` separate. Do not schedule installation.

This replaces a second list of customer networks without giving the controller
an IPAM credential, a polling job or another way to change ownership. A poller
would also have to coordinate retries, leadership changes and local edits.
An admin PUT would help remote operators, but first needs a durable write
contract. Neither approach makes a paginated NetBox read a snapshot.

## Which records count

Target NetBox REST 4.7. Check `API-Version: 4.7` on every page and record the
server patch version from `/api/status/`. Reject version changes and unknown
schemas for required fields. Use the [REST contract](https://github.com/netbox-community/netbox/blob/v4.7.8/docs/integrations/rest-api.md)
and the 4.7.8 serializers for [tenants](https://github.com/netbox-community/netbox/blob/v4.7.8/netbox/tenancy/api/serializers_/tenants.py),
[prefixes and addresses](https://github.com/netbox-community/netbox/blob/v4.7.8/netbox/ipam/api/serializers_/ip.py)
and [services](https://github.com/netbox-community/netbox/blob/v4.7.8/netbox/ipam/api/serializers_/services.py).

Require the exact tag slug `prefixd-protect` on each participating object.
Check returned tags locally. No inheritance from a tenant, device or parent
prefix. Ignore custom fields, roles and other tags. Never infer a playbook tier.
Reject the entire import on a broken selected relationship.

* `/api/tenancy/tenants/`: one customer per tagged tenant with selected prefixes.
  Use `nb-<source>-t<id>` and copy `name` for display. Pin a unique source key
  to one NetBox installation. Preserve IDs on rename. Review a restore, ID
  reuse or change of installation as a new baseline, never match by name.
* `/api/ipam/prefixes/`: require active, canonical IPv4 or IPv6 CIDR, a selected
  tenant and `vrf: null`. There is no VRF in a prefixd lookup. Reject selected
  VRFs, missing tenants, duplicates and intersecting selected networks, even
  within one tenant. A selected child can stand alone. Selecting a parent
  covers every address beneath it, including untagged children. Inspect the
  full global prefix list and reject a parent with any child of unknown or
  different ownership. Untagging a child cannot carve a hole.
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

For source `lab`, tenant 1 (Example) owns two active global prefixes and
`192.0.2.53/24`. Service 1 (DNS) binds that address on `tcp/53` and `udp/53`.
All five records carry `prefixd-protect`. With no manual entries:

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

Use HTTPS with certificate and hostname checks, an optional private CA and
no redirects. GET only. Read a write-disabled v2 bearer token from a private
file or environment, never argv. Grant view access across the required tables.
Reject URL credentials. Keep headers, response bodies and tokens out of output,
errors, traces and audit records. Bound time, bytes, pages and rows.

Read each collection in ID order with a positive `limit` and `offset`.
Require a constant count, strictly increasing IDs, contiguous offsets and a
final null `next` at exactly that count. Validate origin, path and query before
requesting the next page. Reject a loop, premature empty page, malformed row,
failed request or missing reference. Cursor `start` has no count in 4.7.
Repeat the entire read and compare canonical inputs, including IDs, tags,
relationships, timestamps and fields used for validation. Abort on any change.

On 2026-12-23, NetBox 4.7.7 (API 4.7) returned the example above with a
write-disabled token. At `limit=1`, three prefix pages included an untagged
`198.51.100.0/24` that the reader excluded. Two scans agreed. Changing the
first `/24` to `/25` after page one left the count at three and the first
scan showing `/24`. The repeat saw `/25` and rejected the pair.

Two matching reads cannot prove completeness. Both can miss the same hidden
rows or span concurrent edits. Treat live REST output as preview only. To
produce a deployable file require an independent manifest from a consistent
source export: source key, generation and digest of the complete ordered input
projection under full visibility. Verify the generation before and after the
read and match the digest. The source must advance the generation on every
relevant commit. This is an exporter requirement, not a NetBox REST feature.
Without it, accept only a complete, immutable export from one database snapshot
with a separately supplied checksum and row counts for each table. Never
infer deletion from absence in a live scan, even below the reload threshold.

## From preview to deployment

Keep hand-written customers in a separate required base file. Start by copying
the whole deployed inventory there. Moving a customer to NetBox needs
explicit review of IDs and playbook references. Never claim entries by ID
prefix. Rebuild from the base and one complete export. Reject unknown keys,
ID collisions, overlapping ownership and asset conflicts across both inputs.
Refuse unexplained differences between the last approved build and deployment,
including hand edits to generated rows. Reject empty imports.

Sort generated rows by ID, networks and assets by address. Validate with the
controller's inventory parser. Show additions, removals, ownership transfers,
service bindings and port changes. Bind review to source generation, base,
deployed revision and candidate digest. On any mismatch start over. Write a
private temporary file, sync, rename in the staging directory and sync the
directory. Record actor, source, generation, digests, counts and outcome in
the deployment log. On failure leave the last good inventory alone, exit
nonzero and alert through the timer's failure hook.

Use one deployment writer per target. The default Compose setup reads a named
volume. Install by atomic rename inside that volume or a writable host directory
mounted read-only as a directory. The [single-file overlay](../tutorials/quickstart.md#host-managed-inventory)
can retain the old inode. Do not automate replacement there or edit in place.
Distribute one reviewed artifact to each intended controller and verify each
running inventory. A database fence does not distribute files to a standby.

For manual installation, exclude other writers and restarts, save the old
file, verify the controller sees the staged bytes and reload. On
[ADR 046](046-protection-loss.md) refusal, report impact and propagate exit
**12**. Never supply confirmation from a timer. Restore the old file before
allowing restart. Restore on any definitive rejection. Only an operator may
reinstall and resubmit the exact reviewed change with
the controller's digest. On timeout stop and reconcile disk and running state
before proceeding. Reload covers other files too. Startup only warns, so a
crash between rename and reload rules out unattended file deployment.

## Delivery and pass criteria

1. **Preview only.** Read tenants and prefixes. Compare only managed prefix
   ownership against a supplied baseline. Report missing or reassigned networks
   as unresolved, exit nonzero and never emit a smaller file. Leave services
   and manual rows out of this comparison. A rename keeps the ID.
   A changed page, hidden baseline row, selected VRF, foreign
   child, timeout or bad certificate fails without a usable replacement.
   Seed a token in an error response and require no disclosure.
2. **Staged inventory.** Add services, manual composition and verified exports.
   Reproduce the example byte-for-byte on repeat runs. Reject a stale manifest,
   duplicate asset or manual collision. Interrupt staging and prove the live
   file is unchanged. Exercise reload refusal, exit 12 and restart recovery.
   Document the same [YAML](../reference/configuration.md#inventoryyaml) for
   phpIPAM, Nautobot, CSV converters and scripts. No plugin interface.
3. **Remote apply only if operators need deployment without filesystem access.**
   Add `prefixdctl inventory apply -f` and admin `PUT /v1/config/inventory`
   together. Require writable durable storage, controller fencing, serialized
   revision checks against disk and memory, server validation and ADR 046
   before publication. Audit the actor and old/new revisions. Prove stale
   writes, standby, read-only storage and refused loss change nothing. Crash
   recovery must select the entire old or approved new revision, never a mix.
4. **Safelist separately.** Exemptions affect every POP sharing the database.
   Require distinct opt-in tags and explicit role mapping, durable source
   ownership and manual pins, including coincident entries. Preview first.
   Apply in one revision-checked transaction after review. Refuse an empty result
   or loss above a configured fraction of previously exempt addresses per
   family, comparing sets before additions, both per source and overall.
   Prove replacement space cannot mask shrinkage, pins survive source removal,
   failed reads change nothing and broad additions still require ADR 046.
