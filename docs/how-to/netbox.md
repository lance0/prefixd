# Import inventory from NetBox

Only NetBox 4.7 is supported because the import reads service `port_mappings`.
Use HTTPS and a single writer for `inventory.yaml`.

## Mark the records

Create the tag slug `prefixd-protect`. Apply the tag directly to each tenant
and each active global prefix to protect. Pick disjoint networks. A selected
parent includes **every address** below it. Untagging a child does not carve
out an exception. Select individual children instead. Each tagged prefix needs
a tenant. Child prefixes, addresses (including tagged addresses) and ranges
with a null tenant inherit the parent tenant inside the selection. Check the
reported counts. A different tenant stops the import.

For service-level attribution, tag the service and each explicitly bound IP
address. Each address must be active, global, inside a selected prefix and
bound to one tagged service. Keep each service within one tenant. Set TCP or
UDP port mappings (1–65535). A missing protocol list allows every reported
port for that protocol. A new binding that restricts previously eligible
ports counts as a loss. See [allowed ports](../reference/configuration.md#allowed-ports).

## Prepare access

Create a **write-disabled v2 token** for an account with unrestricted view
rights on tenants, prefixes, IP addresses, IP ranges, services and related
tags. Store the full `nbt_<key>.<token>` on one line in a private file (0600).
Do not pass the token on the command line. Install the server CA in the trust
store. Set the installation origin and a permanent source label (lowercase
letters and digits only; no hyphens):

```sh
export NETBOX_URL=https://netbox.example.org
export NETBOX_SOURCE=lab
export NETBOX_TOKEN_FILE=/etc/prefixd/netbox.token
```

Customer and service IDs use the source label and NetBox numeric IDs, not
names. Treat a restored installation, reused IDs or a different source as a
new baseline. Keep the token separate from the controller credentials.

## Preview from the configuration directory

```sh
prefixdctl inventory import netbox
```

Check every addition against routing and tenant boundaries. Fix the reported
records in NetBox (up to 20 per collection, with a total) before publication.

### Moving from a hand-written file

The first preview lists hand-written customers as losses. Copy only customers
staying outside NetBox, including services and assets, into `manual.yaml` under
`customers:`. Pass `--base manual.yaml` on **every** run and preview again.
Reserve `nb-lab-` for generated IDs. Do not keep a second copy of a moved
prefix. Save the original separately: publication drops YAML comments.

Moving a customer to NetBox creates a new ID even for unchanged prefixes.
Review the old ID's removal (exit 13), and move a customer only when it has no
live rule: `prefixdctl mitigations list --customer OLD_ID --status active,escalated,withdrawing --all`.
No prompt warns about live rules. After the reload:

- Enforced rules for networks are withdrawn by the next full reconciliation
  pass, if the speaker's rules can be read. A running attack stays without a
  rule until its detector sends a new ban or a person creates a rule.
- Rules for single addresses stay until their current deadline, but are not
  renewed, and an operator extension is refused. A new ban still extends them
  within the usual limits if its TTL ends later than that deadline.

IP history shows current inventory alongside saved mitigations with the old ID.
Per-customer FlowSpec quotas count the IDs separately.

### Publish

Only after previewing a missing file, run `prefixdctl inventory import netbox --output --init`.

For an existing file, `--output` writes offline. `--output --reload` also
reloads playbooks, correlation and alerting. Exclude edits and restarts.

Use a writable directory for the importer and mount that directory read-only
in the controller. A [single-file bind](../tutorials/quickstart.md#host-managed-inventory)
can retain the old inode. Each replacement saves one `inventory.yaml.bak`.
Both files keep the previous owner, group and mode. `--init` uses 0644.
Distribute approved files separately to standby hosts.

## Timer

Log both streams, exclude overlapping runs and alert on nonzero exits.
Never schedule initialization, approval or confirmation.

Use an **Admin** credential via `PREFIXD_TOKEN_FILE` for the combined
`/v1/config/inventory` checks and reload. The Operator token in
`.prefixd/cli.token` can read inventory but gets 403 on reload.

```sh
prefixdctl inventory import netbox --output --additions-only --reload
```

Without an Admin credential, publish additions to disk only:
`prefixdctl inventory import netbox --output --additions-only`.
Schedule a separate Admin review and `prefixdctl reload`. A restart also
loads the file. Both timers hold edits and removals.

## Resolve a hold

- **13:** Nothing changed. Check view rights, tags and the manual base. A split
  with equal coverage is an edit, not a loss. Review edits without
  `--additions-only`. For intentional losses, repeat the reviewed command with
  `--output --accept-removals DIGEST` and `--reload` for a running controller.
  The digest covers the whole batch. A different digest needs a new review.
- **12:** The controller refused broad protection loss. The importer restored
  the old file. Review the impact. To proceed, publish the reviewed file again
  **without** `--reload`, then follow the [reload confirmation](../reference/cli.md#reload-configuration)
  procedure. An import approval never confirms a controller refusal.
- **Crash, timeout or ambiguous reply:** Stop the timer. Compare the file,
  backup and [running inventory](../reference/api.md#config-inventory) before
  restarting or retrying. A reload may have succeeded despite a lost reply.

## Limits

Two matching reads catch many edits during pagination, not a transaction.
Both reads can miss the same hidden record. A hidden foreign child or a wrong
parent tag can make another tenant's addresses eligible for mitigation. Neither
reload confirmation nor NetBox can prove address ownership or router enforcement.
