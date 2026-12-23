# Import inventory from NetBox

`prefixdctl` reads NetBox 4.7 over HTTPS. The controller reads only
`inventory.yaml`. Run the import where a single writer can replace the file.

## Mark the records

Create the tag slug `prefixd-protect`. Apply the tag directly to each tenant
and each active global prefix to protect. Pick disjoint networks. A selected
parent includes **every address** below it. Untagging a child does not carve
out an exception. Select individual children instead. Check untagged children,
addresses and ranges under each selection for the same tenant.

For service-level attribution, tag the service and each explicitly bound IP
address. Each address must be active, global, inside a selected prefix and
bound to one tagged service. Keep each service within one tenant. Set TCP or
UDP port mappings (1–65535). A missing protocol list allows every reported
port for that protocol. See [allowed ports](../reference/configuration.md#allowed-ports).

## Prepare access

Create a **write-disabled v2 token** for an account with unrestricted view
rights on tenants, prefixes, IP addresses, IP ranges, services and related
tags. Store the full `nbt_<key>.<token>` on one line in a private file (0600).
Do not pass the token on the command line. Install the server CA in the trust
store. Set the installation origin and a permanent source label:

```sh
export NETBOX_URL=https://netbox.example.org
export NETBOX_SOURCE=lab
export NETBOX_TOKEN_FILE=/etc/prefixd/netbox.token
```

Customer and service IDs use the source label and NetBox numeric IDs, not
names. Treat a restored installation, reused IDs or a different source as a
new baseline. Keep the token separate from the controller credentials.

## Preview and publish

From the configuration directory:

```sh
prefixdctl inventory import netbox
```

Check every addition against the actual routing and tenant boundaries. Keep
manual customers in a separate `manual.yaml` and pass `--base manual.yaml` on
**every** invocation. Reserve `nb-lab-` for generated IDs. Resolve overlapping
prefixes, duplicate IDs and asset collisions before publication.

For a new installation without an inventory file, review the preview first:

```sh
prefixdctl inventory import netbox --output --init
```

For an existing file, omit `--init`. `--output` alone writes offline. For a
running controller, configure [CLI authentication](../reference/cli.md) with
reload rights and use `--output --reload` instead. Reload also reads playbooks,
correlation and alerting. Exclude other edits and restarts during the import.

Use a writable directory for the importer and mount that directory read-only
in the controller. A [single-file bind](../tutorials/quickstart.md#host-managed-inventory)
can retain the old inode. Run as the controller's file user: new files and
backups are private. Retain and rotate the backups named on stderr. Distribute
approved files separately to standby hosts.

## Timer

Run from the same directory with the same environment, including the controller
credentials. Log stdout and stderr, prevent overlapping runs and alert on every
nonzero exit. Never schedule initialization, removal approval or confirmation.

```sh
prefixdctl inventory import netbox --output --additions-only
```

The timer compares running inventory with disk, publishes additions, requests
an unconfirmed reload and checks the result. An unchanged file needs no reload.
If the file disappears, restore a known backup. Never initialize from a timer.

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
