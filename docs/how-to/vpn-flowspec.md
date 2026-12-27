# Originate VPN FlowSpec

VPN FlowSpec selects an RD and scope route targets for a mitigation. The receiving
PE imports those RTs into its VRF; prefixd and rustbgpd do not create VRFs.
rustbgpd 0.88.0 supports both VPN families. Only configured or retained scopes
enable VPN inventory reads: 13 for `ipv4` and 14 for `ipv6`. GoBGP refuses
VPN requests before an RPC.

The Compose stack ships rustbgpd 0.90.3, and the rustbgpd neighbor must also
list `l3vpn_ipv4_flowspec` and/or `l3vpn_ipv6_flowspec`; the commented example
neighbor in `configs/rustbgpd.toml` only enables the global families. A v0.24.0
controller has no VPN code and silently ignores `bgp.vpn_scopes`, so verify the
controller image digest and that the running settings expose the scope before
debugging the router.

Uncomment the example `[[neighbors]]` entry or write your own, and set
`graceful_restart = false` as in the example. rustbgpd defaults to `true`. With
Graceful Restart, the router may keep stale rules after the speaker stops. This
is separate from lease expiry on a running speaker. Check the router's stale
route policy too.

The current implementation covers discard, police, manual destination DSCP
marking and guarded target-IP or VRF route-target scrubber diversion.
[The scrubber procedure](scrubber-diversion.md) distinguishes scope RTs from
its configured redirect action RT and describes readiness requirements.
IPv6 prefixes use offset zero. Nonzero IPv6 prefix offsets are outside the
CIDR model and fail the pinned GoBGP 4.11.0 interoperability check.

## Configure scope

Merge this section into `prefixd.yaml`, preserving the existing transport and
credentials. `configs/vpn-scopes.yaml.example` contains the same BGP example.

```yaml
bgp:
  backend: rustbgpd
  local_asn: 64500
  router_id: 192.0.2.1
  rustbgpd:
    endpoint: "unix:///run/rustbgpd/grpc.sock"
    leased_flowspec: true
  default_scope:
    ipv4: TRANSIT
    ipv6: TRANSIT6
  vpn_scopes:
    TRANSIT:
      family: ipv4
      rd: "64500:40"
      route_targets: ["64500:777"]
      allow_source_only: false
    TRANSIT6:
      family: ipv6
      rd: "64500:40"
      route_targets: ["64500:777"]
      allow_source_only: false
```

The shipped Compose stack uses the owner-only Unix socket above. For a remote
speaker, replace it with a verified `https://` endpoint and configure
`bearer_token_env` or client certificates as described in
[speaker backends](../reference/speaker-backends.md#rustbgpd-configuration).

The two entries are logical family selectors, not two VRFs; they may use the
same RD and route target and feed one real VRF. A string
`default_scope: TRANSIT` selects one named family. A family mismatch refuses
admission; it never falls back to global. The two-family mapping above
selects each family explicitly. Omitting the default retains global automatic
mitigation. Detectors cannot supply routing scope, RD or RT selectors; keep
unrelated detector metadata in `raw_details`.

BGP settings require a controller restart; a configuration reload does not change
these settings. New admissions snapshot the name, family, exact RD encoding and
RTs. Existing rules, expiry and pending withdrawals use their saved snapshot.
Drain outstanding intent before removing a scope or changing its RD/RTs.
Changing the automatic default affects new admissions only. A VPN default
refuses blackhole playbooks rather than injecting global RTBH.

The receiving peer must enable `l3vpn_ipv4_flowspec` and/or
`l3vpn_ipv6_flowspec` and import `64500:777` into TRANSIT. Configure that policy
outside prefixd. Different RDs or RTs do not prove separate traffic domains;
guarded diversion retains cross-scope victim exclusion.

## Preview and create

Authenticated operator requests use dedicated VPN endpoints so older
controllers refuse the endpoint instead of ignoring a scope selector.
`POST /v1/vpn/mitigations/preview` accepts:

```json
{
  "scope": "TRANSIT",
  "rule": {
    "victim_ip": "203.0.113.10",
    "protocol": "udp",
    "action": "discard",
    "ttl_seconds": 30,
    "reason": "Confirmed attack in TRANSIT"
  }
}
```

Submit the same body to `POST /v1/vpn/mitigations` after an admissible preview
acknowledges the requested scope. CLI create and dashboard submission repeat
that scope-aware preview before creation and never retry through a global
endpoint. Destination scope follows inventory rules: a destination CIDR must
fit within one customer prefix and is refused when no customer owns it, while a
single destination address that belongs to no customer is accepted with a
preview warning that the address belongs to no customer. Safelist, prefix, port,
TTL and quota controls apply to both. A source-plus-destination match also
requires `guardrails.allow_src_prefix_match: true`.

```bash
prefixdctl mitigations preview 203.0.113.10 --scope TRANSIT \
  --protocol udp --action discard --ttl-seconds 30 --reason 'Confirmed attack'
prefixdctl mitigations create 203.0.113.10 --scope TRANSIT \
  --protocol udp --action discard --ttl-seconds 30 --reason 'Confirmed attack'
```

Both commands need the Operator role or higher; source-only creation below
needs Admin. Use an IPv6 scope and destination for VPNv6. Withdrawal and
lifetime extension select the mitigation ID and retain the original wire
identity. Local intent, RPC acceptance, peer export and receiver enforcement
are separate evidence.

## Check the rule on the speaker and router

Plain `rbgp flowspec` lists global rules only. For a quick check of a live rule on
the router and in customer traffic, see [Is my rule working?](is-my-rule-working.md).
For the IPv4 example above, check the selected VPN rule on the shipped speaker:

```bash
docker compose exec -T rustbgpd rbgp --addr unix:///run/rustbgpd/grpc.sock \
  flowspec -a l3vpn_ipv4_flowspec
```

Use `-a l3vpn_ipv6_flowspec` for IPv6. Check the RD, RT, match and action.
A local rule does not prove export. Check each receiving router separately.
The IOS XR examples below come from Cisco. We have not tested them.

1. **Received:** check the VPN BGP table for the rule from the expected
   peer, RD `64500:40` and RT `64500:777`. On
   [ASR 9000, IOS XR 7.8.2](https://www.cisco.com/c/en/us/support/docs/ios-nx-os-software/ios-xr-software/223122-configure-bgp-flowspec-vrf-to-vrf.html),
   use `show bgp vpnv4 flowspec`. Inspect the route details for communities.
2. **Installed:** confirm the rule reached the intended VRF and no unrelated
   VRF. Check the discard action and the ingress interface. The
   [ASR 9000 IOS XR 7.8.x guide](https://www.cisco.com/c/en/us/td/docs/routers/asr9000/software/asr9k-r7-8/routing/configuration/guide/b-routing-cg-asr9000-78x/implementing-bgp-flowspec.pdf)
   uses `show policy-map transient targets type pbr` to list interfaces
   with the policy applied. That alone does not prove a packet matched.
3. **Matching:** in an isolated test, record counters before and after sending
   UDP to `203.0.113.10`. On [ASR 9000, IOS XR 7.8.2](https://www.cisco.com/c/en/us/support/docs/ios-nx-os-software/ios-xr-software/223122-configure-bgp-flowspec-vrf-to-vrf.html),
   use `show flowspec vrf TRANSIT ipv4 detail` with your actual VRF name.
   Check that matched and dropped counts rise and the packets do not arrive.
   Confirm unrelated traffic still passes.

### Stop a bad rule

Withdraw just the affected mitigation with
`prefixdctl mitigations withdraw <id> --reason "false positive"`.
Check that the rule disappears from BGP and the forwarding plane and traffic
recovers. A pending withdrawal is not confirmation.

If traffic is still blocked, use your emergency change procedure. On
[ASR 9000, IOS XR 7.8.x](https://www.cisco.com/c/en/us/td/docs/routers/asr9000/software/asr9k-r7-8/routing/configuration/guide/b-routing-cg-asr9000-78x/implementing-bgp-flowspec.html)
(untested by us), `ipv4 flowspec disable` or `ipv6 flowspec disable` under
the affected interface, followed by `commit`, stops **all** FlowSpec filtering
for that family on that interface, including other mitigations. It does not
withdraw the rule. Check traffic again. Restore filtering only after you
confirm the bad rule is gone, then verify the remaining protections.

## Mark DSCP on a VPN destination rule

Select action `mark` with an integer `dscp` from 0 to 63. DSCP zero is valid;
`rate_bps` must be absent. Marking uses the same destination rules as
discard/police (an unowned CIDR is refused, an unowned single address warns but
is accepted) and the same safelist, TTL and quota checks, and snapshots its exact
DSCP for repair, restart recovery and immutable withdrawal.

```bash
prefixdctl mitigations preview 203.0.113.10 --scope TRANSIT \
  --protocol udp --action mark --dscp 46 --ttl-seconds 30 --reason 'Mark confirmed attack traffic'
prefixdctl mitigations create 203.0.113.10 --scope TRANSIT \
  --protocol udp --action mark --dscp 46 --ttl-seconds 30 --reason 'Mark confirmed attack traffic'
```

The VPN JSON request uses `"action": "mark", "dscp": 46` inside `rule`.
CLI/dashboard creation requires a preview acknowledging that exact marking
action and DSCP. Source-only, global and automatic/playbook marking remain
refused. A detector cannot extend an existing manual marking rule. Marking
rules expire or withdraw by ID; lifetime extension is unavailable in this
slice. A packet marking community proves encoding, not that a receiver applies
the DSCP. Qualify receiver installation and packet marking on the pilot.

## Guarded scrubber scope

Set `scope: TRANSIT` (or `TRANSIT6`) on an existing qualified scrubber profile.
Omission retains global diversion. A scoped profile carries one address
family: its destinations and IP target must match the scope's family. Startup
refuses a scoped profile with destinations or a target of the other family, so
split a dual-stack profile into one profile per family (for example `TRANSIT`
and `TRANSIT6`) before adding `scope`. Keep the existing readiness, policy
binding, revision, arm and canary requirements. A configured scope does not
qualify the receiving VRF or a clean return path.

VPN preview/creation uses `/v1/vpn/diversions/preview` and
`/v1/vpn/diversions`, with `{"scope":"TRANSIT","diversion":{...}}` around the
existing diversion request. The client requires an acknowledgment of the
profile scope and exact scoped rule before it can create. It never retries
through the global endpoint.

Use that envelope in the request file for the CLI too:

```sh
prefixdctl diversions preview --file vpn-diversion.json > preview.json
prefixdctl diversions create --file vpn-diversion.json \
  --confirmation "$(jq -r '.confirmation' preview.json)"
```

Creation repeats the scoped preview and compares the full confirmation with
what the operator supplied. If the target, match, RD, RTs or profile revision
changed, review a new preview before confirming again. The CLI refuses malformed
envelopes or missing scope acknowledgments; it does not fall back to global.

## Source-only rules

Source-only is a distinct manual VPN operation with no destination component.
Destination inventory ownership does not apply because there is no destination.
Preview is available to Operators; creation requires the Administrator role.
An explicit destination `/0` remains a different wire identity. Enabling
`allow_source_only: true` accepts that the rule affects traffic to every
destination in that VRF, including safelisted destinations.

The source must not overlap a safelist entry, inventory-owned range or asset,
or the scope's `infrastructure_prefixes`. Configure all infrastructure ranges
that need source protection. Source-match opt-in remains required. Scope policy
fields are:

| Field | Default and limit |
| --- | --- |
| `min_source_prefix_length` | IPv4 24, IPv6 64; require that prefix length or more specific |
| `max_source_only_ttl_seconds` | 60; configurable from 1 to 300, subject to stricter existing TTL limits |
| `max_source_only_active` | 10 active rules per POP and scope identity; existing quotas also apply |
| `infrastructure_prefixes` | Empty list; canonical same-family network CIDRs |

An extension cannot exceed the short source-only lifetime ceiling measured
from original creation. Source-only supports discard and police; marking and
redirects remain refused. Global source-only is refused.

`POST /v1/vpn/source-rules/preview` accepts this body without confirmation;
creation through `/v1/vpn/source-rules` requires the explicit confirmation:

```json
{
  "scope": "TRANSIT",
  "src_prefix": "198.51.100.0/24",
  "protocol": "udp",
  "action": "discard",
  "ttl_seconds": 30,
  "reason": "Confirmed remote attack sources",
  "confirm_destination_any": true
}
```

The preview displays `destination: any`. The CLI requires
`--source-only --src-prefix ... --scope ...`, an explicit TTL and
`--confirm-destination-any` for creation. Receiver validation of destination-less
rules varies by platform under [RFC 8955 section 6](https://www.rfc-editor.org/rfc/rfc8955.html#section-6)
and [RFC 9117](https://www.rfc-editor.org/rfc/rfc9117.html). The pilot must establish
router acceptance; controller encoding does not establish installation.

## Observe and upgrade

API responses, CLI output, dashboard detail and local inventory show scope
family, RD and RTs. Authenticated health reports local backend support for
each configured family. `observed_at` dates the local check, not a successful
speaker read. The bounded `prefixd_flowspec_active_by_family` gauge
counts desired ordinary mitigations by routing family; it does not count
installed router rules and has no arbitrary RD/RT labels. Speaker acceptance,
withdrawal and unknown-route logs include `routing_scope` and `route_targets`;
acceptance still means the local RPC boundary.

Scope RT changes replace a plain or same-owner leased payload on its existing
key. Guarded payload changes require withdrawal of the held revision, confirmed
absence and fresh admission. RD changes create another key; retire the original
explicitly. Configuration changes do not perform those transitions for you.
One owner's lease and speaker key cap span all its RDs and families.

Drain VPN mitigations, diversions and pending withdrawals on the original
speaker target before downgrading the controller. A rolled-back or unreachable
speaker cannot authorize VPN mutation or replay; prefixd retains intent/error
state and never converts it to global FlowSpec. TTL expiry still needs the
running controller for unleased rules. With leased rules, expiry is owner-wide
and depends on renewal stopping.

This workflow establishes controller intent and speaker behavior. No IOS XR
installation, wrong-RT isolation or traffic enforcement is claimed. Record
separate platform/release/action receipts for the ASR9901 pilot and later
platforms. See [ADR 032](../adr/032-vpn-flowspec-scope.md) and the
[backend evidence boundaries](../reference/speaker-backends.md).

The [dated controller and software-peer receipt](../reference/qualification/vpn-flowspec-actions-2026-11-08.md) covers all five actions and recovery for both families; it retains the router qualification boundary.
