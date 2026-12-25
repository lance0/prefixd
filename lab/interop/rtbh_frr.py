#!/usr/bin/env python3
"""Drive the FRR upstream-blackhole recipe lab (ADR 029 PR 1).

Invoked by run-frr.sh against the deployed rtbh-frr.clab.yml lab. Routes are
injected directly at the rustbgpd speaker with rbgp; no prefixd or controller
runs here. The driver installs the edge and border router policy in the ADR's
install order, exercises every PR 1 FRR bar and its negative control, and
asserts at the receivers: what each eBGP peer actually holds, the edge router's
BGP, zebra and kernel discard state, and the raw pre-import Adj-RIB-Out/In views.

Every "must not arrive" assertion is made only after a fresh unmarked control
route (originated at the edge) has arrived at that receiver, or after a fresh
speaker route arrived for edge-local absence. The receipt gets receipt.json,
summary.md, commands.log and raw FRR JSON under frr/.
"""

import argparse
import json
import re
import subprocess
import sys
import time
from pathlib import Path

# run-frr.sh uses python3 -I, which leaves the script directory off sys.path.
sys.path.insert(0, str(Path(__file__).resolve().parent))
from flowspec_frr import Lab

SPEAKER_ASN = 64500
EDGE_ASN = 64501
PROVIDER_A_ASN = 64502
PROVIDER_B_ASN = 64503
UNSELECTED_ASN = 64504
BORDER2_ASN = 64501
UNSELECTED2_ASN = 64505

SPEAKER_ADDRESS = "198.51.100.1"
EDGE_TO_SPEAKER = "198.51.100.2"
PROVIDER_A_ADDRESS = "198.51.100.6"
PROVIDER_B_ADDRESS = "198.51.100.10"
UNSELECTED_ADDRESS = "198.51.100.14"
BORDER2_ADDRESS = "198.51.100.18"
UNSELECTED2_ADDRESS = "198.51.100.22"
EDGE_TO_PROVIDER_A = "198.51.100.5"
EDGE_TO_PROVIDER_B = "198.51.100.9"
EDGE_TO_UNSELECTED = "198.51.100.13"
EDGE_TO_BORDER2 = "198.51.100.17"
BORDER2_TO_UNSELECTED2 = "198.51.100.21"

MARKER_A = "64500:900:1"
MARKER_B = "64500:900:2"
BLACKHOLE = "65535:666"
STANDARD_COMMUNITIES = ["64500:666", BLACKHOLE]
PROVIDER_A_COMMUNITIES = [BLACKHOLE]
PROVIDER_B_COMMUNITIES = ["64503:666"]
# A receiving FRR adds NO_EXPORT after import when BLACKHOLE is present.
PROVIDER_A_STORED = [BLACKHOLE, "no-export"]
PROVIDER_B_STORED = ["64503:666"]

DISCARD_NEXTHOPS = {"ipv4": "192.0.2.1", "ipv6": "2001:db8:ffff::1"}
SPEAKER_NEXTHOPS = {"ipv4": "192.0.2.66", "ipv6": "2001:db8:ffff::66"}
SPEAKER_IPV6_LINK = "2001:db8:10::1"
OLD_LOCAL_IPV6_NEXTHOP = "2001:db8:0:1::1"
RECEIVER_UPSTREAM_PEERS = {
    "provider-a": EDGE_TO_PROVIDER_A,
    "provider-b": EDGE_TO_PROVIDER_B,
    "unselected": EDGE_TO_UNSELECTED,
    "unselected2": BORDER2_TO_UNSELECTED2,
}

V4_A, V6_A = "203.0.113.50/32", "2001:db8:113::50/128"
V4_B, V6_B = "203.0.113.51/32", "2001:db8:113::51/128"
V4_BOTH, V6_BOTH = "203.0.113.52/32", "2001:db8:113::52/128"
V4_LOCAL, V6_LOCAL = "203.0.113.53/32", "2001:db8:113::53/128"
V4_APPEND, V6_APPEND = "203.0.113.54/32", "2001:db8:113::54/128"
V4_WITHDRAW, V6_WITHDRAW = "203.0.113.55/32", "2001:db8:113::55/128"
V4_EXPIRE, V6_EXPIRE = "203.0.113.56/32", "2001:db8:113::56/128"
V4_NH, V6_NH = "203.0.113.57/32", "2001:db8:113::57/128"
V6_BADNH = "2001:db8:113::58/128"
V4_NOEXPORT, V6_NOEXPORT = "203.0.113.59/32", "2001:db8:113::59/128"
V4_BASE, V6_BASE = "203.0.113.60/32", "2001:db8:113::60/128"
V4_SKIP, V6_SKIP = "203.0.113.61/32", "2001:db8:113::61/128"
V4_OUTSIDE, V6_OUTSIDE = "192.0.2.100/32", "2001:db8:200::100/128"
V4_B2_OUTSIDE, V6_B2_OUTSIDE = "192.0.2.101/32", "2001:db8:200::101/128"

# Rogue marker-carrying routes sent from every non-speaker eBGP session
# (edge: unselected, provider B, provider A; border2: unselected2), with one
# host inside the customer block and one outside per family.
ROGUE_SESSIONS = (
    {
        "sender": "unselected",
        "router": "edge",
        "router_peer": UNSELECTED_ADDRESS,
        "sender_peer": EDGE_TO_UNSELECTED,
        "marker": MARKER_A,
        "target_provider": "provider-a",
        "target_peer": EDGE_TO_PROVIDER_A,
        "target_wire": PROVIDER_A_COMMUNITIES,
        "target_stored": PROVIDER_A_STORED,
        "target_nh": {"ipv4": EDGE_TO_PROVIDER_A, "ipv6": "2001:db8:11::1"},
        "inside": ("203.0.113.71/32", "2001:db8:113::71/128"),
        "outside": ("192.0.2.71/32", "2001:db8:200::71/128"),
    },
    {
        "sender": "provider-b",
        "router": "edge",
        "router_peer": PROVIDER_B_ADDRESS,
        "sender_peer": EDGE_TO_PROVIDER_B,
        "marker": MARKER_A,
        "target_provider": "provider-a",
        "target_peer": EDGE_TO_PROVIDER_A,
        "target_wire": PROVIDER_A_COMMUNITIES,
        "target_stored": PROVIDER_A_STORED,
        "target_nh": {"ipv4": EDGE_TO_PROVIDER_A, "ipv6": "2001:db8:11::1"},
        "inside": ("203.0.113.72/32", "2001:db8:113::72/128"),
        "outside": ("192.0.2.72/32", "2001:db8:200::72/128"),
    },
    {
        "sender": "provider-a",
        "router": "edge",
        "router_peer": PROVIDER_A_ADDRESS,
        "sender_peer": EDGE_TO_PROVIDER_A,
        "marker": MARKER_B,
        "target_provider": "provider-b",
        "target_peer": EDGE_TO_PROVIDER_B,
        "target_wire": PROVIDER_B_COMMUNITIES,
        "target_stored": PROVIDER_B_STORED,
        "target_nh": {"ipv4": EDGE_TO_PROVIDER_B, "ipv6": "2001:db8:12::1"},
        "inside": ("203.0.113.73/32", "2001:db8:113::73/128"),
        "outside": ("192.0.2.73/32", "2001:db8:200::73/128"),
    },
    {
        "sender": "unselected2",
        "router": "border2",
        "router_peer": UNSELECTED2_ADDRESS,
        "sender_peer": BORDER2_TO_UNSELECTED2,
        "marker": MARKER_A,
        "target_provider": "provider-a",
        "target_peer": EDGE_TO_PROVIDER_A,
        "target_wire": PROVIDER_A_COMMUNITIES,
        "target_stored": PROVIDER_A_STORED,
        "target_nh": {"ipv4": EDGE_TO_PROVIDER_A, "ipv6": "2001:db8:11::1"},
        "inside": ("203.0.113.74/32", "2001:db8:113::74/128"),
        "outside": ("192.0.2.74/32", "2001:db8:200::74/128"),
    },
)
ROGUE_ROUTES = tuple(
    (session["sender"], prefix)
    for session in ROGUE_SESSIONS
    for prefix in (*session["inside"], *session["outside"])
)
ROGUE_PREFIXES = tuple(prefix for _, prefix in ROGUE_ROUTES)
OUTSIDE_PREFIXES = (V4_OUTSIDE, V6_OUTSIDE)
BORDER2_OUTSIDE_PREFIXES = (V4_B2_OUTSIDE, V6_B2_OUTSIDE)
NODE_ASN = {
    "edge": EDGE_ASN,
    "border2": BORDER2_ASN,
    "provider-a": PROVIDER_A_ASN,
    "provider-b": PROVIDER_B_ASN,
    "unselected": UNSELECTED_ASN,
    "unselected2": UNSELECTED2_ASN,
}

TARGETS = [
    V4_A,
    V6_A,
    V4_B,
    V6_B,
    V4_BOTH,
    V6_BOTH,
    V4_LOCAL,
    V6_LOCAL,
    V4_APPEND,
    V6_APPEND,
    V4_WITHDRAW,
    V6_WITHDRAW,
    V4_EXPIRE,
    V6_EXPIRE,
    V4_NH,
    V6_NH,
    V6_BADNH,
    V4_NOEXPORT,
    V6_NOEXPORT,
]
ALL_RECEIVERS = ("provider-a", "provider-b", "unselected", "border2", "unselected2")
EBGP_RECEIVERS = ("provider-a", "provider-b", "unselected", "unselected2")
CHECKED_PREFIXES = [
    *TARGETS,
    *OUTSIDE_PREFIXES,
    *BORDER2_OUTSIDE_PREFIXES,
    *ROGUE_PREFIXES,
]


def suffix(family_name):
    return "V4" if family_name == "ipv4" else "V6"


RBGP = (
    "rbgp",
    "-s",
    "http://127.0.0.1:50051",
    "--token-file",
    "/run/lab/rustbgpd.token",
    "-j",
)


def family(prefix):
    return "ipv6" if ":" in prefix else "ipv4"


def afi(prefix):
    return f"{family(prefix)}_unicast"


def safe(prefix):
    return prefix.replace("/", "_").replace(":", "-")


def normalize_community(value):
    if value == "blackhole":
        return BLACKHOLE
    if value in ("noExport", "no-export"):
        return "no-export"
    return value


def paths_of(data):
    return list((data or {}).get("paths") or [])


def _entry_paths(data, container_key, prefix):
    container = (data or {}).get(container_key) or {}
    entry = container.get(prefix)
    if isinstance(entry, dict):
        return list(entry.get("paths") or [])
    if isinstance(entry, list):
        return list(entry)
    return []


def received_paths(data, prefix):
    return _entry_paths(data, "receivedRoutes", prefix)


def advertised_paths(data, prefix):
    return _entry_paths(data, "advertisedRoutes", prefix)


def path_summary(path):
    community = path.get("community") or {}
    large = path.get("largeCommunity") or {}
    return {
        "valid": bool(path.get("valid")),
        "best": bool((path.get("bestpath") or {}).get("overall")),
        "peer": (path.get("peer") or {}).get("peerId"),
        "communities": sorted(normalize_community(c) for c in (community.get("list") or [])),
        "large": sorted(large.get("list") or []),
        "nexthops": sorted(
            {hop.get("ip") for hop in (path.get("nexthops") or []) if hop.get("ip")}
        ),
        "nexthop_accessible": all(
            hop.get("accessible") for hop in (path.get("nexthops") or []) if hop.get("ip")
        ),
    }


def path_problems(path, *, peer=None, communities=None, large=None, nexthops=None):
    summary = path_summary(path)
    problems = []
    if not summary["valid"] or not summary["best"]:
        problems.append("not a valid best path")
    if peer is not None and summary["peer"] != peer:
        problems.append(f"peer {summary['peer']} != {peer}")
    if communities is not None and set(summary["communities"]) != set(communities):
        problems.append(f"communities {summary['communities']} != {sorted(communities)}")
    if large is not None and set(summary["large"]) != set(large):
        problems.append(f"large communities {summary['large']} != {sorted(large)}")
    if nexthops is not None and not set(nexthops).issubset(set(summary["nexthops"])):
        problems.append(f"next hops {summary['nexthops']} missing {sorted(nexthops)}")
    return problems


def routes_problems(
    data, *, prefix=None, peer=None, communities=None, large=None, nexthops=None, count=1
):
    """Problems for a plain BGP table or received/advertised view."""
    if prefix is None:
        paths = paths_of(data)
    elif data and "receivedRoutes" in data:
        paths = received_paths(data, prefix)
    elif data and "advertisedRoutes" in data:
        paths = advertised_paths(data, prefix)
    else:
        paths = paths_of(data)
    if len(paths) != count:
        return [f"{len(paths)} paths, expected {count}", paths]
    problems = []
    for path in paths:
        problems += path_problems(
            path, peer=peer, communities=communities, large=large, nexthops=nexthops
        )
    return problems


def edge_path_problems(data, *, communities, large, require_valid=False, peer=SPEAKER_ADDRESS):
    """Problems for the edge's single path from the speaker."""
    paths = paths_of(data)
    if len(paths) != 1:
        return [f"{len(paths)} edge paths"]
    summary = path_summary(paths[0])
    problems = []
    if summary["peer"] != peer:
        problems.append(f"peer {summary['peer']}")
    if set(summary["communities"]) != set(communities):
        problems.append(f"communities {summary['communities']} != {sorted(communities)}")
    if set(summary["large"]) != set(large):
        problems.append(f"markers {summary['large']} != {sorted(large)}")
    if require_valid and (not summary["valid"] or not summary["best"]):
        problems.append("path not valid best")
    return problems


def prefix_table_paths(prefix, table):
    """Paths for prefix in a full BGP table or a prefix-specific view."""
    routes = (table or {}).get("routes")
    if isinstance(routes, dict):
        return list(routes.get(prefix) or [])
    return paths_of(table)


def absence_problems(prefix, table_paths, received=None):
    """Problems unless BGP table paths and the pre-import received view are both empty.

    FRR keeps a prefix key with an empty entry in received-routes when its import
    policy refuses the route, so key presence counts as received.
    """
    problems = []
    if table_paths:
        problems.append(f"BGP table has {len(table_paths)} path(s)")
    if received is not None:
        container = received.get("receivedRoutes")
        if not isinstance(container, dict):
            problems.append("received-routes view missing")
        elif prefix in container:
            paths = received_paths(received, prefix)
            if paths:
                problems.append(f"received-routes has {len(paths)} path(s)")
            else:
                problems.append("received-routes lists the prefix (filtered by import policy)")
    return problems


def classify_discard(prefix, bgp, rib, fib, *, communities, large):
    """Reduce an edge router's BGP, zebra and kernel views to a discard verdict."""
    paths = paths_of(bgp)
    zebra = [route for route in (rib.get(prefix) or []) if route.get("protocol") == "bgp"]
    if not paths and not zebra and not fib:
        return "absent", []
    problems = []
    if len(paths) != 1:
        problems.append(f"{len(paths)} BGP paths")
    for path in paths:
        problems += path_problems(
            path,
            peer=SPEAKER_ADDRESS,
            communities=communities,
            large=large,
            nexthops={DISCARD_NEXTHOPS[family(prefix)]},
        )
    if len(zebra) != 1:
        problems.append(f"{len(zebra)} zebra BGP routes")
    for route in zebra:
        if not (route.get("selected") and route.get("installed")):
            problems.append("zebra route not selected and installed")
        installed = [hop for hop in route.get("nexthops", []) if hop.get("fib")]
        if not installed or not all(hop.get("blackhole") for hop in installed):
            problems.append(f"FIB next hops {installed}")
    if [route.get("type") for route in fib] != ["blackhole"]:
        problems.append(f"kernel routes {fib}")
    if problems:
        return "other", problems
    return "discard", []


def edge_absent_problems(prefix, bgp, rib, fib):
    """Return problems unless BGP, zebra and the kernel all show the route absent."""
    state, problems = classify_discard(prefix, bgp, rib, fib, communities=[], large=set())
    if state == "absent":
        return []
    return [f"edge state {state}", *problems]


def control_prefix(family_name, number):
    if family_name == "ipv4":
        return f"203.0.113.{100 + number}/32"
    return f"2001:db8:113::{100 + number}/128"


def probe_prefix(family_name, number):
    if family_name == "ipv4":
        return f"203.0.113.{150 + number}/32"
    return f"2001:db8:113::{150 + number}/128"


class RtbhLab(Lab):
    TITLE = "Upstream blackhole recipe interop (FRR)"
    SCOPE = (
        "FRR 10.7.1 edge and border recipe for marked upstream blackholes, "
        "driven by routes injected directly at rustbgpd 0.90.0 (no prefixd "
        "code; prefixd cannot send marked routes yet). Control-plane, zebra "
        "RIB and container kernel FIB evidence; no packet forwarding, provider "
        "acceptance or controller expiry."
    )

    def __init__(self, args):
        super().__init__(args)
        self.nodes = {
            "speaker": args.speaker_container,
            "edge": args.edge,
            "provider-a": args.provider_a,
            "provider-b": args.provider_b,
            "unselected": args.unselected,
            "border2": args.border2,
            "unselected2": args.unselected2,
        }
        self.control_no = 0
        self.probe_no = 0
        self.active_routes = set()

    # ---- command helpers -------------------------------------------------

    def quiet(self, *command, check=True):
        return subprocess.run(command, check=check, text=True, capture_output=True, timeout=60)

    def vtysh(self, node, command):
        return self.quiet("docker", "exec", self.nodes[node], "vtysh", "-c", command).stdout

    def vtysh_json_many(self, node, commands):
        command = ["docker", "exec", self.nodes[node], "vtysh"]
        for item in commands:
            command += ["-c", item]
        text = self.quiet(*command).stdout
        decoder = json.JSONDecoder()
        values = []
        index = 0
        while True:
            while index < len(text) and text[index].isspace():
                index += 1
            if index >= len(text):
                break
            value, index = decoder.raw_decode(text, index)
            values.append(value)
        if len(values) != len(commands):
            raise AssertionError(
                f"{node}: expected {len(commands)} JSON documents, got {len(values)}: {text!r}"
            )
        return values

    def configure(self, node, *lines):
        command = ["docker", "exec", self.nodes[node], "vtysh", "-c", "configure terminal"]
        for line in lines:
            command += ["-c", line]
        self.run(*command)

    def bgp(self, node, prefix):
        text = self.vtysh(node, f"show bgp {family(prefix)} unicast {prefix} json") or "{}"
        return json.loads(text)

    def bgp_table(self, node, family_name):
        text = self.vtysh(node, f"show bgp {family_name} unicast json") or "{}"
        return (json.loads(text).get("routes")) or {}

    def bgp_tables(self, pairs):
        return {
            (node, family_name): self.bgp_table(node, family_name)
            for node, family_name in sorted(set(pairs))
        }

    def bgp_absence_views(self, pairs):
        """Batched table and pre-import received-routes views per (node, family)."""
        views = {}
        for node, family_name in sorted(set(pairs)):
            peer = RECEIVER_UPSTREAM_PEERS.get(node)
            commands = [f"show bgp {family_name} unicast json"]
            if peer is not None:
                commands.append(
                    f"show bgp {family_name} unicast neighbors {peer} received-routes json"
                )
            values = self.vtysh_json_many(node, commands)
            views[(node, family_name)] = {
                "table": values[0] or {},
                "received": (values[1] or {}) if peer is not None else None,
            }
        return views

    def received(self, node, peer, prefix):
        text = (
            self.vtysh(
                node,
                f"show bgp {family(prefix)} unicast neighbors {peer} received-routes {prefix} json",
            )
            or "{}"
        )
        return json.loads(text)

    def advertised(self, node, peer, prefix):
        text = (
            self.vtysh(
                node,
                f"show bgp {family(prefix)} unicast neighbors {peer} advertised-routes {prefix} json",
            )
            or "{}"
        )
        return json.loads(text)

    def edge_discard_views(self, prefix):
        fam = family(prefix)
        bgp = self.bgp("edge", prefix)
        ip = "ipv6" if fam == "ipv6" else "ip"
        rib = json.loads(self.vtysh("edge", f"show {ip} route {prefix} json") or "{}")
        fib = json.loads(
            self.quiet(
                "docker",
                "exec",
                self.nodes["edge"],
                "ip",
                "-j",
                "-6" if fam == "ipv6" else "-4",
                "route",
                "show",
                "exact",
                prefix,
            ).stdout
            or "[]"
        )
        return bgp, rib, fib

    def rbgp(self, *args):
        command = ("docker", "exec", self.nodes["speaker"], *RBGP, *args)
        self.log("$ " + " ".join(command))
        result = subprocess.run(command, text=True, capture_output=True, timeout=60)
        assert result.returncode == 0, f"{' '.join(args)}: {result.stderr.strip()}"
        return json.loads(result.stdout or "null")

    def inject(self, prefix, markers=()):
        fam = family(prefix)
        args = [
            "rib",
            "add",
            prefix,
            "--next-hop",
            SPEAKER_NEXTHOPS[fam],
        ]
        for community in STANDARD_COMMUNITIES:
            args += ["--communities", community]
        for marker in markers:
            args += ["--large-communities", marker]
        result = self.rbgp(*args)
        assert result.get("ok"), ("inject failed", prefix, result)
        self.active_routes.add(prefix)
        return result

    def withdraw(self, prefix):
        result = self.rbgp("rib", "delete", prefix, "--allow-missing")
        self.active_routes.discard(prefix)
        return result

    # ---- wait and evidence helpers --------------------------------------

    def wait_until(self, label, check, seconds=30, interval=0.25):
        deadline = time.monotonic() + seconds
        last = None
        while True:
            try:
                problems = check()
                if not problems:
                    return
                last = problems
            except Exception as error:  # record and keep polling short
                last = repr(error)
            if time.monotonic() >= deadline:
                raise AssertionError(f"{label}: not satisfied within {seconds}s: {last}")
            time.sleep(interval)

    def write_json(self, label, node, prefix, data, suffix=""):
        name = f"{label}-{node}-{safe(prefix)}{suffix}.json"
        (self.receipt / "frr" / name).write_text(json.dumps(data, indent=2) + "\n")

    def summary_states(self, node):
        data = json.loads(self.vtysh(node, "show bgp summary json") or "{}")
        states = {}
        for family_data in data.values():
            if not isinstance(family_data, dict):
                continue
            for peer, entry in (family_data.get("peers") or {}).items():
                states.setdefault(peer, []).append(entry.get("state"))
        return states

    def wait_sessions(self, label, seconds=90):
        required = {
            "edge": (
                SPEAKER_ADDRESS,
                PROVIDER_A_ADDRESS,
                PROVIDER_B_ADDRESS,
                UNSELECTED_ADDRESS,
                BORDER2_ADDRESS,
            ),
            "border2": (EDGE_TO_BORDER2, UNSELECTED2_ADDRESS),
        }
        required = {node: tuple(peers) for node, peers in required.items()}

        def check():
            problems = []
            for node, peers in required.items():
                states = self.summary_states(node)
                for peer in peers:
                    peer_states = states.get(peer)
                    if not peer_states:
                        problems.append(f"{node} {peer} missing")
                        continue
                    for state in peer_states:
                        if state != "Established":
                            problems.append(f"{node} {peer} {state}")
            return problems

        self.wait_until(label, check, seconds=seconds, interval=0.5)

    def wait_rbgp_health(self, label, seconds=60):
        def check():
            try:
                health = self.rbgp("health")
            except (AssertionError, ValueError, subprocess.SubprocessError, OSError) as error:
                return [repr(error)]
            return [] if health.get("healthy") else [health]

        self.wait_until(label, check, seconds=seconds, interval=1.0)

    # ---- policy installation and editing --------------------------------

    def bind(self, node, afi_name, peer, route_map, direction):
        self.configure(
            node,
            f"router bgp {EDGE_ASN}",
            f"address-family {afi_name} unicast",
            f"neighbor {peer} route-map {route_map} {direction}",
            "exit-address-family",
        )

    def unbind(self, node, afi_name, peer, route_map, direction):
        self.configure(
            node,
            f"router bgp {EDGE_ASN}",
            f"address-family {afi_name} unicast",
            f"no neighbor {peer} route-map {route_map} {direction}",
            "exit-address-family",
        )

    def bind_baseline(self):
        """Bind the operator's own maps, with no RTBH terms."""
        for afi_name in ("ipv4", "ipv6"):
            v = suffix(afi_name)
            for peer in (
                SPEAKER_ADDRESS,
                PROVIDER_A_ADDRESS,
                PROVIDER_B_ADDRESS,
                UNSELECTED_ADDRESS,
            ):
                self.bind("edge", afi_name, peer, f"OPERATOR-IN-{v}", "in")
                self.bind("edge", afi_name, peer, f"OPERATOR-OWN-OUT-{v}", "out")
            self.bind("edge", afi_name, BORDER2_ADDRESS, f"OPERATOR-OWN-OUT-{v}", "out")
            self.bind("border2", afi_name, UNSELECTED2_ADDRESS, f"OPERATOR-IN-{v}", "in")
            self.bind("border2", afi_name, UNSELECTED2_ADDRESS, f"OPERATOR-OWN-OUT-{v}", "out")

    def bind_step1(self):
        for afi_name in ("ipv4", "ipv6"):
            v = suffix(afi_name)
            for peer in (PROVIDER_A_ADDRESS, PROVIDER_B_ADDRESS, UNSELECTED_ADDRESS):
                self.bind("edge", afi_name, peer, f"RTBH-GUARD-IN-{v}", "in")
                self.bind("edge", afi_name, peer, f"RTBH-OWN-OUT-{v}", "out")
            self.bind("edge", afi_name, SPEAKER_ADDRESS, f"RTBH-OWN-OUT-{v}", "out")
            self.bind("edge", afi_name, BORDER2_ADDRESS, f"RTBH-TO-BORDER2-OUT-{v}", "out")
            self.bind("border2", afi_name, UNSELECTED2_ADDRESS, f"RTBH-GUARD-IN-{v}", "in")
            self.bind("border2", afi_name, UNSELECTED2_ADDRESS, f"RTBH-OWN-OUT-{v}", "out")

    def bind_step2(self):
        for afi_name in ("ipv4", "ipv6"):
            v = suffix(afi_name)
            self.bind("edge", afi_name, PROVIDER_A_ADDRESS, f"RTBH-TO-PROVIDER-A-OUT-{v}", "out")
            self.bind("edge", afi_name, PROVIDER_B_ADDRESS, f"RTBH-TO-PROVIDER-B-OUT-{v}", "out")

    def bind_step3(self):
        for afi_name in ("ipv4", "ipv6"):
            self.bind("edge", afi_name, SPEAKER_ADDRESS, f"RTBH-IN-{suffix(afi_name)}", "in")

    def soft_in(self, prefix):
        self.vtysh("edge", f"clear bgp {family(prefix)} unicast {SPEAKER_ADDRESS} soft in")

    def soft_in_peer(self, peer, *families, node="edge"):
        command = ["docker", "exec", self.nodes[node], "vtysh"]
        for family_name in families:
            command += ["-c", f"clear bgp {family_name} unicast {peer} soft in"]
        self.quiet(*command)

    def soft_out_edge(self, prefix, peer):
        self.vtysh("edge", f"clear bgp {family(prefix)} unicast {peer} soft out")

    def edit_import_community(self, prefix, mode):
        """Change the marked-route import term and reapply it."""
        fam_afi = family(prefix)
        route_map = "RTBH-IN-V4" if fam_afi == "ipv4" else "RTBH-IN-V6"
        commands = [f"route-map {route_map} permit 10"]
        if mode == "keep":
            commands += ["no set community none"]
        elif mode == "none":
            commands += ["no set community no-export", "set community none"]
        elif mode == "no-export":
            commands += ["no set community none", "set community no-export"]
        else:
            raise ValueError(mode)
        commands.append("exit")
        self.configure("edge", *commands)
        self.soft_in(prefix)

    def edit_local_import_community(self, prefix, strip_community):
        fam_afi = family(prefix)
        route_map = "RTBH-IN-V4" if fam_afi == "ipv4" else "RTBH-IN-V6"
        command = "set community none" if strip_community else "no set community none"
        self.configure("edge", f"route-map {route_map} permit 20", command, "exit")
        self.soft_in(prefix)

    def edit_provider_b_marker_match(self, prefix, enabled):
        command = (
            "match large-community MARKER-B" if enabled else "no match large-community MARKER-B"
        )
        route_map = f"RTBH-TO-PROVIDER-B-OUT-{suffix(family(prefix))}"
        self.configure("edge", f"route-map {route_map} permit 10", command, "exit")
        self.soft_out_edge(prefix, PROVIDER_B_ADDRESS)

    def edit_provider_a_prefix_match(self, prefix, enabled):
        fam = family(prefix)
        route_map = f"RTBH-TO-PROVIDER-A-OUT-{suffix(fam)}"
        match = (
            "match ip address prefix-list PREFIXD-HOST-V4"
            if fam == "ipv4"
            else "match ipv6 address prefix-list PREFIXD-HOST-V6"
        )
        command = match if enabled else "no " + match
        self.configure("edge", f"route-map {route_map} permit 10", command, "exit")
        self.soft_out_edge(prefix, PROVIDER_A_ADDRESS)

    def set_local_ipv6_nexthop(self, value):
        config = Path(self.args.speaker_config)
        lines = []
        replaced = False
        for line in config.read_text().splitlines():
            if line.strip().startswith("local_ipv6_nexthop"):
                if value is not None:
                    lines.append(f'local_ipv6_nexthop = "{value}"')
                    replaced = True
            else:
                lines.append(line)
        if value is not None and not replaced:
            raise AssertionError("speaker config has no local_ipv6_nexthop")
        config.write_text("\n".join(lines) + "\n")

    def restart_speaker(self, label):
        self.run("docker", "stop", self.nodes["speaker"])
        self.run("docker", "start", self.nodes["speaker"])
        self.wait_rbgp_health(label)
        self.wait_sessions(label)

    # ---- assertion helpers ----------------------------------------------

    def expect_present(self, label, node, prefix, *, peer, communities, large, nexthops=None):
        captured = {}

        def check():
            data = self.bgp(node, prefix)
            problems = routes_problems(
                data, peer=peer, communities=communities, large=large, nexthops=nexthops
            )
            if problems:
                return [problems]
            captured["data"] = data
            return []

        self.wait_until(label, check)
        self.write_json(label, node, prefix, captured["data"])

    def expect_provider(self, label, node, peer, prefix, wire, stored, nexthops):
        captured = {}

        def check():
            raws = self.received(node, peer, prefix)
            stored_json = self.bgp(node, prefix)
            wire_problems = routes_problems(
                raws, prefix=prefix, communities=wire, large=[], nexthops=nexthops
            )
            stored_problems = routes_problems(
                stored_json, peer=peer, communities=stored, large=[], nexthops=nexthops
            )
            if wire_problems or stored_problems:
                return [f"raw {wire_problems}", f"stored {stored_problems}"]
            captured["raw"], captured["stored"] = raws, stored_json
            return []

        self.wait_until(label, check)
        self.write_json(label, node, prefix, captured["raw"], "-received")
        self.write_json(label, node, prefix, captured["stored"])

    def expect_advertised(
        self, label, peer, prefix, *, communities=None, large=None, count=1, node="edge"
    ):
        captured = {}

        def check():
            data = self.advertised(node, peer, prefix)
            problems = routes_problems(
                data, prefix=prefix, communities=communities, large=large, count=count
            )
            if problems:
                return problems
            captured["data"] = data
            return []

        self.wait_until(label, check)
        self.write_json(label, node, prefix, captured["data"], f"-adv-{safe(peer)}")

    def wait_edge_discard(self, label, prefix, communities, large):
        captured = {}

        def check():
            bgp, rib, fib = self.edge_discard_views(prefix)
            state, problems = classify_discard(
                prefix, bgp, rib, fib, communities=communities, large=large
            )
            if state != "discard":
                return [state, problems]
            captured["views"] = (bgp, rib, fib)
            return []

        self.wait_until(label, check)
        bgp, rib, fib = captured["views"]
        self.write_json(label, "edge", prefix, bgp)
        self.write_json(label, "edge", prefix, rib, "-rib")
        self.write_json(label, "edge", prefix, fib, "-kernel")

    def wait_edge_absent(self, label, prefix):
        captured = {}

        def check():
            bgp, rib, fib = self.edge_discard_views(prefix)
            problems = edge_absent_problems(prefix, bgp, rib, fib)
            if problems:
                return problems
            captured["views"] = (bgp, rib, fib)
            return []

        self.wait_until(f"{label}-edge-absent", check)
        bgp, rib, fib = captured["views"]
        self.write_json(label, "edge", prefix, bgp)
        self.write_json(label, "edge", prefix, rib, "-rib")
        self.write_json(label, "edge", prefix, fib, "-kernel")

    def expect_edge_path(self, label, prefix, communities, large, *, require_valid=False):
        captured = {}

        def check():
            data = self.bgp("edge", prefix)
            problems = edge_path_problems(
                data, communities=communities, large=large, require_valid=require_valid
            )
            if problems:
                return problems
            captured["data"] = data
            return []

        self.wait_until(label, check)
        self.write_json(label, "edge", prefix, captured["data"])

    def originate_node_routes(self, node, prefixes):
        lines = []
        by_af = {"ipv4": [], "ipv6": []}
        for prefix in prefixes:
            af = family(prefix)
            by_af[af].append(prefix)
            lines.append(
                f"ip route {prefix} blackhole" if af == "ipv4" else f"ipv6 route {prefix} blackhole"
            )
        lines.append(f"router bgp {NODE_ASN[node]}")
        for af, af_prefixes in by_af.items():
            if not af_prefixes:
                continue
            lines.append(f"address-family {af} unicast")
            for prefix in af_prefixes:
                lines.append(f"network {prefix}")
            lines.append("exit-address-family")
        self.configure(node, *lines)

    def withdraw_node_routes(self, node, prefixes):
        lines = [f"router bgp {NODE_ASN[node]}"]
        by_af = {"ipv4": [], "ipv6": []}
        for prefix in prefixes:
            by_af[family(prefix)].append(prefix)
        for af, af_prefixes in by_af.items():
            if not af_prefixes:
                continue
            lines.append(f"address-family {af} unicast")
            for prefix in af_prefixes:
                lines.append(f"no network {prefix}")
            lines.append("exit-address-family")
        lines.append("exit")
        for prefix in prefixes:
            af = family(prefix)
            lines.append(
                f"no ip route {prefix} blackhole"
                if af == "ipv4"
                else f"no ipv6 route {prefix} blackhole"
            )
        self.configure(node, *lines)

    def originate_node_route(self, node, prefix):
        self.originate_node_routes(node, (prefix,))

    def withdraw_node_route(self, node, prefix):
        self.withdraw_node_routes(node, (prefix,))

    def originate_control(self, prefix):
        self.originate_node_route("edge", prefix)

    def withdraw_control(self, prefix):
        self.withdraw_node_route("edge", prefix)

    def positive_probe(self, label, family_name):
        """Originate a fresh unmarked route at the edge and prove it reaches every receiver."""
        self.control_no += 1
        prefix = control_prefix(family_name, self.control_no)
        peer_by_node = {
            "provider-a": EDGE_TO_PROVIDER_A,
            "provider-b": EDGE_TO_PROVIDER_B,
            "unselected": EDGE_TO_UNSELECTED,
            "border2": EDGE_TO_BORDER2,
            "unselected2": BORDER2_TO_UNSELECTED2,
        }
        self.originate_control(prefix)
        captured = {}

        def check():
            problems = []
            captured.clear()
            for node, peer in peer_by_node.items():
                data = self.bgp(node, prefix)
                captured[node] = data
                node_problems = routes_problems(data, peer=peer, communities=[], large=[], count=1)
                if node_problems:
                    problems.append(f"{node}: {node_problems}")
            return problems

        self.wait_until(f"{label}-positive-control", check)
        for node, data in captured.items():
            self.write_json(f"{label}-control", node, prefix, data)
        self.withdraw_control(prefix)
        return prefix

    def assert_absent(self, label, prefix, nodes, *, positive=True):
        self.assert_absent_each(label, [(prefix, nodes)], positive=positive)

    def assert_absent_batch(self, label, prefixes, nodes, *, positive=True):
        self.assert_absent_each(label, [(prefix, nodes) for prefix in prefixes], positive=positive)

    def assert_absent_each(self, label, items, *, positive=True):
        if positive:
            probed = set()
            for prefix, _ in items:
                fam = family(prefix)
                if fam not in probed:
                    self.positive_probe(label, fam)
                    probed.add(fam)
        pairs = [(node, family(prefix)) for prefix, nodes in items for node in nodes]
        views = self.bgp_absence_views(pairs)
        problems = []
        for prefix, nodes in items:
            fam = family(prefix)
            for node in nodes:
                view = views[(node, fam)]
                table_paths = prefix_table_paths(prefix, view["table"])
                data = {"prefix": prefix, "paths": table_paths} if table_paths else {}
                self.write_json(label, node, prefix, data)
                node_problems = absence_problems(prefix, table_paths, view["received"])
                if node_problems:
                    problems.append(f"{node} has {prefix}: {', '.join(node_problems)}")
        for (node, fam), view in sorted(views.items()):
            if view["received"] is None:
                continue
            path = self.receipt / "frr" / f"{label}-{node}-{fam}-received.json"
            path.write_text(json.dumps(view["received"], indent=2) + "\n")
        if problems:
            raise AssertionError(f"{label}: prefixes should be absent: {problems}")

    def speaker_probe(self, label, family_name):
        """Inject a fresh speaker route so a later edge-absence check has a positive signal."""
        self.probe_no += 1
        prefix = probe_prefix(family_name, self.probe_no)
        nexthop = EDGE_TO_PROVIDER_A if family_name == "ipv4" else "2001:db8:11::1"
        self.inject(prefix, [MARKER_A])
        self.wait_edge_discard(f"{label}-speaker-probe", prefix, [], {MARKER_A})
        self.expect_provider(
            f"{label}-speaker-probe",
            "provider-a",
            EDGE_TO_PROVIDER_A,
            prefix,
            PROVIDER_A_COMMUNITIES,
            PROVIDER_A_STORED,
            [nexthop],
        )
        return prefix

    def assert_absent_after_speaker_probe(self, label, prefix, nodes):
        probe = self.speaker_probe(label, family(prefix))
        try:
            self.positive_probe(label, family(prefix))
            if "edge" in nodes:
                self.wait_edge_absent(label, prefix)
            receivers = [node for node in nodes if node != "edge"]
            if receivers:
                self.assert_absent_each(label, [(prefix, receivers)], positive=False)
        finally:
            self.withdraw(probe)

    # ---- scenario -------------------------------------------------------

    def wait_ready(self):
        self.wait_rbgp_health("rbgp-ready")
        self.wait_sessions("sessions-ready")

    def bstep(self, name, action):
        self.step_no += 1
        label = f"{self.step_no:02d}-{name}"
        print(f"[{label}] start", flush=True)
        started = time.monotonic()
        record = {"step": label}
        self.steps.append(record)
        result = action(label) or {}
        record.update(result="pass", seconds=round(time.monotonic() - started, 1))
        if isinstance(result, dict):
            record.update({k: v for k, v in result.items() if k not in ("result", "seconds")})
        print(f"[{label}] PASS in {record['seconds']}s", flush=True)
        return result

    def scenario(self):
        def drop_marker_match(label):
            self.edit_provider_b_marker_match(V4_A, enabled=False)
            self.edit_provider_b_marker_match(V6_A, enabled=False)
            for prefix in (V4_A, V6_A):
                self.expect_present(
                    label,
                    "provider-b",
                    prefix,
                    peer=EDGE_TO_PROVIDER_B,
                    communities=PROVIDER_B_STORED,
                    large=[],
                    nexthops=[EDGE_TO_PROVIDER_B]
                    if family(prefix) == "ipv4"
                    else ["2001:db8:12::1"],
                )
                self.write_json(
                    label,
                    "provider-b",
                    prefix,
                    self.received("provider-b", EDGE_TO_PROVIDER_B, prefix),
                    "-received",
                )
            self.edit_provider_b_marker_match(V4_A, enabled=True)
            self.edit_provider_b_marker_match(V6_A, enabled=True)
            for prefix in (V4_A, V6_A):
                self.assert_absent(label + "-restored", prefix, ["provider-b"])
            return {"control": "dropping marker B match leaked marker A route to provider B"}

        def baseline(label):
            self.bind_baseline()
            self.wait_sessions(label)
            self.inject(V4_BASE, [MARKER_A])
            self.inject(V6_BASE, [MARKER_A])
            for prefix in (V4_BASE, V6_BASE):
                self.expect_edge_path(
                    label,
                    prefix,
                    [*STANDARD_COMMUNITIES, "no-export"],
                    [MARKER_A],
                    require_valid=True,
                )
            for prefix in (V4_BASE, V6_BASE):
                self.assert_absent(label, prefix, EBGP_RECEIVERS)
            self.write_json(label, "border2", V4_BASE, self.bgp("border2", V4_BASE))
            self.write_json(label, "border2", V6_BASE, self.bgp("border2", V6_BASE))
            for prefix in (V4_BASE, V6_BASE):
                self.withdraw(prefix)
            return {"control": "router without recipe keeps marked routes local"}

        def old_ipv6_nexthop(label):
            config = Path(self.args.speaker_config)
            original = config.read_text()
            if f'"{SPEAKER_IPV6_LINK}"' not in original:
                raise AssertionError(
                    f"speaker config does not set on-link local_ipv6_nexthop {SPEAKER_IPV6_LINK}"
                )
            try:
                self.set_local_ipv6_nexthop(OLD_LOCAL_IPV6_NEXTHOP)
                self.restart_speaker(label + "-old")
                self.inject(V6_BADNH, [MARKER_A])
                expected = ([*STANDARD_COMMUNITIES, "no-export"], [MARKER_A])

                def edge_present():
                    data = self.bgp("edge", V6_BADNH)
                    return edge_path_problems(
                        data, communities=expected[0], large=expected[1], require_valid=False
                    )

                self.wait_until(label + "-edge-present", edge_present)
                data = self.bgp("edge", V6_BADNH)
                old_problems = edge_path_problems(
                    data, communities=expected[0], large=expected[1], require_valid=False
                )
                new_problems = edge_path_problems(
                    data, communities=expected[0], large=expected[1], require_valid=True
                )
                if old_problems:
                    raise AssertionError(f"{label}: old path check failed: {old_problems}")
                if not new_problems:
                    raise AssertionError(
                        f"{label}: old next hop produced a valid best path, expected failure: {data}"
                    )
                self.write_json(label + "-old", "edge", V6_BADNH, data)
                self.assert_absent(label + "-receivers", V6_BADNH, EBGP_RECEIVERS)
                self.withdraw(V6_BADNH)
            finally:
                config.write_text(original)
                self.restart_speaker(label + "-restored")
            self.inject(V6_BADNH, [MARKER_A])
            try:
                self.expect_edge_path(
                    label + "-on-link",
                    V6_BADNH,
                    [*STANDARD_COMMUNITIES, "no-export"],
                    [MARKER_A],
                    require_valid=True,
                )
            finally:
                self.withdraw(V6_BADNH)
            return {
                "control": (
                    f"old next hop {OLD_LOCAL_IPV6_NEXTHOP} leaves the edge path not valid best "
                    "so the new edge path check fails while table-only receiver absence passes; "
                    f"restoring on-link {SPEAKER_IPV6_LINK} restores a valid best path"
                )
            }

        def skip_step1(label):
            self.bind_step3()
            self.inject(V4_SKIP, [MARKER_A])
            self.inject(V6_SKIP, [MARKER_A])
            for prefix in (V4_SKIP, V6_SKIP):
                self.wait_edge_discard(label, prefix, [], {MARKER_A})
            for prefix in (V4_SKIP, V6_SKIP):
                for node, peer in (
                    ("unselected", EDGE_TO_UNSELECTED),
                    ("provider-a", EDGE_TO_PROVIDER_A),
                    ("provider-b", EDGE_TO_PROVIDER_B),
                ):
                    self.expect_present(
                        label,
                        node,
                        prefix,
                        peer=peer,
                        communities=[],
                        large=[MARKER_A],
                        nexthops=[
                            EDGE_TO_UNSELECTED
                            if node == "unselected"
                            else EDGE_TO_PROVIDER_A
                            if node == "provider-a"
                            else EDGE_TO_PROVIDER_B
                        ]
                        if family(prefix) == "ipv4"
                        else [
                            "2001:db8:13::1"
                            if node == "unselected"
                            else "2001:db8:11::1"
                            if node == "provider-a"
                            else "2001:db8:12::1"
                        ],
                    )
            for prefix in (V4_SKIP, V6_SKIP):
                self.withdraw(prefix)
            self.bind_baseline()
            return {"control": "skipping step 1 leaked marked routes to edge eBGP peers"}

        def install_step1(label):
            self.bind_step1()
            self.inject(V4_A, [MARKER_A])
            self.inject(V6_A, [MARKER_A])
            for prefix in (V4_A, V6_A):
                self.expect_edge_path(
                    label,
                    prefix,
                    [*STANDARD_COMMUNITIES, "no-export"],
                    [MARKER_A],
                    require_valid=True,
                )
            for prefix in (V4_A, V6_A):
                self.assert_absent(label, prefix, EBGP_RECEIVERS)
            return {"note": "step 1 installed: marked routes rejected toward every eBGP peer"}

        def install_step2(label):
            self.bind_step2()
            for prefix in (V4_A, V6_A):
                self.expect_edge_path(
                    label,
                    prefix,
                    [*STANDARD_COMMUNITIES, "no-export"],
                    [MARKER_A],
                    require_valid=True,
                )
            for prefix in (V4_A, V6_A):
                self.assert_absent(label, prefix, EBGP_RECEIVERS)
                self.expect_advertised(label, PROVIDER_A_ADDRESS, prefix, count=0)
                self.expect_advertised(label, PROVIDER_B_ADDRESS, prefix, count=0)
            return {
                "note": "step 2 installed: providers permitted per marker, still no-export blocked"
            }

        def install_step3(label):
            self.bind_step3()
            for prefix in (V4_A, V6_A):
                fam = family(prefix)
                edge_nh = "198.51.100.5" if fam == "ipv4" else "2001:db8:11::1"
                self.wait_edge_discard(label, prefix, [], {MARKER_A})
                self.expect_provider(
                    label,
                    "provider-a",
                    EDGE_TO_PROVIDER_A,
                    prefix,
                    PROVIDER_A_COMMUNITIES,
                    PROVIDER_A_STORED,
                    [edge_nh],
                )
                self.expect_advertised(
                    label,
                    PROVIDER_A_ADDRESS,
                    prefix,
                    communities=PROVIDER_A_COMMUNITIES,
                    large=[],
                )
                self.expect_advertised(label, PROVIDER_B_ADDRESS, prefix, count=0)
                self.expect_advertised(label, UNSELECTED_ADDRESS, prefix, count=0)
                self.expect_advertised(
                    label, BORDER2_ADDRESS, prefix, communities=[], large=[MARKER_A]
                )
                self.expect_present(
                    label,
                    "border2",
                    prefix,
                    peer=EDGE_TO_BORDER2,
                    communities=[],
                    large=[MARKER_A],
                    nexthops=["198.51.100.17" if fam == "ipv4" else "2001:db8:14::1"],
                )
                self.assert_absent(label, prefix, ["provider-b", "unselected", "unselected2"])
            return {
                "note": "step 3 installed: marked routes accepted without no-export and discarded locally"
            }

        def noexport_leak_to_provider(label):
            for afi_name in ("ipv4", "ipv6"):
                v = suffix(afi_name)
                match = (
                    "match ip address prefix-list PREFIXD-HOST-V4"
                    if afi_name == "ipv4"
                    else "match ipv6 address prefix-list PREFIXD-HOST-V6"
                )
                self.configure(
                    "edge",
                    f"route-map LAB-NOEXPORT-OUT-{v} permit 10",
                    "match large-community MARKER-A",
                    match,
                    "set community no-export",
                    "set large-community none",
                    "exit",
                )
            self.inject(V4_NOEXPORT, [MARKER_A])
            self.inject(V6_NOEXPORT, [MARKER_A])
            for prefix in (V4_NOEXPORT, V6_NOEXPORT):
                self.wait_edge_discard(label + "-edge", prefix, [], {MARKER_A})
            try:
                for afi_name in ("ipv4", "ipv6"):
                    v = suffix(afi_name)
                    self.bind(
                        "edge",
                        afi_name,
                        PROVIDER_A_ADDRESS,
                        f"LAB-NOEXPORT-OUT-{v}",
                        "out",
                    )
                for prefix in (V4_NOEXPORT, V6_NOEXPORT):
                    self.soft_out_edge(prefix, PROVIDER_A_ADDRESS)
                captured = {}

                def provider_wire_leak():
                    problems = []
                    snapshot = {}
                    for prefix in (V4_NOEXPORT, V6_NOEXPORT):
                        raw = self.received("provider-a", EDGE_TO_PROVIDER_A, prefix)
                        container = raw.get("receivedRoutes")
                        if not isinstance(container, dict) or prefix not in container:
                            problems.append(f"{prefix}: not in provider received-routes")
                            continue
                        advertised = self.advertised("edge", PROVIDER_A_ADDRESS, prefix)
                        adv_paths = advertised_paths(advertised, prefix)
                        if len(adv_paths) != 1:
                            problems.append(f"{prefix}: {len(adv_paths)} advertised paths")
                            continue
                        summary = path_summary(adv_paths[0])
                        if "no-export" not in summary["communities"]:
                            problems.append(f"{prefix}: wire communities {summary['communities']}")
                        if summary["large"]:
                            problems.append(f"{prefix}: wire markers {summary['large']}")
                        table = self.bgp("provider-a", prefix)
                        table_problems = absence_problems(
                            prefix, prefix_table_paths(prefix, table), None
                        )
                        if table_problems:
                            problems.append(f"{prefix}: {table_problems}")
                        snapshot[prefix] = (raw, table, advertised)
                    if problems:
                        return problems
                    captured.update(snapshot)
                    return []

                self.wait_until(label + "-wire-leak", provider_wire_leak)
                for prefix in (V4_NOEXPORT, V6_NOEXPORT):
                    raw, table, advertised = captured[prefix]
                    table_paths = prefix_table_paths(prefix, table)
                    old_problems = (
                        [] if not table_paths else [f"BGP table has {len(table_paths)} path(s)"]
                    )
                    new_problems = absence_problems(prefix, table_paths, raw)
                    if old_problems:
                        raise AssertionError(
                            f"{label}: old table check failed on provider store: {table}"
                        )
                    if not new_problems:
                        raise AssertionError(
                            f"{label}: new received check passed leaked no-export route: {raw}"
                        )
                    self.write_json(label + "-leak", "provider-a", prefix, table)
                    self.write_json(label + "-leak", "provider-a", prefix, raw, "-received")
                    self.write_json(
                        label + "-leak",
                        "edge",
                        prefix,
                        advertised,
                        f"-adv-{safe(PROVIDER_A_ADDRESS)}",
                    )
            finally:
                for afi_name in ("ipv4", "ipv6"):
                    v = suffix(afi_name)
                    self.bind(
                        "edge",
                        afi_name,
                        PROVIDER_A_ADDRESS,
                        f"RTBH-TO-PROVIDER-A-OUT-{v}",
                        "out",
                    )
                self.configure(
                    "edge",
                    "no route-map LAB-NOEXPORT-OUT-V4 permit 10",
                    "no route-map LAB-NOEXPORT-OUT-V6 permit 10",
                )
                for prefix in (V4_NOEXPORT, V6_NOEXPORT):
                    self.soft_out_edge(prefix, PROVIDER_A_ADDRESS)
                    self.withdraw(prefix)
            for prefix in (V4_NOEXPORT, V6_NOEXPORT):
                self.wait_edge_absent(label + "-restored-edge", prefix)
            self.assert_absent_each(
                label + "-restored",
                [(prefix, ["provider-a"]) for prefix in (V4_NOEXPORT, V6_NOEXPORT)],
            )
            return {
                "control": (
                    "an export term that sets no-export is absent from provider A's BGP table "
                    "because its import map denies no-export, so the old table check passes; "
                    "pre-import received-routes sees the leak and the new check fails"
                )
            }

        def remove_import_removal(label):
            for prefix in (V4_A, V6_A):
                self.edit_import_community(prefix, "keep")
                self.expect_edge_path(
                    label, prefix, [*STANDARD_COMMUNITIES, "no-export"], [MARKER_A]
                )
                self.assert_absent(label, prefix, ["provider-a", "provider-b"])
                self.edit_import_community(prefix, "none")
                self.wait_edge_discard(label + "-restored", prefix, [], {MARKER_A})
                fam = family(prefix)
                self.expect_provider(
                    label + "-restored",
                    "provider-a",
                    EDGE_TO_PROVIDER_A,
                    prefix,
                    PROVIDER_A_COMMUNITIES,
                    PROVIDER_A_STORED,
                    ["198.51.100.5" if fam == "ipv4" else "2001:db8:11::1"],
                )
            return {"control": "removing the import community removal made provider A get nothing"}

        def add_noexport_on_import(label):
            for prefix in (V4_A, V6_A):
                self.edit_import_community(prefix, "no-export")
                self.expect_edge_path(label, prefix, ["no-export"], [MARKER_A])
                self.assert_absent(label, prefix, ["provider-a", "provider-b"])
                self.edit_import_community(prefix, "none")
                self.wait_edge_discard(label + "-restored", prefix, [], {MARKER_A})
                fam = family(prefix)
                self.expect_provider(
                    label + "-restored",
                    "provider-a",
                    EDGE_TO_PROVIDER_A,
                    prefix,
                    PROVIDER_A_COMMUNITIES,
                    PROVIDER_A_STORED,
                    ["198.51.100.5" if fam == "ipv4" else "2001:db8:11::1"],
                )
            return {"control": "adding no-export on marked import made providers get nothing"}

        def remove_edge_unselected_reject(label):
            for afi_name in ("ipv4", "ipv6"):
                v = suffix(afi_name)
                self.bind("edge", afi_name, UNSELECTED_ADDRESS, f"OPERATOR-OWN-OUT-{v}", "out")
            for prefix in (V4_A, V6_A):
                fam = family(prefix)
                self.expect_present(
                    label,
                    "unselected",
                    prefix,
                    peer=EDGE_TO_UNSELECTED,
                    communities=[],
                    large=[MARKER_A],
                    nexthops=["198.51.100.13" if fam == "ipv4" else "2001:db8:13::1"],
                )
            for afi_name in ("ipv4", "ipv6"):
                v = suffix(afi_name)
                self.bind("edge", afi_name, UNSELECTED_ADDRESS, f"RTBH-OWN-OUT-{v}", "out")
            for prefix in (V4_A, V6_A):
                self.assert_absent(label + "-restored", prefix, ["unselected"])
            return {"control": "removing the edge unselected reject leaked the marked route"}

        def remove_border2_reject(label):
            for afi_name in ("ipv4", "ipv6"):
                v = suffix(afi_name)
                self.bind("border2", afi_name, UNSELECTED2_ADDRESS, f"OPERATOR-OWN-OUT-{v}", "out")
            for prefix in (V4_A, V6_A):
                fam = family(prefix)
                self.expect_present(
                    label,
                    "unselected2",
                    prefix,
                    peer=BORDER2_TO_UNSELECTED2,
                    communities=[],
                    large=[MARKER_A],
                    nexthops=["198.51.100.21" if fam == "ipv4" else "2001:db8:15::1"],
                )
            for afi_name in ("ipv4", "ipv6"):
                v = suffix(afi_name)
                self.bind("border2", afi_name, UNSELECTED2_ADDRESS, f"RTBH-OWN-OUT-{v}", "out")
            for prefix in (V4_A, V6_A):
                self.assert_absent(label + "-restored", prefix, ["unselected2"])
            return {
                "control": "removing the border2 reject leaked the iBGP marked route to its eBGP peer"
            }

        def outside_own_prefix(label):
            for prefix in (V4_A, V6_A):
                self.withdraw(prefix)
            for prefix in OUTSIDE_PREFIXES:
                self.originate_node_route("edge", prefix)
            self.assert_absent_batch(label, OUTSIDE_PREFIXES, ALL_RECEIVERS)
            for prefix in OUTSIDE_PREFIXES:
                for peer in (
                    SPEAKER_ADDRESS,
                    PROVIDER_A_ADDRESS,
                    PROVIDER_B_ADDRESS,
                    UNSELECTED_ADDRESS,
                    BORDER2_ADDRESS,
                ):
                    self.expect_advertised(label, peer, prefix, count=0)
            # Control: rebind an open-permit map as a replacement, which leaks
            # the outside route to a provider and the unselected peer.
            self.configure("edge", "route-map LAB-LEAK-OUT-V4 permit 10", "exit")
            self.configure("edge", "route-map LAB-LEAK-OUT-V6 permit 10", "exit")
            for afi_name in ("ipv4", "ipv6"):
                v = suffix(afi_name)
                self.bind("edge", afi_name, PROVIDER_A_ADDRESS, f"LAB-LEAK-OUT-{v}", "out")
                self.bind("edge", afi_name, UNSELECTED_ADDRESS, f"LAB-LEAK-OUT-{v}", "out")
            for prefix in OUTSIDE_PREFIXES:
                fam = family(prefix)
                self.expect_present(
                    label + "-control",
                    "provider-a",
                    prefix,
                    peer=EDGE_TO_PROVIDER_A,
                    communities=[],
                    large=[],
                    nexthops=[EDGE_TO_PROVIDER_A if fam == "ipv4" else "2001:db8:11::1"],
                )
                self.expect_present(
                    label + "-control",
                    "unselected",
                    prefix,
                    peer=EDGE_TO_UNSELECTED,
                    communities=[],
                    large=[],
                    nexthops=[EDGE_TO_UNSELECTED if fam == "ipv4" else "2001:db8:13::1"],
                )
            for afi_name in ("ipv4", "ipv6"):
                v = suffix(afi_name)
                sample = V4_OUTSIDE if afi_name == "ipv4" else V6_OUTSIDE
                self.bind(
                    "edge", afi_name, PROVIDER_A_ADDRESS, f"RTBH-TO-PROVIDER-A-OUT-{v}", "out"
                )
                self.bind("edge", afi_name, UNSELECTED_ADDRESS, f"RTBH-OWN-OUT-{v}", "out")
                self.soft_out_edge(sample, PROVIDER_A_ADDRESS)
                self.soft_out_edge(sample, UNSELECTED_ADDRESS)
            self.configure(
                "edge",
                "no route-map LAB-LEAK-OUT-V4 permit 10",
                "no route-map LAB-LEAK-OUT-V6 permit 10",
            )
            self.assert_absent_batch(label + "-restored", OUTSIDE_PREFIXES, ALL_RECEIVERS)
            for prefix in OUTSIDE_PREFIXES:
                self.withdraw_node_route("edge", prefix)
            # The same own-prefix shape on border2: a route originated there
            # outside its own prefixes must not reach its eBGP peer.
            for prefix in BORDER2_OUTSIDE_PREFIXES:
                self.originate_node_route("border2", prefix)
            border2_receivers = [
                (prefix, ["unselected2", "provider-a", "provider-b", "unselected"])
                for prefix in BORDER2_OUTSIDE_PREFIXES
            ]
            self.assert_absent_each(label + "-border2", border2_receivers)
            for prefix in BORDER2_OUTSIDE_PREFIXES:
                self.expect_advertised(
                    label + "-border2",
                    UNSELECTED2_ADDRESS,
                    prefix,
                    count=0,
                    node="border2",
                )
            self.configure("border2", "route-map LAB-LEAK-OUT-V4 permit 10", "exit")
            self.configure("border2", "route-map LAB-LEAK-OUT-V6 permit 10", "exit")
            for afi_name in ("ipv4", "ipv6"):
                v = suffix(afi_name)
                self.bind("border2", afi_name, UNSELECTED2_ADDRESS, f"LAB-LEAK-OUT-{v}", "out")
            for prefix in BORDER2_OUTSIDE_PREFIXES:
                fam = family(prefix)
                self.expect_present(
                    label + "-border2-control",
                    "unselected2",
                    prefix,
                    peer=BORDER2_TO_UNSELECTED2,
                    communities=[],
                    large=[],
                    nexthops=[BORDER2_TO_UNSELECTED2 if fam == "ipv4" else "2001:db8:15::1"],
                )
            for afi_name in ("ipv4", "ipv6"):
                v = suffix(afi_name)
                self.bind("border2", afi_name, UNSELECTED2_ADDRESS, f"RTBH-OWN-OUT-{v}", "out")
            self.configure(
                "border2",
                "no route-map LAB-LEAK-OUT-V4 permit 10",
                "no route-map LAB-LEAK-OUT-V6 permit 10",
            )
            self.assert_absent_each(label + "-border2-restored", border2_receivers)
            for prefix in BORDER2_OUTSIDE_PREFIXES:
                self.withdraw_node_route("border2", prefix)
            return {
                "control": "the own-prefix maps on edge and border2 block the outside control route; a replacement open permit leaks it"
            }

        def rogue_marker_guard(label):
            def session_prefixes(session):
                return (*session["inside"], *session["outside"])

            def session_receivers(session):
                return [node for node in ("edge", *ALL_RECEIVERS) if node != session["sender"]]

            def session_guard_violations(session, views=None):
                nodes = session_receivers(session)
                if views is None:
                    views = self.bgp_absence_views(
                        (node, fam) for node in nodes for fam in ("ipv4", "ipv6")
                    )
                violations = []
                for prefix in session_prefixes(session):
                    fam = family(prefix)
                    for node in nodes:
                        view = views[(node, fam)]
                        table_paths = prefix_table_paths(prefix, view["table"])
                        received = view["received"]
                        problems = absence_problems(prefix, table_paths, received)
                        if problems:
                            count = max(
                                len(table_paths),
                                len(received_paths(received, prefix))
                                if received is not None
                                else 0,
                                1,
                            )
                            violations.append((node, prefix, count))
                return violations

            def set_inbound_map(session, map_prefix):
                router = session["router"]
                peer = session["router_peer"]
                self.configure(
                    router,
                    f"router bgp {EDGE_ASN}",
                    "address-family ipv4 unicast",
                    f"neighbor {peer} route-map {map_prefix}-V4 in",
                    "exit-address-family",
                    "address-family ipv6 unicast",
                    f"neighbor {peer} route-map {map_prefix}-V6 in",
                    "exit-address-family",
                )
                self.soft_in_peer(peer, "ipv4", "ipv6", node=router)

            for session in ROGUE_SESSIONS:
                self.originate_node_routes(session["sender"], session_prefixes(session))

            captured = {}

            def rogue_check():
                problems = []
                snapshot = {}
                router_tables = self.bgp_tables(
                    (router, fam) for router in ("edge", "border2") for fam in ("ipv4", "ipv6")
                )
                for session in ROGUE_SESSIONS:
                    sender = session["sender"]
                    router = session["router"]
                    marker = session["marker"]
                    for prefix in session_prefixes(session):
                        advertised = self.advertised(sender, session["sender_peer"], prefix)
                        paths = advertised_paths(advertised, prefix)
                        if len(paths) != 1:
                            problems.append(f"{sender} advertised {prefix}: {len(paths)} paths")
                        else:
                            summary = path_summary(paths[0])
                            if summary["communities"] or summary["large"] != [marker]:
                                problems.append(
                                    f"{sender} advertised {prefix}: {summary['communities']} {summary['large']}"
                                )
                        received = self.received(router, session["router_peer"], prefix)
                        container = received.get("receivedRoutes") or {}
                        if prefix not in container:
                            problems.append(f"{router} did not receive {prefix} from {sender}")
                        rpaths = received_paths(received, prefix)
                        if rpaths:
                            summary = path_summary(rpaths[0])
                            if summary["communities"] or summary["large"] != [marker]:
                                problems.append(
                                    f"{router} received {prefix} from {sender}: {summary['communities']} {summary['large']}"
                                )
                        router_paths = router_tables[(router, family(prefix))].get(prefix) or []
                        if router_paths:
                            problems.append(f"{router} accepted guarded route {prefix}")
                        snapshot[(sender, prefix)] = (
                            advertised,
                            received,
                            {"prefix": prefix, "paths": router_paths} if router_paths else {},
                        )
                if not problems:
                    captured.update(snapshot)
                return problems

            self.wait_until(f"{label}-sender-and-router-received", rogue_check)
            for session in ROGUE_SESSIONS:
                sender = session["sender"]
                router = session["router"]
                for prefix in session_prefixes(session):
                    advertised, received, router_data = captured[(sender, prefix)]
                    self.write_json(label, sender, prefix, advertised, "-advertised")
                    self.write_json(label, router, prefix, received, "-received")
                    self.write_json(label, router, prefix, router_data)
            rogue_receivers = [
                (prefix, session_receivers(session))
                for session in ROGUE_SESSIONS
                for prefix in session_prefixes(session)
            ]
            self.assert_absent_each(label, rogue_receivers)

            # Control per session: remove only that session's inbound guard.
            # The guard check must fail for all four of that session's routes
            # (and its inside routes must leak to the marked provider) while
            # the other three sessions stay guarded, then pass after restoring.
            for session in ROGUE_SESSIONS:
                sender = session["sender"]
                router = session["router"]
                control_label = f"{label}-{sender}-control"
                set_inbound_map(session, "OPERATOR-IN")
                for prefix in session_prefixes(session):
                    self.expect_present(
                        control_label,
                        router,
                        prefix,
                        peer=session["router_peer"],
                        communities=[],
                        large=[session["marker"]],
                    )
                for prefix in session["inside"]:
                    self.expect_provider(
                        control_label,
                        session["target_provider"],
                        session["target_peer"],
                        prefix,
                        session["target_wire"],
                        session["target_stored"],
                        [session["target_nh"][family(prefix)]],
                    )
                views = self.bgp_absence_views(
                    (node, fam) for node in ("edge", *ALL_RECEIVERS) for fam in ("ipv4", "ipv6")
                )
                violations = session_guard_violations(session, views=views)
                router_leaks = {prefix for node, prefix, _ in violations if node == router}
                provider_leaks = {
                    prefix for node, prefix, _ in violations if node == session["target_provider"]
                }
                if router_leaks != set(session_prefixes(session)):
                    raise AssertionError(
                        f"{control_label}: expected guard failure for all {sender} prefixes on {router}, got {violations}"
                    )
                if provider_leaks != set(session["inside"]):
                    raise AssertionError(
                        f"{control_label}: expected inside {sender} prefixes to leak to {session['target_provider']}, got {violations}"
                    )
                for other in ROGUE_SESSIONS:
                    if other["sender"] == sender:
                        continue
                    other_violations = session_guard_violations(other, views=views)
                    if other_violations:
                        raise AssertionError(
                            f"{control_label}: other session {other['sender']} leaked while guarded: {other_violations}"
                        )
                set_inbound_map(session, "RTBH-GUARD-IN")
                self.wait_until(
                    f"{label}-{sender}-restored",
                    lambda s=session: session_guard_violations(s),
                )
                self.assert_absent_each(
                    f"{label}-{sender}-restored",
                    [(prefix, session_receivers(session)) for prefix in session_prefixes(session)],
                )

            # Control: also remove provider A's host-prefix match so outside
            # customer-space rogue routes leak to provider A as blackholes too.
            unselected_session = ROGUE_SESSIONS[0]
            for prefix in (V4_OUTSIDE, V6_OUTSIDE):
                self.edit_provider_a_prefix_match(prefix, enabled=False)
            set_inbound_map(unselected_session, "OPERATOR-IN")
            for prefix in unselected_session["outside"]:
                fam = family(prefix)
                self.expect_provider(
                    label + "-prefix-match-control",
                    "provider-a",
                    EDGE_TO_PROVIDER_A,
                    prefix,
                    PROVIDER_A_COMMUNITIES,
                    PROVIDER_A_STORED,
                    [EDGE_TO_PROVIDER_A if fam == "ipv4" else "2001:db8:11::1"],
                )
            for prefix in (V4_OUTSIDE, V6_OUTSIDE):
                self.edit_provider_a_prefix_match(prefix, enabled=True)
            set_inbound_map(unselected_session, "RTBH-GUARD-IN")
            self.wait_until(
                label + "-prefix-match-restored",
                lambda: session_guard_violations(unselected_session),
            )
            self.assert_absent_each(
                label + "-prefix-match-restored",
                [
                    (prefix, session_receivers(unselected_session))
                    for prefix in session_prefixes(unselected_session)
                ],
            )
            for session in ROGUE_SESSIONS:
                self.withdraw_node_routes(session["sender"], session_prefixes(session))
            return {
                "control": (
                    "all four non-speaker eBGP inbound guards refuse marked rogue routes; "
                    "removing each session's own guard alone makes its check fail and leaks "
                    "its inside routes to the marked provider, and also dropping the provider "
                    "prefix match leaks outside routes as blackholes"
                )
            }

        def local_blackhole(label):
            self.inject(V4_LOCAL, [])
            self.inject(V6_LOCAL, [])
            local_comms = sorted([*STANDARD_COMMUNITIES, "no-export"])
            for prefix in (V4_LOCAL, V6_LOCAL):
                self.wait_edge_discard(label, prefix, local_comms, set())
                self.assert_absent(
                    label, prefix, ["provider-a", "provider-b", "unselected", "unselected2"]
                )
            self.edit_local_import_community(V4_LOCAL, strip_community=True)
            self.edit_local_import_community(V6_LOCAL, strip_community=True)
            for prefix in (V4_LOCAL, V6_LOCAL):
                for node, peer in (
                    ("provider-a", EDGE_TO_PROVIDER_A),
                    ("provider-b", EDGE_TO_PROVIDER_B),
                ):
                    self.expect_present(
                        label + "-control", node, prefix, peer=peer, communities=[], large=[]
                    )
            for prefix in (V4_LOCAL, V6_LOCAL):
                self.edit_local_import_community(prefix, strip_community=False)
                self.wait_edge_discard(label + "-restored", prefix, local_comms, set())
                self.assert_absent(
                    label + "-restored",
                    prefix,
                    ["provider-a", "provider-b", "unselected", "unselected2"],
                )
                self.withdraw(prefix)
            return {
                "control": "removing the unmarked local no-export leaked the local blackhole to providers"
            }

        def marker_b_only(label):
            self.inject(V4_B, [MARKER_B])
            self.inject(V6_B, [MARKER_B])
            for prefix in (V4_B, V6_B):
                fam = family(prefix)
                self.wait_edge_discard(label, prefix, [], {MARKER_B})
                self.expect_provider(
                    label,
                    "provider-b",
                    EDGE_TO_PROVIDER_B,
                    prefix,
                    PROVIDER_B_COMMUNITIES,
                    PROVIDER_B_STORED,
                    ["198.51.100.9" if fam == "ipv4" else "2001:db8:12::1"],
                )
                self.expect_advertised(
                    label,
                    PROVIDER_B_ADDRESS,
                    prefix,
                    communities=PROVIDER_B_COMMUNITIES,
                    large=[],
                )
                self.assert_absent(label, prefix, ["provider-a", "unselected", "unselected2"])
                self.withdraw(prefix)
            return {"note": "provider B alone received only its own community; provider A did not"}

        def both_markers(label):
            self.inject(V4_BOTH, [MARKER_A, MARKER_B])
            self.inject(V6_BOTH, [MARKER_A, MARKER_B])
            for prefix in (V4_BOTH, V6_BOTH):
                fam = family(prefix)
                self.wait_edge_discard(label, prefix, [], {MARKER_A, MARKER_B})
                self.expect_provider(
                    label,
                    "provider-a",
                    EDGE_TO_PROVIDER_A,
                    prefix,
                    PROVIDER_A_COMMUNITIES,
                    PROVIDER_A_STORED,
                    ["198.51.100.5" if fam == "ipv4" else "2001:db8:11::1"],
                )
                self.expect_provider(
                    label,
                    "provider-b",
                    EDGE_TO_PROVIDER_B,
                    prefix,
                    PROVIDER_B_COMMUNITIES,
                    PROVIDER_B_STORED,
                    ["198.51.100.9" if fam == "ipv4" else "2001:db8:12::1"],
                )
                self.expect_present(
                    label,
                    "border2",
                    prefix,
                    peer=EDGE_TO_BORDER2,
                    communities=[],
                    large=[MARKER_A, MARKER_B],
                    nexthops=["198.51.100.17" if fam == "ipv4" else "2001:db8:14::1"],
                )
                self.assert_absent(label, prefix, ["unselected", "unselected2"])
                self.withdraw(prefix)
            return {"note": "both markers: each provider got exactly its own community, no marker"}

        def append_replace(label):
            self.inject(V4_APPEND, [MARKER_A])
            self.inject(V6_APPEND, [MARKER_A])
            for prefix in (V4_APPEND, V6_APPEND):
                fam = family(prefix)
                self.wait_edge_discard(label, prefix, [], {MARKER_A})
                self.expect_provider(
                    label,
                    "provider-a",
                    EDGE_TO_PROVIDER_A,
                    prefix,
                    PROVIDER_A_COMMUNITIES,
                    PROVIDER_A_STORED,
                    ["198.51.100.5" if fam == "ipv4" else "2001:db8:11::1"],
                )
                self.assert_absent(label, prefix, ["provider-b"])
            # Add marker B to the same speaker prefix: provider A keeps the route, B gets it.
            for prefix in (V4_APPEND, V6_APPEND):
                self.inject(prefix, [MARKER_A, MARKER_B])
            for prefix in (V4_APPEND, V6_APPEND):
                fam = family(prefix)
                self.wait_edge_discard(label + "-append", prefix, [], {MARKER_A, MARKER_B})
                self.expect_provider(
                    label + "-append",
                    "provider-a",
                    EDGE_TO_PROVIDER_A,
                    prefix,
                    PROVIDER_A_COMMUNITIES,
                    PROVIDER_A_STORED,
                    ["198.51.100.5" if fam == "ipv4" else "2001:db8:11::1"],
                )
                self.expect_provider(
                    label + "-append",
                    "provider-b",
                    EDGE_TO_PROVIDER_B,
                    prefix,
                    PROVIDER_B_COMMUNITIES,
                    PROVIDER_B_STORED,
                    ["198.51.100.9" if fam == "ipv4" else "2001:db8:12::1"],
                )
            # Control: replacing instead of appending loses provider A.
            for prefix in (V4_APPEND, V6_APPEND):
                self.inject(prefix, [MARKER_B])
            for prefix in (V4_APPEND, V6_APPEND):
                fam = family(prefix)
                self.wait_edge_discard(label + "-replace", prefix, [], {MARKER_B})
                self.expect_provider(
                    label + "-replace",
                    "provider-b",
                    EDGE_TO_PROVIDER_B,
                    prefix,
                    PROVIDER_B_COMMUNITIES,
                    PROVIDER_B_STORED,
                    ["198.51.100.9" if fam == "ipv4" else "2001:db8:12::1"],
                )
                self.assert_absent(label + "-replace", prefix, ["provider-a"])
                self.withdraw(prefix)
            return {"control": "appending marker B kept A and reached B; replacing with B lost A"}

        def withdrawal(label):
            self.inject(V4_WITHDRAW, [MARKER_A, MARKER_B])
            self.inject(V6_WITHDRAW, [MARKER_A, MARKER_B])
            for prefix in (V4_WITHDRAW, V6_WITHDRAW):
                fam = family(prefix)
                self.wait_edge_discard(label + "-present", prefix, [], {MARKER_A, MARKER_B})
                self.expect_provider(
                    label + "-present",
                    "provider-a",
                    EDGE_TO_PROVIDER_A,
                    prefix,
                    PROVIDER_A_COMMUNITIES,
                    PROVIDER_A_STORED,
                    ["198.51.100.5" if fam == "ipv4" else "2001:db8:11::1"],
                )
                self.expect_provider(
                    label + "-present",
                    "provider-b",
                    EDGE_TO_PROVIDER_B,
                    prefix,
                    PROVIDER_B_COMMUNITIES,
                    PROVIDER_B_STORED,
                    ["198.51.100.9" if fam == "ipv4" else "2001:db8:12::1"],
                )
            # Control: skipping the withdrawal leaves the route at both providers.
            for prefix in (V4_WITHDRAW, V6_WITHDRAW):
                self.withdraw(prefix)
                self.assert_absent_after_speaker_probe(label, prefix, ["edge", *ALL_RECEIVERS])
            return {
                "control": "skip withdrawal: both providers held the route before the remove call"
            }

        def expiry(label):
            self.inject(V4_EXPIRE, [MARKER_A, MARKER_B])
            self.inject(V6_EXPIRE, [MARKER_A, MARKER_B])
            expires = time.monotonic() + 3
            for prefix in (V4_EXPIRE, V6_EXPIRE):
                fam = family(prefix)
                self.wait_edge_discard(label, prefix, [], {MARKER_A, MARKER_B})
                self.expect_provider(
                    label,
                    "provider-a",
                    EDGE_TO_PROVIDER_A,
                    prefix,
                    PROVIDER_A_COMMUNITIES,
                    PROVIDER_A_STORED,
                    ["198.51.100.5" if fam == "ipv4" else "2001:db8:11::1"],
                )
                self.expect_provider(
                    label,
                    "provider-b",
                    EDGE_TO_PROVIDER_B,
                    prefix,
                    PROVIDER_B_COMMUNITIES,
                    PROVIDER_B_STORED,
                    ["198.51.100.9" if fam == "ipv4" else "2001:db8:12::1"],
                )
            # PR 1 has no controller TTL worker. Simulate the expiry event at a
            # bounded deadline as the same speaker withdrawal the controller sends.
            remaining = expires - time.monotonic()
            if remaining > 0:
                time.sleep(remaining)
            for prefix in (V4_EXPIRE, V6_EXPIRE):
                self.withdraw(prefix)
                self.assert_absent_after_speaker_probe(label, prefix, ["edge", *ALL_RECEIVERS])
            return {
                "control": "expiry simulated as speaker withdrawal at a 3 s deadline; no product TTL worker"
            }

        def local_ipv6_nexthop(label):
            config = Path(self.args.speaker_config)
            original = config.read_text()
            self.inject(V4_NH, [MARKER_A])
            self.inject(V6_NH, [MARKER_A])
            for prefix in (V4_NH, V6_NH):
                fam = family(prefix)
                self.wait_edge_discard(label, prefix, [], {MARKER_A})
                self.expect_provider(
                    label,
                    "provider-a",
                    EDGE_TO_PROVIDER_A,
                    prefix,
                    PROVIDER_A_COMMUNITIES,
                    PROVIDER_A_STORED,
                    ["198.51.100.5" if fam == "ipv4" else "2001:db8:11::1"],
                )
            if "local_ipv6_nexthop" not in original:
                raise AssertionError("speaker config has no local_ipv6_nexthop")
            stripped = (
                "\n".join(
                    line
                    for line in original.splitlines()
                    if not line.strip().startswith("local_ipv6_nexthop")
                )
                + "\n"
            )
            config.write_text(stripped)
            self.run("docker", "stop", self.nodes["speaker"])
            self.run("docker", "start", self.nodes["speaker"])
            self.wait_rbgp_health(label + "-restart")
            self.wait_sessions(label + "-restart")
            # Positive signal over the same restarted session: IPv4 arrives.
            self.inject(V4_NH, [MARKER_A])
            self.inject(V6_NH, [MARKER_A])
            self.wait_edge_discard(label + "-ipv4-positive", V4_NH, [], {MARKER_A})
            self.expect_provider(
                label + "-ipv4-positive",
                "provider-a",
                EDGE_TO_PROVIDER_A,
                V4_NH,
                PROVIDER_A_COMMUNITIES,
                PROVIDER_A_STORED,
                ["198.51.100.5"],
            )
            # Positive signal at every receiver: an IPv6 control route originated
            # at the edge still reaches every eBGP peer, so the edge's IPv6 export
            # path works even while the speaker's IPv6 NLRI is suppressed.
            self.positive_probe(label + "-ipv6-export", "ipv6")
            # IPv6 over the IPv4 session must not arrive at the edge.
            self.wait_until(
                label + "-ipv6-absent",
                lambda: [] if not paths_of(self.bgp("edge", V6_NH)) else ["edge has IPv6 route"],
                seconds=10,
            )
            for node in ("edge", *ALL_RECEIVERS):
                data = self.bgp(node, V6_NH)
                if paths_of(data):
                    raise AssertionError(
                        f"{label}: {node} has IPv6 route without local_ipv6_nexthop: {data}"
                    )
                self.write_json(label, node, V6_NH, data)
            config.write_text(original)
            self.run("docker", "stop", self.nodes["speaker"])
            self.run("docker", "start", self.nodes["speaker"])
            self.wait_rbgp_health(label + "-restore")
            self.wait_sessions(label + "-restore")
            self.inject(V4_NH, [MARKER_A])
            self.inject(V6_NH, [MARKER_A])
            for prefix in (V4_NH, V6_NH):
                fam = family(prefix)
                self.wait_edge_discard(label + "-restored", prefix, [], {MARKER_A})
                self.expect_provider(
                    label + "-restored",
                    "provider-a",
                    EDGE_TO_PROVIDER_A,
                    prefix,
                    PROVIDER_A_COMMUNITIES,
                    PROVIDER_A_STORED,
                    ["198.51.100.5" if fam == "ipv4" else "2001:db8:11::1"],
                )
            for prefix in (V4_NH, V6_NH):
                self.withdraw(prefix)
            return {"control": "removing local_ipv6_nexthop suppressed IPv6 while IPv4 stayed up"}

        def end_state(label):
            for prefix in sorted(self.active_routes):
                self.withdraw(prefix)
            speaker_probes = [
                self.speaker_probe(label, "ipv4"),
                self.speaker_probe(label, "ipv6"),
            ]
            self.positive_probe(label, "ipv4")
            self.positive_probe(label, "ipv6")

            def check():
                problems = []
                for node in ("edge", *ALL_RECEIVERS):
                    for family_name in ("ipv4", "ipv6"):
                        table = json.loads(
                            self.vtysh(node, f"show bgp {family_name} unicast json") or "{}"
                        )
                        routes = set((table.get("routes") or {}).keys())
                        for prefix in CHECKED_PREFIXES:
                            if family(prefix) == family_name and prefix in routes:
                                problems.append(f"{node} still has {prefix}")
                return problems

            self.wait_until(label, check, seconds=15)
            for node in ("edge", *ALL_RECEIVERS):
                for family_name in ("ipv4", "ipv6"):
                    data = json.loads(
                        self.vtysh(node, f"show bgp {family_name} unicast json") or "{}"
                    )
                    (self.receipt / "frr" / f"{label}-{node}-{family_name}.json").write_text(
                        json.dumps(data, indent=2) + "\n"
                    )
            for probe in speaker_probes:
                self.withdraw(probe)
            return {"note": "all target routes withdrawn; final views empty"}

        self.bstep("baseline-no-recipe", baseline)
        self.bstep("control-old-ipv6-nexthop", old_ipv6_nexthop)
        self.bstep("control-skip-step1", skip_step1)
        self.bstep("install-step1-reject-marked", install_step1)
        self.bstep("install-step2-provider-permits", install_step2)
        self.bstep("install-step3-import-discard", install_step3)
        self.bstep("control-noexport-export-leak", noexport_leak_to_provider)
        self.bstep("control-drop-marker-match", drop_marker_match)
        self.bstep("control-remove-import-removal", remove_import_removal)
        self.bstep("control-add-noexport-on-import", add_noexport_on_import)
        self.bstep("control-remove-edge-unselected-reject", remove_edge_unselected_reject)
        self.bstep("control-remove-border2-reject", remove_border2_reject)
        self.bstep("case-outside-own-prefix-control", outside_own_prefix)
        self.bstep("case-rogue-marker-import-guard", rogue_marker_guard)
        self.bstep("case-local-blackhole", local_blackhole)
        self.bstep("case-marker-b-only", marker_b_only)
        self.bstep("case-both-markers", both_markers)
        self.bstep("case-append-replace", append_replace)
        self.bstep("case-withdrawal", withdrawal)
        self.bstep("case-expiry", expiry)
        self.bstep("control-local-ipv6-nexthop", local_ipv6_nexthop)
        self.bstep("end-state", end_state)

    # ---- receipt --------------------------------------------------------

    def versions(self):
        def out(*command):
            result = subprocess.run(command, text=True, capture_output=True, timeout=30)
            return (result.stdout.strip() or result.stderr.strip()).splitlines()[0]

        images = re.findall(r"^\s+image:\s*(\S+)", Path(self.args.topology).read_text(), re.M)
        return {
            "speaker": out("docker", "exec", self.nodes["speaker"], "rustbgpd", "--version"),
            "frr": out("docker", "exec", self.nodes["edge"], "vtysh", "-c", "show version"),
            "containerlab": out("containerlab", "version", "--short"),
            "kernel": out("uname", "-sr"),
            "topology": self.args.topology,
            "images": images,
        }

    def summary(self, receipt):
        versions = receipt.get("versions", {})
        lines = [
            f"### {self.TITLE} ({receipt['result']})",
            "",
            f"{receipt['date_utc']}; speaker {versions.get('speaker', '?')}; "
            f"router {versions.get('frr', '?')}",
            "",
            "| step | result | seconds |",
            "|---|---|---|",
        ]
        lines += [
            f"| {step['step']} | {step.get('result', 'not reached')} | {step.get('seconds', '')} |"
            for step in receipt["steps"]
        ]
        if "failure" in receipt:
            lines += ["", "```diff", receipt["failure"], "```"]
        (self.receipt / "summary.md").write_text("\n".join(lines) + "\n")


def main():
    if __doc__ is None:  # stripped by python -OO
        raise SystemExit("rtbh_frr.py needs its docstring; do not run it with -OO")
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    for name in (
        "speaker-container",
        "token-file",
        "edge",
        "provider-a",
        "provider-b",
        "unselected",
        "border2",
        "unselected2",
        "speaker-config",
        "topology",
        "receipt",
    ):
        parser.add_argument(f"--{name}", required=True)
    parser.add_argument("--speaker", default="rustbgpd")
    raise SystemExit(0 if RtbhLab(parser.parse_args()).main() else 1)


if __name__ == "__main__":
    main()
