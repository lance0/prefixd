#!/usr/bin/env python3
"""Negative controls for the FRR upstream-blackhole recipe oracle, on FRR 10.7.1 shapes.

Runs without a lab: python3 -m unittest discover -s lab/interop -p 'test_*.py'
"""

import copy
import unittest

from rtbh_frr import (
    BLACKHOLE,
    MARKER_A,
    MARKER_B,
    classify_discard,
    edge_absent_problems,
    path_problems,
    received_paths,
    routes_problems,
)

V4 = "203.0.113.50/32"
V6 = "2001:db8:113::50/128"


def path(
    communities=("65535:666", "no-export"),
    large=(),
    peer="198.51.100.5",
    valid=True,
    nexthop="198.51.100.5",
    fib=False,
):
    result = {
        "valid": valid,
        "bestpath": {"overall": valid},
        "peer": {"peerId": peer},
        "community": {"string": " ".join(communities), "list": list(communities)},
        "nexthops": [{"ip": nexthop, "afi": "ipv4", "accessible": True, "used": True}],
    }
    if large:
        result["largeCommunity"] = {"string": " ".join(large), "list": list(large)}
    return result


def discard_bgp(*, large=(MARKER_A,), communities=()):
    return {
        "prefix": V4,
        "paths": [
            path(
                communities=communities,
                large=large,
                peer="198.51.100.1",
                nexthop="192.0.2.1",
            )
        ],
    }


def discard_rib(blackhole=True):
    if blackhole:
        hops = [
            {"ip": "192.0.2.1", "afi": "ipv4", "active": True, "weight": 1},
            {
                "flags": 3,
                "fib": True,
                "unreachable": True,
                "blackhole": True,
                "active": True,
                "resolver": True,
                "weight": 1,
            },
        ]
    else:
        hops = [
            {
                "fib": True,
                "ip": "198.51.100.1",
                "afi": "ipv4",
                "interfaceName": "eth1",
                "active": True,
                "weight": 1,
            }
        ]
    return {
        V4: [
            {
                "prefix": V4,
                "protocol": "bgp",
                "selected": True,
                "installed": True,
                "nexthops": hops,
            }
        ]
    }


KERNEL_DISCARD = [{"type": "blackhole", "dst": "203.0.113.50", "protocol": "bgp"}]
KERNEL_VIA_LINK = [
    {"dst": "203.0.113.50", "gateway": "198.51.100.1", "dev": "eth1", "protocol": "bgp"}
]


class PathOracleTests(unittest.TestCase):
    def test_provider_stored_path_accepts_expected_communities(self):
        self.assertEqual(
            path_problems(
                path(),
                peer="198.51.100.5",
                communities=[BLACKHOLE, "no-export"],
                large=[],
                nexthops=["198.51.100.5"],
            ),
            [],
        )

    def test_no_export_on_wire_is_detected_as_extra_community(self):
        raw = {
            "receivedRoutes": {
                V4: {"paths": [path(communities=("blackhole", "noExport"))]},
            }
        }
        problems = routes_problems(raw, prefix=V4, communities=[BLACKHOLE], large=[])
        self.assertTrue(any("communities" in problem for problem in problems), problems)

    def test_marker_on_provider_path_is_detected(self):
        problems = path_problems(
            path(large=[MARKER_A]),
            peer="198.51.100.5",
            communities=[BLACKHOLE, "no-export"],
            large=[],
        )
        self.assertTrue(any("large communities" in problem for problem in problems), problems)

    def test_wrong_provider_community_is_detected(self):
        problems = path_problems(
            path(communities=("64503:666",)),
            peer="198.51.100.5",
            communities=[BLACKHOLE, "no-export"],
            large=[],
        )
        self.assertTrue(any("communities" in problem for problem in problems), problems)

    def test_wrong_peer_and_invalid_path_are_detected(self):
        for bad in (
            path(peer="198.51.100.9"),
            path(valid=False),
        ):
            with self.subTest(bad=bad):
                problems = path_problems(bad, peer="198.51.100.5")
                self.assertTrue(problems, bad)

    def test_duplicate_or_missing_path_is_detected(self):
        one = path()
        self.assertTrue(routes_problems({"paths": [one, copy.deepcopy(one)]}))
        self.assertTrue(routes_problems({"paths": []}))
        self.assertEqual(routes_problems({"paths": []}, count=0), [])

    def test_received_view_parser_requires_prefix_entry(self):
        data = {"receivedRoutes": {V4: {"paths": [path()]}}}
        self.assertEqual(len(received_paths(data, V4)), 1)
        self.assertEqual(received_paths(data, V6), [])


class DiscardOracleTests(unittest.TestCase):
    def test_discard(self):
        state, problems = classify_discard(
            V4,
            discard_bgp(),
            discard_rib(),
            KERNEL_DISCARD,
            communities=[],
            large={MARKER_A},
        )
        self.assertEqual((state, problems), ("discard", []))

    def test_absent(self):
        self.assertEqual(
            classify_discard(V4, {}, {}, [], communities=[], large={MARKER_A})[0],
            "absent",
        )
        self.assertEqual(edge_absent_problems(V4, {}, {}, []), [])

    def test_only_kernel_or_only_zebra_fails_absent(self):
        uninstalled_zebra = discard_rib()
        uninstalled_zebra[V4][0]["selected"] = False
        uninstalled_zebra[V4][0]["installed"] = False
        for name, views in (
            ("kernel-discard-only", ({}, {}, KERNEL_DISCARD)),
            ("kernel-link-only", ({}, {}, KERNEL_VIA_LINK)),
            ("zebra-installed-only", ({}, discard_rib(), [])),
            ("zebra-uninstalled-only", ({}, uninstalled_zebra, [])),
            ("bgp-only", (discard_bgp(), {}, [])),
        ):
            with self.subTest(name=name):
                state, _ = classify_discard(V4, *views, communities=[], large=set())
                self.assertNotEqual(state, "absent")
                problems = edge_absent_problems(V4, *views)
                self.assertTrue(problems, name)

    def test_marker_or_community_mismatch_is_detected(self):
        for large in ((), (MARKER_A, MARKER_B)):
            with self.subTest(large=large):
                state, problems = classify_discard(
                    V4,
                    discard_bgp(large=large),
                    discard_rib(),
                    KERNEL_DISCARD,
                    communities=[],
                    large={MARKER_A},
                )
                self.assertEqual(state, "other")
                self.assertTrue(problems)
        state, problems = classify_discard(
            V4,
            discard_bgp(communities=("blackhole",)),
            discard_rib(),
            KERNEL_DISCARD,
            communities=[],
            large={MARKER_A},
        )
        self.assertEqual(state, "other")
        self.assertTrue(any("communities" in problem for problem in problems), problems)

    def test_route_map_removed_is_not_discard(self):
        state, problems = classify_discard(
            V4,
            discard_bgp(),
            discard_rib(blackhole=False),
            KERNEL_VIA_LINK,
            communities=[],
            large={MARKER_A},
        )
        self.assertEqual(state, "other")
        self.assertTrue(any("FIB next hops" in problem for problem in problems), problems)
        self.assertTrue(any("kernel routes" in problem for problem in problems), problems)

    def test_non_blackhole_kernel_route_is_not_discard(self):
        state, _ = classify_discard(
            V4,
            discard_bgp(),
            discard_rib(),
            KERNEL_VIA_LINK,
            communities=[],
            large={MARKER_A},
        )
        self.assertEqual(state, "other")

    def test_each_view_is_required(self):
        for views in (
            (discard_bgp(), discard_rib(), []),
            (discard_bgp(), {}, KERNEL_DISCARD),
            ({}, discard_rib(), KERNEL_DISCARD),
        ):
            with self.subTest(views=views):
                state, _ = classify_discard(V4, *views, communities=[], large={MARKER_A})
                self.assertEqual(state, "other")

    def test_uninstalled_zebra_route_is_not_discard(self):
        table = discard_rib()
        table[V4][0]["installed"] = False
        state, _ = classify_discard(
            V4,
            discard_bgp(),
            table,
            KERNEL_DISCARD,
            communities=[],
            large={MARKER_A},
        )
        self.assertEqual(state, "other")


if __name__ == "__main__":
    unittest.main()
