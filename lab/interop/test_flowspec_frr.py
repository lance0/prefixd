#!/usr/bin/env python3
"""Negative controls for the FRR FlowSpec oracle, on FRR 10.7.1 output.

Runs without a lab: python3 -m unittest discover -s lab/interop -p 'test_*.py'
"""

import json
import unittest

from flowspec_frr import (
    SIX_DESTINATION_CHUNKS,
    SIX_DESTINATION_PORTS,
    SPLIT_RATE_BPS,
    diff,
    ordered,
    parse_frr,
    rule,
)

PATH = (
    '{"valid":true,"bestpath":true,"selectionReason":"First path received","pathFrom":"external",'
    '"to":"%s","proto":"= %d ","dstp":"%s","weight":0,"peerId":"10.0.0.1","path":"65010","origin":"IGP"}'
)


def frr_ports(ports):
    """FRR's list spelling: `= 53 ` for one port, `= 53 , = 123 ` for several."""
    values = [ports] if isinstance(ports, int) else list(ports)
    return " , ".join(f"= {port}" for port in values) + " "


def table(*routes, total=None):
    body = ",".join(
        f'"to {to} proto = {proto}  dstp = {port} /12": [{PATH % (to, proto, frr_ports(port))}]'
        for to, proto, port in routes
    )
    count = len(routes) if total is None else total
    return f'{{"routes": {{ {body} }}, "totalRoutes": {count}, "totalPaths": {count}}}'


def detail(*routes):
    return "\n".join(
        json.dumps(
            [
                {"to": to, "proto": f"= {proto} ", "dstp": frr_ports(port)},
                {"ecomlist": action},
                {"time": "00:00:01"},
            ],
            indent=2,
        )
        for to, proto, port, action in routes
    )


POLICE = ("203.0.113.20/32", 6, 80)
DISCARD = ("203.0.113.10/32", 17, 53)
EXPECTED = [
    rule("ipv4", "203.0.113.20/32", 6, 80, 1_000_000),
    rule("ipv4", "203.0.113.10/32", 17, 53, 0),
]


def observed(police_action="FS:rate 1000000.000000", **table_args):
    return parse_frr(
        "ipv4",
        table(POLICE, DISCARD, **table_args),
        detail((*POLICE, police_action), (*DISCARD, "FS:rate 0.000000")),
    )


SPLIT_CHUNKS = [list(chunk) for chunk in SIX_DESTINATION_CHUNKS]
SPLIT_RATE_BYTES = SPLIT_RATE_BPS // 8
SPLIT_VICTIM_V4 = "203.0.113.70/32"
SPLIT_VICTIM_V6 = "2001:db8:113::70/128/off 0"
SPLIT_EXPECTED_V4 = [
    rule("ipv4", SPLIT_VICTIM_V4, 17, chunk, SPLIT_RATE_BYTES) for chunk in SPLIT_CHUNKS
]
SPLIT_EXPECTED_V6 = [
    rule("ipv6", SPLIT_VICTIM_V6, 17, chunk, SPLIT_RATE_BYTES) for chunk in SPLIT_CHUNKS
]


def observed_split(chunks=SPLIT_CHUNKS, rates=None, family="ipv4", victim=SPLIT_VICTIM_V4):
    rates = rates or [SPLIT_RATE_BYTES] * len(chunks)
    return parse_frr(
        family,
        table(*((victim, 17, chunk) for chunk in chunks)),
        detail(
            *(
                (victim, 17, chunk, f"FS:rate {rate:.6f}")
                for chunk, rate in zip(chunks, rates, strict=True)
            )
        ),
    )


class OracleTests(unittest.TestCase):
    def test_exact_rules_match(self):
        self.assertEqual(observed(), ordered(EXPECTED))
        self.assertEqual(diff(EXPECTED, observed()), "")

    def test_empty_table(self):
        self.assertEqual(parse_frr("ipv6", table(), ""), [])

    def test_ipv6_destination_keeps_offset_spelling(self):
        to = "2001:db8:113::10/128/off 0"
        got = parse_frr("ipv6", table((to, 17, 53)), detail((to, 17, 53, "FS:rate 0.000000")))
        self.assertEqual(got, [rule("ipv6", to, 17, 53, 0)])

    def test_wrong_action_or_match_is_a_diff(self):
        for mutate in (
            lambda r: r.update(action="FS:rate 0.000000"),
            lambda r: r.update(proto="=17"),
            lambda r: r.update(dstp="=443"),
            lambda r: r.update(to="203.0.113.21/32"),
            lambda r: r.update(family="ipv6"),
        ):
            wanted = [dict(r) for r in EXPECTED]
            mutate(wanted[0])
            with self.subTest(wanted=wanted[0]):
                self.assertNotEqual(ordered(wanted), observed())
                self.assertIn("-", diff(wanted, observed()))

    def test_missing_or_extra_rule_is_a_diff(self):
        self.assertNotEqual(ordered(EXPECTED[:1]), observed())
        self.assertNotEqual(
            ordered([*EXPECTED, rule("ipv4", "203.0.113.30/32", 17, 123, 625_000)]), observed()
        )

    def test_six_destination_ports_match_5_plus_1(self):
        for family, victim, expected in (
            ("ipv4", SPLIT_VICTIM_V4, SPLIT_EXPECTED_V4),
            ("ipv6", SPLIT_VICTIM_V6, SPLIT_EXPECTED_V6),
        ):
            with self.subTest(family=family):
                got = observed_split(family=family, victim=victim)
                self.assertEqual(got, ordered(expected))
                self.assertEqual(diff(expected, got), "")

    def test_missing_split_rule_is_a_diff(self):
        for family, victim, expected in (
            ("ipv4", SPLIT_VICTIM_V4, SPLIT_EXPECTED_V4),
            ("ipv6", SPLIT_VICTIM_V6, SPLIT_EXPECTED_V6),
        ):
            with self.subTest(family=family):
                got = observed_split(chunks=SPLIT_CHUNKS[:1], family=family, victim=victim)
                self.assertNotEqual(got, ordered(expected))
                self.assertIn("-", diff(expected, got))

    def test_unsplit_six_destination_ports_are_rejected(self):
        unsplit = sorted(SIX_DESTINATION_PORTS)
        got = parse_frr(
            "ipv4",
            table((SPLIT_VICTIM_V4, 17, unsplit)),
            detail((SPLIT_VICTIM_V4, 17, unsplit, "FS:rate 625000.000000")),
        )
        self.assertNotEqual(got, ordered(SPLIT_EXPECTED_V4))
        self.assertIn("-", diff(SPLIT_EXPECTED_V4, got))

    def test_wrong_split_rates_are_a_diff(self):
        full_rate = 5_000_000 // 8
        for rates in (
            [full_rate, full_rate],
            [SPLIT_RATE_BYTES, full_rate],
            [full_rate, SPLIT_RATE_BYTES],
            [0, 0],
        ):
            with self.subTest(rates=rates):
                got = observed_split(rates=rates)
                self.assertNotEqual(got, ordered(SPLIT_EXPECTED_V4))
                self.assertIn("-", diff(SPLIT_EXPECTED_V4, got))

    def test_wrong_split_terms_are_a_diff(self):
        for chunks in (
            [[53, 123, 161, 389], [443, 5353]],
            [[53, 123, 161, 389, 5353], [443]],
            [[53, 123, 161, 389], [443, 5354]],
        ):
            with self.subTest(chunks=chunks):
                got = observed_split(chunks=chunks)
                self.assertNotEqual(got, ordered(SPLIT_EXPECTED_V4))
                self.assertIn("-", diff(SPLIT_EXPECTED_V4, got))

    def test_split_table_and_detail_views_must_agree(self):
        split_table = table(
            (SPLIT_VICTIM_V4, 17, SPLIT_CHUNKS[0]),
            (SPLIT_VICTIM_V4, 17, SPLIT_CHUNKS[1]),
        )
        unsplit_detail = detail(
            (SPLIT_VICTIM_V4, 17, sorted(SIX_DESTINATION_PORTS), "FS:rate 312500.000000")
        )
        with self.assertRaises(AssertionError):
            parse_frr("ipv4", split_table, unsplit_detail)

    def test_inconsistent_frr_views_are_rejected(self):
        with self.assertRaises(AssertionError):
            observed(total=3)
        with self.assertRaises(AssertionError):
            parse_frr("ipv4", table(POLICE), detail((*DISCARD, "FS:rate 0.000000")))
        not_best = table(POLICE).replace('"bestpath":true', '"bestpath":false')
        with self.assertRaises(AssertionError):
            parse_frr("ipv4", not_best, detail((*POLICE, "FS:rate 1000000.000000")))
        other_peer = table(POLICE).replace('"peerId":"10.0.0.1"', '"peerId":"10.0.0.9"')
        with self.assertRaises(AssertionError):
            parse_frr("ipv4", other_peer, detail((*POLICE, "FS:rate 1000000.000000")))


if __name__ == "__main__":
    unittest.main()
