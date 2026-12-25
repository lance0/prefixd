"""Negative controls for the prefixd upstream blackhole lab."""

import unittest

import rtbh_frr as router
from rtbh_prefixd_frr import (
    BOTH,
    A,
    B,
    check_event,
    check_intent,
    check_local,
    check_refusal,
    check_repair,
    local_present,
    session_down,
)


class UpstreamTests(unittest.TestCase):
    def test_wrong_provider_or_marker_in_reply(self):
        for prefix in (router.V4_A, router.V6_A):
            row = {
                "action_type": "blackhole",
                "dst_prefix": prefix,
                "blackhole": {
                    "next_hop": router.SPEAKER_NEXTHOPS[router.family(prefix)],
                    "communities": router.STANDARD_COMMUNITIES,
                },
                "upstreams": [{"name": A, "selected": True}, {"name": B, "selected": False}],
            }
            check_intent(row, prefix, (A,))
            with self.assertRaises(AssertionError):
                check_intent(row, prefix, BOTH)
            with self.assertRaises(AssertionError):
                check_intent(row, prefix, ())
            row["blackhole"]["large_communities"] = [router.MARKER_A]
            with self.assertRaises(AssertionError):
                check_intent(row, prefix, (A,))

    def test_detector_must_keep_the_same_rule(self):
        check_event({"status": "covered", "mitigation_ids": ["first"]}, "ban", "first")
        check_event({"status": "rule_kept", "kept_mitigation_ids": ["first"]}, "unban", "first")
        for action, reply in (
            ("ban", {"status": "extended", "mitigation_ids": ["first"]}),
            ("unban", {"status": "rule_kept", "kept_mitigation_ids": ["other"]}),
            ("unban", {"status": "withdrawn", "mitigation_ids": ["first"]}),
        ):
            with self.assertRaises(AssertionError):
                check_event(reply, action, "first")

    def test_stale_route_or_unrelated_repair_cannot_pass(self):
        check_repair(0, 1, ["created", "created"])
        for after, outcomes in (
            (0, ["created", "created"]),
            (1, ["created"]),
            (1, ["created", "failed"]),
        ):
            with self.assertRaises(AssertionError):
                check_repair(0, after, outcomes)

    def test_same_status_wrong_refusal(self):
        code = "untested_provider_confirmation_required"
        check_refusal({"code": code, "details": {"providers": [B]}}, code)
        with self.assertRaises(AssertionError):
            check_refusal({"code": code, "details": {"providers": [A]}}, code)
        with self.assertRaises(AssertionError):
            check_refusal({"code": "invalid_blackhole"}, "ttl_out_of_bounds")

    def test_missing_or_live_session_is_not_down(self):
        self.assertTrue(session_down(["Idle", "Idle"]))
        for states in ([], [None], ["Idle", "Established"]):
            self.assertFalse(session_down(states))

    def test_repaired_route_requires_both_markers_and_live_lease(self):
        route = {
            "prefix": router.V4_BOTH,
            "next_hop": "192.0.2.66",
            "communities": ["64500:666", "BLACKHOLE"],
            "large_communities": [router.MARKER_A, router.MARKER_B],
            "lease": {"remaining_ms": 45000},
        }
        check_local(route, router.V4_BOTH, BOTH)
        for defect in (
            {"lease": {"remaining_ms": 0}},
            {"large_communities": [router.MARKER_A]},
            {"next_hop": "192.0.2.1"},
        ):
            with self.assertRaises(AssertionError):
                check_local(route | defect, router.V4_BOTH, BOTH)

    def test_missing_speaker_view_is_not_withdrawal(self):
        self.assertFalse(local_present([], router.V4_A))
        self.assertTrue(local_present([{"prefix": router.V4_A}], router.V4_A))
        for data in (None, {}, [{"prefix": router.V4_LOCAL}]):
            with self.assertRaises(AssertionError):
                local_present(data, router.V4_A)
