"""Negative controls for the prefixd upstream blackhole lab."""

import unittest

import rtbh_frr as router
from rtbh_prefixd_frr import (
    BOTH,
    A,
    B,
    check_edge_loss,
    check_event,
    check_intent,
    check_lapse,
    check_local,
    check_outage_loss,
    check_refusal,
    check_repair,
    dropped_packets,
    local_present,
    negotiated_hold,
    negotiated_restart,
    record_state,
    session_down,
    state_problems,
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
                "upstreams": [
                    {
                        "name": A,
                        "selected": True,
                        "state": "unknown",
                        "warning": "Not checked yet.",
                    },
                    {"name": B, "selected": False, "state": "not_selected"},
                ],
            }
            check_intent(row, prefix, (A,))
            with self.assertRaises(AssertionError):
                check_intent(row, prefix, BOTH)
            with self.assertRaises(AssertionError):
                check_intent(row, prefix, ())
            row["blackhole"]["large_communities"] = [router.MARKER_A]
            with self.assertRaises(AssertionError):
                check_intent(row, prefix, (A,))

    def test_display_needs_the_sent_and_the_left_out_provider(self):
        def row(a, b):
            return {"upstreams": [{"name": A, "state": a}, {"name": B, "state": b}]}

        sent, out = "sent_to_edge_router", "not_selected"
        self.assertEqual(state_problems(row(sent, out), (A,)), [])
        self.assertEqual(state_problems(row(sent, sent), BOTH), [])
        for a, b in (("unknown", out), ("waiting_for_session", out), (sent, sent), (out, sent)):
            self.assertTrue(state_problems(row(a, b), (A,)), (a, b))
        self.assertTrue(state_problems({"upstreams": [{"name": A, "selected": True}]}, (A,)))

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

    def test_negotiated_hold_not_configured_hold(self):
        peer = {
            "bgpState": "Established",
            "bgpTimerConfiguredHoldTimeMsecs": 90000,
            "bgpTimerHoldTimeMsecs": 30000,
        }
        self.assertEqual(negotiated_hold(peer), 30)
        with self.assertRaises(AssertionError):
            negotiated_hold(peer | {"bgpState": "Idle"})
        with self.assertRaises(AssertionError):
            negotiated_hold(peer | {"bgpTimerHoldTimeMsecs": 0})

    def test_silent_edge_loss_uses_received_restart_timer(self):
        for no_gr, mode, seconds in ((True, "Disable", 0), (False, "Restart", 47)):
            peer = {
                "gracefulRestartInfo": {
                    "remoteGrMode": mode,
                    "timers": {"configuredRestartTimer": 120, "receivedRestartTimer": seconds},
                }
            }
            restart = negotiated_restart(peer, no_gr)
            self.assertEqual(restart, seconds)
            check_edge_loss(30 + seconds + 1, 30, restart)
            with self.assertRaisesRegex(AssertionError, "edge first absent"):
                check_edge_loss(30 + seconds + 4, 30, restart)
            with self.assertRaises(AssertionError):
                negotiated_restart(peer, not no_gr)

    def test_restart_retention_fails_without_gr(self):
        check_edge_loss(134.726, 30, 120)
        with self.assertRaises(AssertionError):
            check_edge_loss(134.726, 30, 0)
        with self.assertRaises(AssertionError):
            check_edge_loss(None, 30, 120)

    def test_session_outage_requires_every_provider_within_limit(self):
        check_outage_loss({A: 12, B: 44}, 60)
        for times in ({A: 12, B: None}, {A: 12}, {A: 12, B: 60.01}):
            with self.assertRaisesRegex(AssertionError, B):
                check_outage_loss(times, 60)

    def test_session_notice_uses_first_change_not_last_retry(self):
        timeline = []
        for elapsed, state in [
            (0, "Established"),
            (21, "Established"),
            (22, "Idle"),
            (23, "Active"),
            (28, "Active"),
        ]:
            record_state(timeline, state, elapsed)
        self.assertEqual(
            timeline,
            [
                {"state": "Established", "seconds": 0},
                {"state": "Idle", "seconds": 22},
                {"state": "Active", "seconds": 23},
            ],
        )
        with self.assertRaises(AssertionError):
            record_state(timeline, None, 30)

    def test_filter_requires_actual_drops(self):
        def rule(action, drops):
            return {
                "options": {
                    "actions": [{"control_action": {"type": action}, "stats": {"drops": drops}}]
                }
            }

        self.assertEqual(dropped_packets([{"kind": "flower"}, rule("pass", 7), rule("drop", 0)]), 0)
        self.assertEqual(dropped_packets([rule("drop", 3), rule("drop", 1)]), 4)

    def test_lapse_requires_every_view_before_deadline(self):
        times = {"speaker": 59, "edge": 60, A: 60, B: 61}
        check_lapse(times, 90)
        for node in times:
            for elapsed in (None, 90.01):
                with self.assertRaisesRegex(AssertionError, node):
                    check_lapse(times | {node: elapsed}, 90)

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
