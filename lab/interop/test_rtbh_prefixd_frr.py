"""Negative controls for the prefixd upstream blackhole lab."""

import unittest

import rtbh_frr as router
import test_rtbh_frr as views
from rtbh_prefixd_frr import (
    BOTH,
    A,
    B,
    PrefixdLab,
    change_request,
    check_change_reply,
    check_conflict,
    check_continuity,
    check_detail_unchanged,
    check_edge_loss,
    check_end_kept,
    check_event,
    check_gone_after,
    check_intent,
    check_lapse,
    check_lease_generation,
    check_local,
    check_no_repair,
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

    def test_change_reply_keeps_id_and_end_relation(self):
        before = {
            "mitigation_id": "mid-1",
            "dst_prefix": router.V4_A,
            "created_at": "2026-12-26T00:00:00Z",
            "updated_at": "2026-12-26T00:00:01Z",
            "expires_at": "2026-12-26T00:10:00Z",
        }

        def reply(**changes):
            row = {
                "mitigation_id": "mid-1",
                "action_type": "blackhole",
                "dst_prefix": router.V4_A,
                "blackhole": {
                    "next_hop": router.SPEAKER_NEXTHOPS["ipv4"],
                    "communities": router.STANDARD_COMMUNITIES,
                },
                "status": "active",
                "created_at": before["created_at"],
                "updated_at": "2026-12-26T00:00:02Z",
                "expires_at": "2026-12-26T00:02:00Z",
                "upstreams": [
                    {"name": A, "selected": True},
                    {"name": B, "selected": False},
                ],
            }
            row.update(changes)
            return row

        check_change_reply(reply(), before, (A,), "earlier")
        check_change_reply(reply(expires_at="2026-12-26T00:20:00Z"), before, (A,), "later")
        check_change_reply(reply(expires_at=before["expires_at"]), before, (A,), "same")
        for defect in (
            {"mitigation_id": "mid-2"},
            {"created_at": "2026-12-26T00:00:01Z"},
            {"status": "withdrawn"},
            {"announcement_outcome": "unconfirmed"},
            {"updated_at": before["updated_at"]},
        ):
            with self.assertRaises(AssertionError):
                check_change_reply(reply(**defect), before, (A,), "earlier")
        with self.assertRaises(AssertionError):
            check_change_reply(reply(expires_at="2026-12-26T00:20:00Z"), before, (A,), "earlier")
        with self.assertRaises(AssertionError):
            check_change_reply(reply(), before, BOTH, "earlier")

    def test_stale_change_requires_lifetime_conflict_code(self):
        check_conflict({"code": "conflict_lifetime_state"})
        for reply in ({}, {"code": "conflict"}, {"code": "validation_failed"}):
            with self.assertRaises(AssertionError):
                check_conflict(reply)

    def test_detail_unchanged_compares_intent_and_selection_not_display_state(self):
        base = {
            "mitigation_id": "mid-1",
            "status": "active",
            "action_type": "blackhole",
            "dst_prefix": router.V4_A,
            "victim_ip": "203.0.113.50",
            "reason": "interop",
            "blackhole": {"next_hop": "192.0.2.66"},
            "created_at": "2026-12-26T00:00:00Z",
            "updated_at": "2026-12-26T00:00:02Z",
            "expires_at": "2026-12-26T00:02:00Z",
            "upstreams": [
                {"name": A, "selected": True, "state": "unknown"},
                {"name": B, "selected": True, "state": "unknown"},
            ],
        }
        check_detail_unchanged(base, dict(base))
        display_moved = base | {
            "upstreams": [
                {"name": A, "selected": True, "state": "sent_to_edge_router"},
                {"name": B, "selected": True, "state": "sent_to_edge_router"},
            ]
        }
        check_detail_unchanged(base, display_moved)
        for field, value in (
            ("updated_at", "2026-12-26T00:00:03Z"),
            ("expires_at", "2026-12-26T00:03:00Z"),
            ("status", "withdrawn"),
            ("blackhole", {"next_hop": "192.0.2.1"}),
        ):
            with self.assertRaises(AssertionError):
                check_detail_unchanged(base, base | {field: value})
        changed_selection = base | {
            "upstreams": [
                {"name": A, "selected": True},
                {"name": B, "selected": False},
            ]
        }
        with self.assertRaises(AssertionError):
            check_detail_unchanged(base, changed_selection)

    def test_repair_counter_must_not_move_during_change(self):
        check_no_repair(7, 7)
        for before, after in ((7, 8), (8, 7), (0, 1)):
            with self.assertRaises(AssertionError):
                check_no_repair(before, after)

    def test_change_lease_generation_keeps_both_halves(self):
        def route(incarnation="42", sequence=3):
            return {
                "lease": {
                    "generation": {"incarnation": incarnation, "sequence": sequence},
                    "remaining_ms": 1000,
                }
            }

        self.assertEqual(check_lease_generation(route(), route(), route()), ("42", 3))
        for later in (route("43", 3), route("42", 4)):
            with self.assertRaises(AssertionError):
                check_lease_generation(route(), later)
        with self.assertRaises(AssertionError):
            check_lease_generation(route())
        for defect in (
            {"lease": {"remaining_ms": 1}},
            {"lease": {"generation": None}},
            {"lease": {"generation": {"incarnation": 42, "sequence": 3}}},
            {"lease": {"generation": {"incarnation": "42", "sequence": 0}}},
            {"lease": {"generation": {"incarnation": "42", "sequence": True}}},
        ):
            with self.assertRaises(AssertionError):
                check_lease_generation(route(), route() | defect)

    def test_change_continuity_requires_edge_throughout_and_a_once_gained(self):
        samples = [
            {"seconds": 0.0, "edge": True, A: False},
            {"seconds": 0.3, "edge": True, A: True},
            {"seconds": 0.6, "edge": True, A: True},
        ]
        check_continuity(samples, always=("edge",), gaining=(A,))
        for defect in (
            [],
            [{"seconds": 0.0, "edge": False, A: True}],
            [{"seconds": 0.0, "edge": True, A: False}],
            [{"seconds": 0.0, "edge": True, A: True}, {"seconds": 0.3, "edge": True, A: False}],
            [{"seconds": 0.0, "edge": True}],
            [{"edge": True, A: True}],
        ):
            with self.assertRaises(AssertionError):
                check_continuity(defect, always=("edge",), gaining=(A,))

    def test_change_sample_needs_an_installed_discard_and_a_valid_path(self):
        class Fake:
            def edge_discard_views(self, prefix):
                return self.edge

            def bgp(self, node, prefix):
                return self.table

        lab = Fake()
        for large in ((views.MARKER_A,), (views.MARKER_A, views.MARKER_B)):
            bgp = views.discard_bgp(large=large)
            lab.edge = (bgp, views.discard_rib(), views.KERNEL_DISCARD)
            self.assertTrue(PrefixdLab.route_present(lab, "edge", views.V4))
            for lost in ((bgp, {}, []), (bgp, views.discard_rib(), []), ({}, {}, [])):
                lab.edge = lost
                self.assertFalse(PrefixdLab.route_present(lab, "edge", views.V4))
        lab.table = {"paths": [views.path()]}
        self.assertTrue(PrefixdLab.route_present(lab, A, views.V4))
        for table in ({}, {"paths": [views.path(valid=False)]}):
            lab.table = table
            self.assertFalse(PrefixdLab.route_present(lab, A, views.V4))

    def test_new_end_window_and_after_end_check(self):
        check_end_kept(100, 120, 110)
        for checked in (100, 99, 120, 121):
            with self.assertRaises(AssertionError):
                check_end_kept(100, 120, checked)
        with self.assertRaises(AssertionError):
            check_end_kept(120, 100, 110)
        check_gone_after(120, 121)
        for checked in (119, 120):
            with self.assertRaises(AssertionError):
                check_gone_after(120, checked)

    def test_change_request_confirms_only_added_untested_provider(self):
        added_b = change_request((B,), "2026-12-26T00:00:00Z", 20)
        self.assertEqual(added_b["confirm_untested_providers"], [B])
        self.assertEqual(added_b["ttl_seconds"], 20)
        added_a = change_request((A,), "2026-12-26T00:00:00Z")
        self.assertNotIn("confirm_untested_providers", added_a)
        self.assertNotIn("ttl_seconds", added_a)
