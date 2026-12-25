"""Drive upstream blackholes through prefixd and observe the FRR recipe."""

import datetime
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import rtbh_frr as router
from blackhole_frr import BlackholeLab

A, B = "provider-a", "provider-b"
BOTH = (A, B)
MARKERS = {A: router.MARKER_A, B: router.MARKER_B}
PROVIDERS = {
    A: (
        router.EDGE_TO_PROVIDER_A,
        router.PROVIDER_A_COMMUNITIES,
        router.PROVIDER_A_STORED,
        "2001:db8:11::1",
    ),
    B: (
        router.EDGE_TO_PROVIDER_B,
        router.PROVIDER_B_COMMUNITIES,
        router.PROVIDER_B_STORED,
        "2001:db8:12::1",
    ),
}
REPAIRS = 'prefixd_reconciliation_repairs_total{status="success"}'


def request(prefix, providers, ttl=600):
    victim = prefix.split("/")[0]
    body = dict(
        action="blackhole",
        victim_ip=victim,
        confirm_victim_ip=victim,
        reason="interop upstream blackhole",
        ttl_seconds=ttl,
    )
    if providers:
        body["upstreams"] = list(providers)
    if B in providers:
        body["confirm_untested_providers"] = [B]
    return body


def check_intent(row, prefix, providers):
    assert row["action_type"] == "blackhole" and row["dst_prefix"] == prefix, row
    frozen = row["blackhole"]
    assert frozen["next_hop"] == router.SPEAKER_NEXTHOPS[router.family(prefix)], frozen
    assert sorted(frozen["communities"]) == router.STANDARD_COMMUNITIES, frozen
    assert not frozen.get("large_communities"), frozen
    if providers:
        expected = [{"name": name, "selected": name in providers} for name in BOTH]
        assert sorted(row["upstreams"], key=lambda p: p["name"]) == expected, row
    else:
        assert "upstreams" not in row, row


def check_refusal(reply, code):
    assert reply["code"] == code, reply
    if code == "invalid_blackhole":
        assert A in reply["error"], reply
    elif code == "validation_failed":
        assert "unknown provider" in reply["error"], reply
    elif code == "untested_provider_confirmation_required":
        assert reply["details"]["providers"] == [B], reply


def check_event(reply, action, mid):
    if action == "ban":
        assert reply["status"] == "covered" and reply["mitigation_ids"] == [mid], reply
    else:
        assert reply["status"] == "rule_kept" and reply["kept_mitigation_ids"] == [mid], reply
        assert not reply.get("mitigation_ids"), reply


def check_repair(before, after, outcomes):
    assert after > before, (before, after)
    assert len(outcomes) >= 2 and outcomes[0] == outcomes[-1] == "created", outcomes


def local_present(data, prefix):
    assert isinstance(data, list), data
    assert len(data) <= 1 and all(route["prefix"] == prefix for route in data), data
    return bool(data)


def check_local(route, prefix, providers):
    assert route["prefix"] == prefix, route
    assert route["next_hop"] == router.SPEAKER_NEXTHOPS[router.family(prefix)], route
    assert (
        sorted(router.normalize_community(c.lower()) for c in route["communities"])
        == router.STANDARD_COMMUNITIES
    ), route
    assert sorted(route["large_communities"]) == sorted(MARKERS[p] for p in providers), route
    assert 0 < route["lease"]["remaining_ms"] <= 60000, route


def session_down(states):
    return bool(states) and all(
        state in ("Idle", "Idle (Admin)", "Active", "Connect") for state in states
    )


class PrefixdLab(router.RtbhLab, BlackholeLab):
    TITLE = "Upstream blackholes through prefixd (FRR)"
    SCOPE = "Lab control plane, edge zebra and kernel routes only; no traffic or real transit."

    def wait_ready(self):
        super().wait_ready()
        self.wait_until("controller", lambda: self.api("GET", "/v1/health")["status"] != "ok")

    def versions(self):
        return {
            **super().versions(),
            "controller": self.run(
                "docker", "exec", self.args.controller, "prefixd", "--version"
            ).strip(),
        }

    def create(self, prefix, providers, ttl=600):
        row = self.api("POST", "/v1/mitigations", request(prefix, providers, ttl), expect=(201,))
        check_intent(row, prefix, providers)
        return row["mitigation_id"]

    def end(self, mid):
        self.api(
            "POST",
            f"/v1/mitigations/{mid}/withdraw",
            {"reason": "interop withdrawal"},
            expect=(200,),
        )
        assert self.status(mid) == "withdrawn", mid

    def local(self, prefix, providers=None):
        data = self.rbgp(
            "rib", "received", "0.0.0.0", "-a", router.family(prefix) + "_unicast", "-p", prefix
        )
        present = local_present(data, prefix)
        if providers is not None:
            assert present, prefix
            check_local(data[0], prefix, providers)
        return present

    def installed(self, label, prefix, providers):
        self.local(prefix, providers)
        markers = [MARKERS[name] for name in providers]
        communities = [] if providers else [*router.STANDARD_COMMUNITIES, "no-export"]
        self.wait_edge_discard(label, prefix, communities, set(markers))
        raw = self.received("edge", router.SPEAKER_ADDRESS, prefix)
        self.write_json(label, "edge", prefix, raw, "-received")
        problems = router.routes_problems(
            raw, prefix=prefix, communities=router.STANDARD_COMMUNITIES, large=markers
        )
        assert not problems, problems
        ipv4 = router.family(prefix) == "ipv4"
        for node in providers:
            peer, wire, stored, v6 = PROVIDERS[node]
            self.expect_provider(label, node, peer, prefix, wire, stored, [peer if ipv4 else v6])
        # Markers cross the guarded iBGP link, never an external boundary.
        if providers:
            self.expect_present(
                label,
                "border2",
                prefix,
                peer=router.EDGE_TO_BORDER2,
                communities=[],
                large=markers,
                nexthops=[router.EDGE_TO_BORDER2 if ipv4 else "2001:db8:14::1"],
            )
        self.assert_absent(label, prefix, [n for n in router.EBGP_RECEIVERS if n not in providers])

    def gone(self, label, prefix):
        assert not self.local(prefix), prefix
        self.wait_edge_absent(label, prefix)
        self.assert_absent(label, prefix, router.ALL_RECEIVERS)

    def refusals(self, label):
        # The operator token is used before login, with no Admin cookie present.
        cases = [
            ("203.0.113.60/32", (A,), 403, "forbidden"),
            ("203.0.113.61/32", ("unknown",), 400, "validation_failed"),
            ("203.0.113.200/32", (A,), 422, "invalid_blackhole"),
            ("203.0.113.62/32", (B,), 400, "untested_provider_confirmation_required"),
            ("203.0.113.63/32", (A,), 422, "ttl_out_of_bounds"),
        ]
        for prefix, providers, status, reason in cases:
            body = request(prefix, providers, 3601 if reason == "ttl_out_of_bounds" else 600)
            body.pop("confirm_untested_providers", None)
            reply = self.api("POST", "/v1/mitigations", body, expect=(status,))
            check_refusal(reply, reason)
            if status == 403:
                self.login()
            assert not self.local(prefix), prefix
            self.wait_edge_absent(label, prefix)
        self.assert_absent_batch(label, [case[0] for case in cases], router.ALL_RECEIVERS)

    def single(self, label):
        for prefix in (router.V4_A, router.V6_A):
            mid = self.create(prefix, (A,))
            self.installed(label, prefix, (A,))
            self.end(mid)
            self.gone(label + "-withdrawn", prefix)

    def local_only(self, label):
        mid = self.create(router.V4_LOCAL, ())
        self.installed(label, router.V4_LOCAL, ())
        self.end(mid)
        self.gone(label + "-withdrawn", router.V4_LOCAL)

    def expiry(self, label):
        prefix = router.V4_EXPIRE
        mid = self.create(prefix, BOTH, 20)
        self.installed(label, prefix, BOTH)
        self.wait_until(label, lambda: self.status(mid) != "expired", seconds=60, interval=1)
        self.gone(label + "-expired", prefix)

    def detector(self, label, mid):
        before = self.mitigation_snapshot([mid])
        for action in ("ban", "unban"):
            reply = self.api(
                "POST",
                "/v1/events",
                {
                    "event_id": "interop-upstream",
                    "timestamp": datetime.datetime.now(datetime.UTC).isoformat(),
                    "source": "fastnetmon",
                    "victim_ip": router.V4_BOTH.split("/")[0],
                    "vector": "udp_flood",
                    "bps": 900000000,
                    "pps": 500000,
                    "confidence": 0.9,
                    "top_dst_ports": [53],
                    "action": action,
                },
                expect=(202,),
            )
            check_event(reply, action, mid)
            assert self.mitigation_snapshot([mid]) == before, reply
            self.installed(label + "-" + action, router.V4_BOTH, BOTH)

    def controller_restart(self, label, mid):
        self.stop_controller()
        self.installed(label + "-stopped", router.V4_BOTH, BOTH)
        self.start_controller()
        check_intent(self.api("GET", f"/v1/mitigations/{mid}"), router.V4_BOTH, BOTH)
        self.installed(label, router.V4_BOTH, BOTH)

    def speaker_restart(self, label, mid):
        before = self.metric(REPAIRS)
        self.restart_speaker(label)
        self.wait_until(label, lambda: self.metric(REPAIRS) <= before, seconds=90, interval=1)
        outcomes = self.announce_outcomes([mid])[mid]
        check_repair(before, self.metric(REPAIRS), outcomes)
        self.installed(label, router.V4_BOTH, BOTH)
        self.end(mid)
        self.gone(label + "-withdrawn", router.V4_BOTH)
        return {"audited_adds": outcomes}

    def session(self, down):
        self.configure(
            "edge",
            f"router bgp {router.EDGE_ASN}",
            ("" if down else "no ") + f"neighbor {router.SPEAKER_ADDRESS} shutdown",
        )
        if down:

            def pending():
                states = self.summary_states("edge")[router.SPEAKER_ADDRESS]
                return not session_down(states)

            self.wait_until("speaker session down", pending)
        else:
            self.wait_sessions("speaker reconnected")

    def session_outage(self, label):
        prefix = router.V4_WITHDRAW
        self.session(True)
        mid = self.create(prefix, BOTH)
        self.local(prefix, BOTH)
        self.wait_edge_absent(label, prefix)
        self.assert_absent(label, prefix, router.ALL_RECEIVERS)
        self.session(False)
        self.installed(label + "-restored", prefix, BOTH)
        start = time.monotonic()
        self.session(True)
        absent_at = {}
        for node in BOTH:
            if not self.provider_present(node, prefix):
                absent_at[node] = round(time.monotonic() - start, 3)
        withdraw = time.monotonic()
        self.end(mid)
        remaining = [node for node in BOTH if node not in absent_at]
        absent_at.update(self.loss_times(prefix, remaining, start, 60))
        self.session(False)
        self.gone(label + "-withdrawn", prefix)
        return {
            "down_to_withdraw_s": round(withdraw - start, 3),
            "first_absent_after_shutdown_s": absent_at,
            "observation_limit_s": 60,
        }

    def provider_present(self, node, prefix):
        pair = (node, router.family(prefix))
        view = self.bgp_absence_views([pair])[pair]
        paths = router.prefix_table_paths(prefix, view["table"])
        assert isinstance(view["received"].get("receivedRoutes"), dict), view
        return bool(router.absence_problems(prefix, paths, view["received"]))

    def loss_times(self, prefix, nodes, start, timeout):
        times = dict.fromkeys(nodes)
        while time.monotonic() - start < timeout:
            for node in nodes:
                if times[node] is not None:
                    continue
                if node == "speaker":
                    present = self.local(prefix)
                elif node == "edge":
                    present = bool(
                        router.edge_absent_problems(prefix, *self.edge_discard_views(prefix))
                    )
                else:
                    present = self.provider_present(node, prefix)
                if not present:
                    times[node] = round(time.monotonic() - start, 3)
            if None not in times.values():
                break
            time.sleep(0.5)
        return times

    def stop(self, label):
        prefix = router.V4_NH
        self.create(prefix, BOTH)
        self.installed(label, prefix, BOTH)
        start = time.monotonic()
        self.stop_controller()
        times = self.loss_times(prefix, ("speaker", "edge", *BOTH), start, 90)
        self.steps[-1]["first_absent_after_term_s"] = times
        self.steps[-1]["lease_seconds"] = 60
        assert None not in times.values(), times
        self.gone(label + "-lapsed", prefix)

    def scenario(self):
        self.bstep("refusals", self.refusals)
        self.bstep("a-only-and-withdraw", self.single)
        self.bstep("local-only", self.local_only)
        self.bstep("both-and-expiry", self.expiry)
        mid = self.create(router.V4_BOTH, BOTH)
        self.bstep("both", lambda label: self.installed(label, router.V4_BOTH, BOTH))
        self.bstep("detector", lambda label: self.detector(label, mid))
        self.bstep("controller-restart", lambda label: self.controller_restart(label, mid))
        self.bstep("speaker-repair", lambda label: self.speaker_restart(label, mid))
        if not self.args.skip_timings:
            self.bstep("session-outage", self.session_outage)
            self.bstep("lease-lapse", self.stop)


if __name__ == "__main__":
    parser = router.parser_for_lab()
    parser.description = __doc__
    parser.add_argument("--skip-timings", action="store_true")
    for name in ("controller", "api", "admin-password-file", "ingest-token-file"):
        parser.add_argument(f"--{name}", required=True)
    raise SystemExit(0 if PrefixdLab(parser.parse_args()).main() else 1)
