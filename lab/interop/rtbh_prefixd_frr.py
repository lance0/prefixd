"""Drive upstream blackholes through prefixd and observe the FRR recipe."""

import datetime
import json
import sys
import threading
import time
from contextlib import contextmanager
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
# A sample includes the 0.5 s poll interval and sequential reads on four nodes.
SAMPLE_MARGIN_S = 3
V4_B_ONLY, V6_B_ONLY = "203.0.113.80/32", "2001:db8:113::80/128"
V4_CHANGE = "203.0.113.81/32"
V4_END = "203.0.113.82/32"
# Sleep between change-continuity polling rounds; node reads add to each round.
CHANGE_SAMPLE_INTERVAL_S = 0.2
CHANGE_FIRST_TTL_S = 120
CHANGE_SECOND_TTL_S = 300
SHORT_LOCAL_TTL_S = 60
# timers.min_ttl_seconds is 10; the old end uses it, the new end is 10 s later.
MIN_END_TTL_S = 10
LATER_END_TTL_S = 20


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


def parse_time(value):
    return datetime.datetime.fromisoformat(value.replace("Z", "+00:00"))


def change_request(providers, expected_updated_at, ttl=None):
    body = {
        "upstreams": list(providers),
        "expected_updated_at": expected_updated_at,
        "reason": "interop provider change",
    }
    if ttl is not None:
        body["ttl_seconds"] = ttl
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
        # `state` and `warning` change with every pass; see `state_problems`.
        shown = [{key: p[key] for key in ("name", "selected")} for p in row["upstreams"]]
        assert sorted(shown, key=lambda p: p["name"]) == expected, row
    else:
        assert "upstreams" not in row, row


def state_problems(row, providers):
    expected = {
        name: "sent_to_edge_router" if name in providers else "not_selected" for name in BOTH
    }
    shown = {p["name"]: p.get("state") for p in row["upstreams"]}
    return [] if shown == expected else [f"provider states {shown}, expected {expected}"]


def check_change_reply(reply, before, providers, end):
    assert reply["mitigation_id"] == before["mitigation_id"], reply
    # A create answers in nanoseconds; PostgreSQL keeps microseconds.
    assert parse_time(reply["created_at"]) == parse_time(before["created_at"]), (before, reply)
    assert reply["status"] == "active" and not reply.get("announcement_outcome"), reply
    assert parse_time(reply["updated_at"]) > parse_time(before["updated_at"]), (before, reply)
    if end == "later":
        assert parse_time(reply["expires_at"]) > parse_time(before["expires_at"]), (before, reply)
    elif end == "earlier":
        assert parse_time(reply["expires_at"]) < parse_time(before["expires_at"]), (before, reply)
    else:
        assert end == "same", end
        assert parse_time(reply["expires_at"]) == parse_time(before["expires_at"]), (before, reply)
    check_intent(reply, before["dst_prefix"], providers)


def check_conflict(reply):
    assert reply.get("code") == "conflict_lifetime_state", reply


def check_detail_unchanged(before, after):
    for field in (
        "mitigation_id",
        "status",
        "action_type",
        "dst_prefix",
        "victim_ip",
        "reason",
        "blackhole",
        "created_at",
        "updated_at",
        "expires_at",
    ):
        assert before.get(field) == after.get(field), (field, before.get(field), after.get(field))

    def selected(row):
        return sorted(
            provider["name"] for provider in row.get("upstreams") or [] if provider.get("selected")
        )

    assert selected(before) == selected(after), (before.get("upstreams"), after.get("upstreams"))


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


def check_no_repair(before, after):
    assert before == after, (before, after)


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


def negotiated_hold(neighbor):
    assert neighbor["bgpState"] == "Established", neighbor
    hold_ms = neighbor["bgpTimerHoldTimeMsecs"]
    assert hold_ms > 0, neighbor
    return hold_ms / 1000


def negotiated_restart(neighbor, no_gr):
    info = neighbor["gracefulRestartInfo"]
    expected = "Disable" if no_gr else "Restart"
    assert info["remoteGrMode"] == expected, (expected, info)
    restart = info["timers"]["receivedRestartTimer"]
    assert restart == 0 if no_gr else restart > 0, info
    return restart


def check_edge_loss(elapsed, hold, restart):
    limit = hold + restart + SAMPLE_MARGIN_S
    assert elapsed is not None and elapsed <= limit, (
        f"edge first absent at {elapsed}s, expected within {hold}s hold + "
        f"{restart}s restart + {SAMPLE_MARGIN_S}s sampling margin"
    )


def record_state(timeline, state, elapsed):
    assert isinstance(state, str) and state, state
    if not timeline or state != timeline[-1]["state"]:
        timeline.append({"state": state, "seconds": round(elapsed, 3)})


def dropped_packets(filters):
    return sum(
        action["stats"]["drops"]
        for entry in filters
        for action in entry.get("options", {}).get("actions", [])
        if action["control_action"]["type"] == "drop"
    )


def check_lapse(times, limit):
    late = [node for node, elapsed in times.items() if elapsed is None or elapsed > limit]
    assert not late, f"lease did not lapse within {limit}s at {late}: {times}"


def check_outage_loss(times, limit):
    late = [node for node in BOTH if times.get(node) is None or times[node] > limit]
    assert not late, f"provider kept the route beyond {limit}s at {late}: {times}"


def check_lease_generation(*routes):
    assert len(routes) >= 2, routes
    generations = []
    for route in routes:
        lease = route.get("lease")
        assert isinstance(lease, dict), route
        generation = lease.get("generation")
        assert isinstance(generation, dict), route
        incarnation = generation.get("incarnation")
        sequence = generation.get("sequence")
        assert isinstance(incarnation, str) and incarnation, route
        assert isinstance(sequence, int) and not isinstance(sequence, bool) and sequence > 0, route
        generations.append((incarnation, sequence))
    assert len(set(generations)) == 1, generations
    return generations[0]


def check_continuity(samples, *, always, gaining=()):
    assert isinstance(samples, list) and samples, samples
    for index, sample in enumerate(samples):
        assert isinstance(sample.get("seconds"), (int, float)), sample
        for node in always:
            assert sample.get(node) is True, (node, index, sample)
        for node in gaining:
            assert isinstance(sample.get(node), bool), (node, index, sample)
    for node in gaining:
        seen = False
        for index, sample in enumerate(samples):
            if sample[node]:
                seen = True
            else:
                assert not seen, (node, index, sample)
        assert seen, (node, samples)


def check_end_kept(old_end, new_end, checked_at):
    assert old_end < new_end, (old_end, new_end)
    assert old_end < checked_at < new_end, (old_end, new_end, checked_at)


def check_gone_after(end, checked_at):
    assert checked_at > end, (end, checked_at)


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
            "controller_image_id": self.run(
                "docker", "inspect", "-f", "{{.Image}}", self.args.controller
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

    def local_route(self, prefix):
        data = self.rbgp(
            "rib", "received", "0.0.0.0", "-a", router.family(prefix) + "_unicast", "-p", prefix
        )
        assert local_present(data, prefix), prefix
        return data[0]

    def change(self, mid, providers, expected_updated_at, ttl=None, expect=(200,)):
        return self.api(
            "POST",
            f"/v1/mitigations/{mid}/upstreams",
            change_request(providers, expected_updated_at, ttl),
            expect=expect,
        )

    def route_present(self, node, prefix):
        """Whether the route works at this node. A leftover in one view is not enough."""
        if node == "edge":
            # The markers change under the sample, so communities are not compared.
            state, _ = router.classify_discard(
                prefix, *self.edge_discard_views(prefix), communities=None, large=None
            )
            return state == "discard"
        assert node in BOTH, node
        paths = router.paths_of(self.bgp(node, prefix))
        return any(router.path_summary(path)["valid"] for path in paths)

    def sample_route_change(self, prefix, nodes, action):
        samples = []
        errors = []
        stop = threading.Event()
        first = threading.Event()
        started = time.monotonic()

        def take_sample():
            record = {"seconds": round(time.monotonic() - started, 3)}
            for node in nodes:
                record[node] = self.route_present(node, prefix)
            return record

        def loop():
            while not stop.is_set():
                try:
                    samples.append(take_sample())
                except Exception as error:
                    errors.append(repr(error))
                    first.set()
                    return
                first.set()
                stop.wait(CHANGE_SAMPLE_INTERVAL_S)

        thread = threading.Thread(target=loop, name="route-sampler", daemon=True)
        thread.start()
        try:
            first.wait(timeout=30)
            if errors:
                raise AssertionError(f"route sampler failed: {errors}")
            if not samples:
                raise AssertionError("route sampler produced no sample")
            result = action()
        finally:
            stop.set()
            thread.join(timeout=60)
        if thread.is_alive():
            raise AssertionError("route sampler did not stop")
        if errors:
            raise AssertionError(f"route sampler failed: {errors}")
        samples.append(take_sample())
        return result, samples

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
            if prefix == router.V4_A:
                # A pass runs every 5 s.
                self.wait_until(
                    label + "-display",
                    lambda mid=mid: state_problems(self.api("GET", f"/v1/mitigations/{mid}"), (A,)),
                    seconds=15,
                )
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
        check_outage_loss(absent_at, 60)
        self.session(False)
        self.gone(label + "-withdrawn", prefix)
        return {
            "down_to_withdraw_s": round(withdraw - start, 3),
            "first_absent_after_shutdown_s": absent_at,
            "observation_limit_s": 60,
        }

    def frr_neighbor(self, node, peer):
        return json.loads(self.vtysh(node, f"show bgp neighbors {peer} json"))[peer]

    @contextmanager
    def cut_bgp(self, dev, step):
        # Each edge interface is a dedicated point-to-point link. Match either
        # TCP initiator, without taking down carrier or touching loopback RPCs.
        edge = ("docker", "exec", self.nodes["edge"])
        directions = ("ingress", "egress")
        filters = [
            f"tc filter add dev {dev} {direction} protocol ip flower ip_proto tcp {port} 179 action drop"
            for direction in directions
            for port in ("src_port", "dst_port")
        ]
        self.run(*edge, "tc", "qdisc", "add", "dev", dev, "clsact")
        try:
            installing = time.monotonic()
            self.run(*edge, "sh", "-ec", "\n".join(filters))
            start = time.monotonic()
            step["filter_install_s"] = round(start - installing, 3)
            yield start
            drops = {}
            for direction in directions:
                raw = self.run(*edge, "tc", "-j", "-s", "filter", "show", "dev", dev, direction)
                drops[direction] = dropped_packets(json.loads(raw))
            step["dropped_packets"] = drops
            assert all(drops.values()), drops
        finally:
            self.run(*edge, "tc", "qdisc", "del", "dev", dev, "clsact")

    def silent_loss(self, label, remote):
        if remote == "speaker":
            dev, peer, local, prefix = (
                "eth1",
                router.SPEAKER_ADDRESS,
                router.EDGE_TO_SPEAKER,
                router.V4_APPEND,
            )
        else:
            dev, peer, local, prefix = (
                "eth2",
                router.PROVIDER_A_ADDRESS,
                router.EDGE_TO_PROVIDER_A,
                router.V4_B,
            )
        mid = self.create(prefix, BOTH)
        self.installed(label, prefix, BOTH)
        neighbor = self.frr_neighbor("edge", peer)
        hold = negotiated_hold(neighbor)
        self.write_json(label, "edge", prefix, neighbor, "-neighbor")

        def remote_state():
            if remote == "speaker":
                return self.rbgp("neighbor", local)["state"]
            return self.frr_neighbor(remote, local)["bgpState"]

        timelines = {"edge": [], remote: []}
        initial = remote_state()
        assert initial == "Established", (remote, initial)
        record_state(timelines["edge"], neighbor["bgpState"], 0)
        record_state(timelines[remote], initial, 0)

        def sessions_dropped(start):
            state = self.frr_neighbor("edge", peer)["bgpState"]
            record_state(timelines["edge"], state, time.monotonic() - start)
            record_state(timelines[remote], remote_state(), time.monotonic() - start)
            return all(len(events) > 1 for events in timelines.values())

        step = self.steps[-1]
        step.update(negotiated_hold_s=hold, session_changes=timelines, prefix=prefix)
        # Keep observing both providers even if the edge misses its bound.
        limit = hold + 180
        if remote == "speaker":
            restart = negotiated_restart(neighbor, self.args.no_gr)
            step.update(negotiated_restart_s=restart, sampling_margin_s=SAMPLE_MARGIN_S)
            limit = hold + restart + 60
        with self.cut_bgp(dev, step) as start:
            self.end(mid)
            step["withdrawal_complete_s"] = round(time.monotonic() - start, 3)
            assert not self.local(prefix), prefix
            step["observation_limit_s"] = limit
            times = self.loss_times(prefix, ("edge", *BOTH), start, limit, sessions_dropped)
            step["first_absent_after_cut_s"] = times
        assert all(len(events) > 1 for events in timelines.values()), timelines
        if remote == "speaker":
            check_edge_loss(times["edge"], hold, restart)
        assert None not in times.values(), times
        step["first_non_established_s"] = {
            node: events[1]["seconds"] for node, events in timelines.items()
        }

        self.wait_sessions(label + "-reconnected")
        self.assert_not_replayed(label + "-reconnected", prefix)
        # Exercise the complete export path after reconnect, not just the
        # empty tables before the initial update has reached the receivers.
        control = router.V4_WITHDRAW
        probe = self.create(control, BOTH)
        self.installed(label + "-fresh", control, BOTH)
        self.assert_not_replayed(label + "-after-replay", prefix)
        self.end(probe)
        self.gone(label + "-cleanup", control)

    def assert_not_replayed(self, label, prefix):
        # The route was already absent before reconnect. Do not wait away a
        # reappearance, even one that a later reconciliation would correct.
        assert not self.local(prefix), prefix
        bgp, rib, fib = self.edge_discard_views(prefix)
        raw = json.loads(
            self.vtysh(
                "edge",
                f"show bgp {router.family(prefix)} unicast neighbors "
                f"{router.SPEAKER_ADDRESS} received-routes json",
            )
        )
        self.write_json(label, "edge", prefix, raw, "-received")
        problems = router.edge_absent_problems(prefix, bgp, rib, fib)
        problems += router.absence_problems(prefix, router.paths_of(bgp), raw)
        assert not problems, (label, prefix, problems)
        self.assert_absent(label, prefix, router.ALL_RECEIVERS, positive=False)

    def provider_present(self, node, prefix):
        pair = (node, router.family(prefix))
        view = self.bgp_absence_views([pair])[pair]
        paths = router.prefix_table_paths(prefix, view["table"])
        assert isinstance(view["received"].get("receivedRoutes"), dict), view
        return bool(router.absence_problems(prefix, paths, view["received"]))

    def loss_times(self, prefix, nodes, start, timeout, sessions_dropped=None):
        times = dict.fromkeys(nodes)
        while time.monotonic() - start < timeout:
            ready = sessions_dropped is None or sessions_dropped(start)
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
            if ready and None not in times.values():
                break
            time.sleep(0.5)
        return times

    def b_only(self, label):
        for prefix in (V4_B_ONLY, V6_B_ONLY):
            mid = self.create(prefix, (B,))
            self.installed(label, prefix, (B,))
            self.end(mid)
            self.gone(label + "-withdrawn", prefix)

    def local_change(self, label):
        prefix = V4_CHANGE
        created = self.api("POST", "/v1/mitigations", request(prefix, ()), expect=(201,))
        check_intent(created, prefix, ())
        mid = created["mitigation_id"]
        self.installed(label + "-local", prefix, ())
        route_local = self.local_route(prefix)
        check_local(route_local, prefix, ())
        repairs = self.metric(REPAIRS)

        def change_both():
            first = self.change(mid, (A,), created["updated_at"], CHANGE_FIRST_TTL_S)
            check_change_reply(first, created, (A,), "earlier")
            self.installed(label + "-a", prefix, (A,))
            route_a = self.local_route(prefix)
            check_local(route_a, prefix, (A,))
            second = self.change(mid, (B,), first["updated_at"], CHANGE_SECOND_TTL_S)
            check_change_reply(second, first, BOTH, "later")
            self.installed(label + "-both", prefix, BOTH)
            route_both = self.local_route(prefix)
            check_local(route_both, prefix, BOTH)
            return first, second, route_a, route_both

        (first, second, route_a, route_both), samples = self.sample_route_change(
            prefix, ("edge", A), change_both
        )
        check_continuity(samples, always=("edge",), gaining=(A,))
        incarnation, sequence = check_lease_generation(route_local, route_a, route_both)
        repairs_after = self.metric(REPAIRS)
        check_no_repair(repairs, repairs_after)
        max_gap = max(
            (
                samples[index]["seconds"] - samples[index - 1]["seconds"]
                for index in range(1, len(samples))
            ),
            default=0.0,
        )
        return {
            "mitigation_id": mid,
            "prefix": prefix,
            "stale_expected_updated_at": first["updated_at"],
            "updated_expires_at": second["expires_at"],
            "sample_interval_s": CHANGE_SAMPLE_INTERVAL_S,
            "sample_max_gap_s": round(max_gap, 3),
            "sample_count": len(samples),
            "samples": samples,
            "lease_generation": {"incarnation": incarnation, "sequence": sequence},
            "repairs_before": repairs,
            "repairs_after": repairs_after,
        }

    def new_end_kept(self, label):
        prefix = V4_END
        created = self.api(
            "POST", "/v1/mitigations", request(prefix, (), SHORT_LOCAL_TTL_S), expect=(201,)
        )
        check_intent(created, prefix, ())
        mid = created["mitigation_id"]
        self.installed(label + "-local", prefix, ())
        first = self.change(mid, (A,), created["updated_at"], MIN_END_TTL_S)
        check_change_reply(first, created, (A,), "earlier")
        second = self.change(mid, (B,), first["updated_at"], LATER_END_TTL_S)
        check_change_reply(second, first, BOTH, "later")
        self.installed(label + "-both", prefix, BOTH)
        old_end = parse_time(first["expires_at"])
        new_end = parse_time(second["expires_at"])
        target = old_end + datetime.timedelta(seconds=1)
        delay = (target - datetime.datetime.now(datetime.UTC)).total_seconds()
        if delay > 0:
            time.sleep(delay)
        self.installed(label + "-past-old-end", prefix, BOTH)
        checked_at = datetime.datetime.now(datetime.UTC)
        check_end_kept(old_end, new_end, checked_at)
        self.wait_until(
            label + "-expired",
            lambda: [] if self.status(mid) == "expired" else ["still active"],
            seconds=60,
            interval=0.5,
        )
        gone_at = datetime.datetime.now(datetime.UTC)
        check_gone_after(new_end, gone_at)
        self.gone(label + "-expired", prefix)
        return {
            "mitigation_id": mid,
            "old_expires_at": first["expires_at"],
            "new_expires_at": second["expires_at"],
            "checked_seconds_after_old_end": round((checked_at - old_end).total_seconds(), 3),
            "checked_seconds_before_new_end": round((new_end - checked_at).total_seconds(), 3),
            "gone_seconds_after_new_end": round((gone_at - new_end).total_seconds(), 3),
        }

    def stale_change(self, label, state):
        prefix = state["prefix"]
        mid = state["mitigation_id"]
        stale = state["stale_expected_updated_at"]
        before = self.api("GET", f"/v1/mitigations/{mid}")
        self.installed(label + "-before", prefix, BOTH)
        route_before = self.local_route(prefix)
        check_local(route_before, prefix, BOTH)
        repairs = self.metric(REPAIRS)
        reply = self.change(mid, (), stale, 600, expect=(409,))
        check_conflict(reply)
        after = self.api("GET", f"/v1/mitigations/{mid}")
        check_detail_unchanged(before, after)
        route_after = self.local_route(prefix)
        check_local(route_after, prefix, BOTH)
        incarnation, sequence = check_lease_generation(route_before, route_after)
        self.installed(label + "-after", prefix, BOTH)
        check_no_repair(repairs, self.metric(REPAIRS))
        return {
            "mitigation_id": mid,
            "stale_expected_updated_at": stale,
            "error_code": reply["code"],
            "lease_generation": {"incarnation": incarnation, "sequence": sequence},
        }

    def changed_withdraw(self, label, state):
        prefix = state["prefix"]
        mid = state["mitigation_id"]
        self.end(mid)
        self.gone(label + "-withdrawn", prefix)
        return {"mitigation_id": mid, "prefix": prefix}

    def stop(self, label):
        prefix = router.V4_NH
        self.create(prefix, BOTH)
        self.installed(label, prefix, BOTH)
        start = time.monotonic()
        if not self.args.lease_control:
            self.stop_controller()
        limit = 90
        times = self.loss_times(prefix, ("speaker", "edge", *BOTH), start, limit)
        key = (
            "first_absent_with_renewals_s"
            if self.args.lease_control
            else "first_absent_after_term_s"
        )
        self.steps[-1].update(lease_seconds=60, observation_limit_s=limit, **{key: times})
        check_lapse(times, limit)
        self.gone(label + "-lapsed", prefix)

    def scenario(self):
        if self.args.lease_control:
            self.login()
            self.bstep("lease-renewal-control", self.stop)
            return
        self.bstep("refusals", self.refusals)
        self.bstep("a-only-and-withdraw", self.single)
        self.bstep("local-only", self.local_only)
        self.bstep("both-and-expiry", self.expiry)
        mid = self.create(router.V4_BOTH, BOTH)
        self.bstep("both", lambda label: self.installed(label, router.V4_BOTH, BOTH))
        self.bstep("detector", lambda label: self.detector(label, mid))
        self.bstep("controller-restart", lambda label: self.controller_restart(label, mid))
        self.bstep("speaker-repair", lambda label: self.speaker_restart(label, mid))
        self.bstep("b-only-and-withdraw", self.b_only)
        changed = self.bstep("local-change", self.local_change)
        if not self.args.skip_timings:
            self.bstep("new-end-kept", self.new_end_kept)
        self.bstep("stale-change-refused", lambda label: self.stale_change(label, changed))
        self.bstep("changed-withdraw", lambda label: self.changed_withdraw(label, changed))
        if not self.args.skip_timings:
            self.bstep("session-outage", self.session_outage)
            self.bstep("silent-speaker", lambda label: self.silent_loss(label, "speaker"))
            self.bstep("silent-provider-a", lambda label: self.silent_loss(label, A))
            self.bstep("lease-lapse", self.stop)


if __name__ == "__main__":
    parser = router.parser_for_lab()
    parser.description = __doc__
    parser.add_argument("--no-gr", action="store_true")
    timing = parser.add_mutually_exclusive_group()
    timing.add_argument("--skip-timings", action="store_true")
    timing.add_argument("--lease-control", action="store_true")
    for name in ("controller", "api", "admin-password-file", "ingest-token-file"):
        parser.add_argument(f"--{name}", required=True)
    raise SystemExit(0 if PrefixdLab(parser.parse_args()).main() else 1)
