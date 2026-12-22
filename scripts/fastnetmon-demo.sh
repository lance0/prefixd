#!/usr/bin/env bash
# Send a synthetic flood to the FastNetMon starter kit and follow it through:
# FastNetMon's ban, prefixd's event, the dry-run rule, and the withdrawal that
# FastNetMon's own unban causes. See docs/tutorials/fastnetmon-starter.md.
#
# Usage: scripts/fastnetmon-demo.sh
#
# Refuses to run unless the controller that FastNetMon posts to reports
# dry-run. Exits 0 only when every step happened, and 1 at the first that did
# not. Takes about a minute; every wait has a limit. It needs only Docker on
# the host, and it never prints a token or puts one on a command line.
#
# FLOOD_PACKETS sets the packets per second in each of the 20 synthetic flows
# (default 1000). FastNetMon's threshold here is 1000 for all of them together,
# so FLOOD_PACKETS=10 stays under it and the demo fails at step 1.
# jq filters and the container's own shell expand the single-quoted variables here.
# shellcheck disable=SC2016
set -euo pipefail

# The shipped inventory's DNS service allows UDP 53 on this address, so the
# rule covers the port that the flood uses.
victim=203.0.113.10
port=53
script_log=/var/log/prefixd-fastnetmon.log

die() {
    echo "error: $*" >&2
    exit 1
}

[[ $# -eq 0 ]] || { echo "usage: $0" >&2; exit 2; }
packets=${FLOOD_PACKETS:-1000}
# NetFlow v5 counts a flow's bytes in 32 bits, and each packet here has 512.
max_packets=8388607
[[ "$packets" =~ ^[1-9][0-9]{0,6}$ && "$packets" -le $max_packets ]] ||
    die "FLOOD_PACKETS must be a whole number from 1 to $max_packets"

cd "$(dirname "${BASH_SOURCE[0]}")/.."
token=.prefixd/cli.token
[[ -r "$token" ]] || die "cannot read $token; run scripts/compose-bootstrap.sh rustbgpd first"

fnm() { docker compose exec -T fastnetmon "$@"; }

# api PATH FILTER: read the controller that FastNetMon's notify script uses, with
# the operator token on stdin, and print what the jq filter selects.
api() {
    printf 'header = "Authorization: Bearer %s"\n' "$(<"$token")" |
        fnm bash -c 'set -o pipefail
            curl -fsS --max-time 10 -K - "$PREFIXD_API$1" | jq -r --arg victim "$2" --argjson port "$3" "$4"' \
            _ "$1" "$victim" "$port" "$2"
}

# wait_for SECONDS COMMAND...: retry the command until it succeeds or time runs out.
wait_for() {
    local deadline=$((SECONDS + $1))
    shift
    until "$@"; do
        ((SECONDS < deadline)) || return 1
        sleep 1
    done
}

# The notify script's log lines since the flood started. They never hold a token.
new_log_lines() {
    fnm sh -c '[ ! -e "$1" ] || tail -n "+$(($2 + 1))" "$1"' _ "$script_log" "$logged"
}

[[ -n "$(docker compose ps --status running --quiet fastnetmon)" ]] ||
    die "FastNetMon is not running; start it with: docker compose up -d fastnetmon"

mode=$(api /v1/config/settings .settings.mode) ||
    die "cannot read the controller's mode (see the error above); check: docker compose ps"
[[ "$mode" == dry-run ]] ||
    die "the controller runs in '$mode' mode, not dry-run; refusing to send a synthetic attack to it"
echo "Controller mode: dry-run. Rules are recorded, and nothing reaches a BGP speaker or router."

# FastNetMon ignores a flood toward an address it already banned, and prefixd
# would extend a live rule instead of creating one. An interrupted run leaves both.
idle() {
    local bans live
    bans=$(fnm /opt/fastnetmon-community/app/bin/fastnetmon_api_client get_banlist) || return 1
    live=$(api "/v1/mitigations?status=active&victim_ip=$victim" .count) || return 1
    # The client reports a failed query in its output, not in its exit status.
    [[ "$bans" != *"Query failed"* && "$bans" != *"$victim"* && "$live" == 0 ]]
}
idle || echo "Waiting up to 150 seconds for FastNetMon to answer, and for any earlier ban of $victim to end."
wait_for 150 idle ||
    die "after 150 seconds, FastNetMon does not answer, or $victim still has a ban or a live rule; check: docker compose logs fastnetmon, and the dashboard's Mitigations page"

# find_ban: the newest FastNetMon ban event for the victim, or nothing.
find_ban() {
    api "/v1/events?source=fastnetmon&q=$victim&limit=20" \
        '[.events[] | select(.victim_ip == $victim and .action == "ban")][0]
         | select(. != null) | [.event_id, .outcome, .pps, .vector, .outcome_mitigation_ids[0] // "-"] | @tsv'
}
before=$(find_ban) || die "cannot list events (see the error above)"
before=${before%%$'\t'*}
logged=0
logged=$(new_log_lines | wc -l) || die "cannot read the notify script's log (see the error above)"

echo
echo "1. Sending a synthetic UDP flood as NetFlow: $((packets * 20)) packets/s to $victim port $port, for 15 seconds."
fnm python3 -I - 127.0.0.1:2055 "$victim" --port "$port" --packets "$packets" --seconds 15 \
    <lab/interop/netflow_v5.py &
flood=$!

# An event is listed as not_recorded until prefixd finishes with it, and a
# failed ban can still succeed when the notify script resends it.
event='' outcome=''
new_ban() {
    local line
    line=$(find_ban) || return 1
    IFS=$'\t' read -r event outcome pps vector mitigation <<<"$line"
    [[ -n "$event" && "$event" != "$before" && "$outcome" != not_recorded && "$outcome" != failed ]]
}
if ! wait_for 45 new_ban; then
    [[ -z "$event" || "$event" == "$before" ]] ||
        die "prefixd stored FastNetMon's ban as event $event, but its outcome was still '$outcome' after 45 seconds; check: docker compose logs prefixd-rustbgpd"
    lines=$(new_log_lines)
    [[ -n "$lines" ]] ||
        die "FastNetMon did not ban $victim within 45 seconds; the flood was under the threshold, or FastNetMon did not receive it"
    die "FastNetMon called the notify script, but prefixd recorded no completed ban within 45 seconds. The script's log says:"$'\n'"$lines"
fi
wait "$flood" || die "the flood generator failed (see the error above)"
echo "   FastNetMon banned $victim, and prefixd recorded the event: $vector, measured at $pps packets/s (event $event)."
[[ "$outcome" == dry_run ]] ||
    die "prefixd answered the event with outcome '$outcome', not dry_run; look at the event on the dashboard's Events page"

echo
rule=$(api "/v1/mitigations/$mitigation" '
    [(.protocol == 17 and .dst_prefix == $victim + "/32"
        and ((.dst_ports | length) == 0 or (.dst_ports | index($port)) != null)
        and ((.src_ports // []) | length) == 0
        and .fragment == null and .packet_length == null),
     .action_type + (if .rate_bps then " to \(.rate_bps / 1000000) Mbit/s" else "" end),
     .dst_prefix, .protocol, (.dst_ports | if length == 0 then "all" else map(tostring) | join(",") end),
     .expires_at] | @tsv') || die "cannot read mitigation $mitigation (see the error above)"
IFS=$'\t' read -r covers action prefix protocol ports expires <<<"$rule"
echo "2. prefixd chose this rule (mitigation $mitigation):"
echo "   $action, traffic to $prefix, IP protocol $protocol, destination ports: $ports"
echo "   It expires at $expires if nothing withdraws it first."
[[ "$covers" == true ]] || die "the rule does not cover the flood (UDP to $victim port $port)"
echo "   It covers the flood: UDP to $victim port $port."

echo
echo "3. The flood has stopped. Waiting for FastNetMon to lift its ban, which takes about 30 seconds."
ended() {
    end=$(api "/v1/mitigations/$mitigation" '[.status, .withdrawn_at // "-", .reason // "-"] | @tsv') &&
        [[ "$end" != active$'\t'* ]]
}
if ! wait_for 90 ended; then
    die "the rule is still active 90 seconds later; FastNetMon's unban did not reach prefixd. The notify script's log says:"$'\n'"$(new_log_lines)"
fi
IFS=$'\t' read -r status withdrawn reason <<<"$end"
[[ "$status" == withdrawn && "$reason" == "Detector unban: fastnetmon" ]] ||
    die "the rule ended as '$status' ($reason), not through FastNetMon's unban"
echo "   FastNetMon lifted the ban, and prefixd withdrew the rule at $withdrawn ($reason)."
echo
echo "Done: ban, event, rule and withdrawal all happened. No rule was sent to a router."
