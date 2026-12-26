#!/bin/bash
# FastNetMon Community -> prefixd integration, as an ingest client (ADR 034).
# Install: cp prefixd-fastnetmon.sh /usr/local/bin/ && chmod +x /usr/local/bin/prefixd-fastnetmon.sh
# Configure in /etc/fastnetmon.conf: notify_script_path = /usr/local/bin/prefixd-fastnetmon.sh
#
# Args from FastNetMon:
#   $1 = victim IP address (IPv6 may be zero-padded; prefixd stores it canonical)
#   $2 = direction (incoming/outgoing)
#   $3 = packets per second for the chosen side (outgoing pps on an outgoing ban)
#   $4 = action (ban/unban)
# A ban's attack details come on stdin. The victim always comes from $1: a
# manual ban's stdin says "IP: 0.0.0.0" for an IPv6 victim. A ban maps the
# Total incoming/outgoing lines to pps/bps and outgoing_pps/outgoing_bps;
# Type $3 is never sent as incoming pps on an outgoing ban. FastNetMon prints
# Mbit/s truncated, so incoming bits use the upper bound and outgoing bits the
# lower bound. Zero incoming pps and zero incoming traffic send bps 0.
#
# Both actions post an event to /v1/events under source "fastnetmon" with an
# ingest token bound to that source. An unban names the victim; prefixd
# withdraws the live mitigations fastnetmon created for it on that POP.
# Only concurrent calls share state. An unban cancels an older waiting ban.
#
# Needs bash, curl and jq. The token is read from PREFIXD_TOKEN_FILE, or from
# PREFIXD_TOKEN, and handed to curl in a config on stdin (curl -K -), never on
# its command line.

set +x
set -euo pipefail
umask 077

# Configuration - environment, or /etc/default/prefixd when present.
PREFIXD_DEFAULTS_FILE="${PREFIXD_DEFAULTS_FILE:-/etc/default/prefixd}"
if [[ -r "$PREFIXD_DEFAULTS_FILE" ]]; then
    # shellcheck source=/dev/null
    . "$PREFIXD_DEFAULTS_FILE"
fi

# No default: the controller's ingress (such as https://prefixd.example.net)
# differs per deployment, and a guessed one only fails at the first ban.
PREFIXD_API="${PREFIXD_API:-}"
PREFIXD_TOKEN_FILE="${PREFIXD_TOKEN_FILE:-}"
PREFIXD_TOKEN="${PREFIXD_TOKEN:-}"
# "none" only for a controller with http.auth.mode none, which needs no token.
PREFIXD_AUTH_MODE="${PREFIXD_AUTH_MODE:-credentials}"
LOG_FILE="${PREFIXD_LOG:-/var/log/prefixd-fastnetmon.log}"
# An explicit legacy attempt count can shorten the elapsed-time budget.
EVENT_POST_ATTEMPTS="${EVENT_POST_ATTEMPTS:-0}"
EVENT_RETRY_SECONDS="${EVENT_RETRY_SECONDS:-600}"
EVENT_MAX_BANS="${EVENT_MAX_BANS:-64}"
EVENT_POST_DELAY_SECONDS="${EVENT_POST_DELAY_SECONDS:-1}"
EVENT_CONNECT_TIMEOUT_SECONDS="${EVENT_CONNECT_TIMEOUT_SECONDS:-5}"
EVENT_MAX_TIME_SECONDS="${EVENT_MAX_TIME_SECONDS:-15}"
# Cap on a rate_limited response's retry_after_seconds, so a server value
# cannot hold FastNetMon's notify call open without bound.
EVENT_RETRY_AFTER_MAX_SECONDS="${EVENT_RETRY_AFTER_MAX_SECONDS:-15}"

# Args
IP="${1:-}"
DIRECTION="${2:-incoming}"
PPS="${3:-0}"
ACTION="${4:-ban}"

log() {
    local message="$*"
    if [[ -n "${TOKEN:-}" ]]; then
        message=${message//"$TOKEN"/[redacted]}
    fi
    printf '%s %s\n' "$(date -u +%Y-%m-%dT%H:%M:%S%z)" "$message" >> "$LOG_FILE" || printf '%s\n' "$message" >&2
}

for required_tool in curl jq; do
    if ! command -v "$required_tool" &> /dev/null; then
        log "ERROR: $required_tool is required"
        exit 1
    fi
done

if [[ -z "$PREFIXD_API" ]]; then
    log "ERROR: PREFIXD_API is not set: set it to the controller's ingress, such as https://prefixd.example.net"
    exit 1
fi

if [[ -z "$IP" ]]; then
    log "ERROR: No victim IP provided"
    exit 1
fi
# Only address characters reach the JSON body; prefixd validates the rest.
if [[ ! "$IP" =~ ^[0-9A-Fa-f:.]+$ ]]; then
    log "ERROR: victim IP has unexpected characters"
    exit 1
fi
[[ "$PPS" =~ ^[0-9]+$ ]] || PPS=0

for setting in EVENT_POST_ATTEMPTS EVENT_POST_DELAY_SECONDS EVENT_CONNECT_TIMEOUT_SECONDS EVENT_MAX_TIME_SECONDS EVENT_RETRY_AFTER_MAX_SECONDS EVENT_RETRY_SECONDS EVENT_MAX_BANS; do
    if [[ ! "${!setting}" =~ ^[0-9]{1,8}$ ]]; then
        log "ERROR: $setting must be a whole number"
        exit 1
    fi
    printf -v "$setting" '%d' "$((10#${!setting}))"
done
# curl reads 0 as "no limit", which would leave an attempt unbounded; a zero
# retry delay is fine.
for setting in EVENT_CONNECT_TIMEOUT_SECONDS EVENT_MAX_TIME_SECONDS EVENT_RETRY_SECONDS EVENT_MAX_BANS; do
    if [[ "${!setting}" =~ ^0+$ ]]; then
        log "ERROR: $setting must be at least 1"
        exit 1
    fi
done

# The token file wins over the variable. Its value is never logged.
TOKEN="$PREFIXD_TOKEN"
unset PREFIXD_TOKEN
export -n TOKEN
if [[ -n "$PREFIXD_TOKEN_FILE" ]]; then
    if [[ ! -r "$PREFIXD_TOKEN_FILE" ]]; then
        log "ERROR: PREFIXD_TOKEN_FILE is not readable"
        exit 1
    fi
    TOKEN=$(tr -d '[:space:]' < "$PREFIXD_TOKEN_FILE")
fi
# A token is prefixd_ and base64url; anything else could break the curl config.
if [[ -n "$TOKEN" && ! "$TOKEN" =~ ^prefixd_[A-Za-z0-9_-]+$ ]]; then
    log "ERROR: the token is malformed"
    exit 1
fi
# Without a token every event would get 401; say so before FastNetMon's one call.
if [[ -z "$TOKEN" && "$PREFIXD_AUTH_MODE" != "none" ]]; then
    log "ERROR: no token: set PREFIXD_TOKEN_FILE or PREFIXD_TOKEN (PREFIXD_AUTH_MODE=none only for a controller without authentication)"
    exit 1
fi

API_ACTION="ban"
[[ "$ACTION" == "unban" ]] && API_ACTION="unban"

# A JSON string body: backslash, quote and control characters escaped.
json_escape() {
    local s
    s=$(printf '%s' "$1" | tr -d '\000-\010\013\014\016-\037\177')
    s=${s//\\/\\\\}
    s=${s//\"/\\\"}
    s=${s//$'\n'/\\n}
    s=${s//$'\r'/\\r}
    s=${s//$'\t'/\\t}
    printf '%s' "$s"
}

# The curl config on stdin: the Authorization header, when there is a token.
curl_config() {
    if [[ -n "$TOKEN" ]]; then
        printf 'header = "Authorization: Bearer %s"\n' "$TOKEN"
    fi
}

EVENT_ID=$(cat /proc/sys/kernel/random/uuid 2>/dev/null || uuidgen 2>/dev/null || true)
if [[ -z "$EVENT_ID" ]]; then
    EVENT_ID=$(od -An -tx1 -N16 /dev/urandom | tr -d ' \n' \
        | sed -E 's/^(.{8})(.{4})(.{4})(.{4})(.{12})$/\1-\2-\3-\4-\5/')
fi
# Kernel uptime is monotonic even when the wall clock changes during a restart.
uptime_seconds() {
    local uptime
    read -r uptime _ < /proc/uptime
    NOW=${uptime%%.*}
}
TICKET=""
OLDER=()
SHORT=0
ATTEMPT=1
UNORDERED=0

delivery_error() {
    local message="ERROR: $1 action=$API_ACTION victim=$IP event_id=$EVENT_ID"
    log "$message"
    logger -p user.err -t prefixd-fastnetmon -- "$message" 2>/dev/null ||
        log "WARNING: logger failed; delivery error recorded locally"
    exit 1
}

# FastNetMon calls once. An unordered unban could undo newer protection.
order_failure() {
    if [[ $API_ACTION == unban || $ATTEMPT -gt 1 ]]; then
        delivery_error "$1"
    fi
    log "WARNING: $1; sending one unordered ban for $IP event_id=$EVENT_ID"
    UNORDERED=1
    EVENT_POST_ATTEMPTS=1
}

# FastNetMon may pad IPv6 groups. Expand them for comparison, not for the
# payload. IPv4 and its mapped form use the same key.
ADDRESS_KEY_AWK='function address_key(ip,   tail, a, halves, left, right, n, m, i, key) {
        ip = tolower(ip)
        if (ip ~ /\./) {
            tail = ip
            sub(/^.*:/, "", tail)
            split(tail, a, ".")
            if (ip !~ /:/) ip = "::ffff:" ip
            sub(/[^:]+$/, sprintf("%02x%02x:%02x%02x", a[1], a[2], a[3], a[4]), ip)
        }
        split(ip, halves, "::")
        n = split(halves[1], left, ":")
        m = split(halves[2], right, ":")
        for (i=1; i<=n; i++) key = key sprintf("%4s", left[i])
        for (i=n+m; i<8; i++) key = key "0000"
        for (i=1; i<=m; i++) key = key sprintf("%4s", right[i])
        gsub(/ /, "0", key)
        return key
    }'
address_key() {
    awk -v ip="$IP" "$ADDRESS_KEY_AWK"' BEGIN { print address_key(ip) }'
}

# /proc/PID/stat field 22 distinguishes a reused PID. Strip comm first;
# it may contain spaces and parentheses.
start_tick() {
    local stat
    local -a fields
    read -r stat 2>/dev/null < "/proc/$1/stat" || return 1
    read -ra fields <<< "${stat##*) }"
    [[ ${fields[0]} != Z ]] || return 1
    TICK=${fields[19]}
}

# Reap across addresses without serializing registrations. Only dead owners
# lose tickets; a reused PID has a different start tick and ticket name.
reap_tickets() {
    local file pid tick
    flock -n 6 || return 0
    for file in "$STATE"/ticket.*; do
        IFS=. read -r _ pid tick _ <<< "${file##*/}"
        if ! start_tick "$pid" || [[ $TICK != "$tick" ]]; then
            rm -f -- "$file"
        fi
    done
}

# Registration orders overlapping calls before either can wait for stdin.
register_call() {
    local file pid tick action direction
    local current=unknown
    case "$DIRECTION" in
        incoming|outgoing) current=$DIRECTION ;;
    esac
    uptime_seconds
    (( NOW < DEADLINE )) || return 1
    flock -w "$((DEADLINE - NOW))" 9 || return 1
    for file in "$STATE"/ticket.*.*.*."$KEY".*; do
        [[ -s $file ]] || continue
        IFS=. read -r _ pid tick action _ direction _ <<< "${file##*/}"
        if ! start_tick "$pid" || [[ $TICK != "$tick" ]]; then
            rm -f -- "$file" || return 1
            continue
        fi
        if [[ $API_ACTION == unban && $action == ban &&
              ( $current != outgoing || $direction == outgoing ) ]]; then
            # Keep cancelled sleepers charged to their own pool until exit.
            : > "$file" || return 1
        else
            # A newer ban may be advisory. Never cancel an unban for it.
            OLDER+=("$file")
        fi
    done
    start_tick "$$" || return 1
    TICKET="$STATE/ticket.$$.$TICK.$API_ACTION.$KEY.$current.$EVENT_ID"
    exec 7>"$TICKET" || return 1
    trap 'rm -f -- "$TICKET"' EXIT
    flock -n 7 || return 1
    printf '%s\n' "$EVENT_ID" >&7
}

private_directory() {
    [[ -d $1 ]] || mkdir -m 700 "$1" 2>/dev/null || [[ -d $1 ]] || return 1
    [[ ! -L $1 && -O $1 && $(stat -c %a "$1") == 700 ]]
}

setup_delivery() {
    local runtime=${XDG_RUNTIME_DIR:-/run} controller
    STATE="$runtime/prefixd-fastnetmon"
    [[ $runtime == /* && -d $runtime && ! -L $runtime ]] || return 1
    if [[ $runtime != /run ]]; then
        [[ -O $runtime && $(stat -c %a "$runtime") == 700 ]] || return 1
    fi
    private_directory "$STATE" || return 1
    # Separate wrappers can post the same address to different controllers.
    # Never store the endpoint itself (it may contain credentials).
    controller=$(printf '%s' "$PREFIXD_API" | sha256sum) || return 1
    controller=${controller%% *}
    [[ $controller =~ ^[a-f0-9]{64}$ ]] || return 1
    STATE="$STATE/$controller"
    private_directory "$STATE" || return 1
    KEY=$(address_key) || return 1
    [[ $KEY =~ ^[a-f0-9]{32}$ ]] || return 1
    # Fixed lock files avoid an unlink/recreate race and unbounded disk use.
    exec 8>>"$STATE/send.${KEY: -2}" || return 1
    exec 9>>"$STATE/registry.${KEY: -2}" || return 1
    register_call
}
uptime_seconds
DEADLINE=$((NOW + EVENT_RETRY_SECONDS))
if setup_delivery 2>/dev/null; then
    exec 9>&-
    # A snapshot is enough for the retry pool. Overflow still has a ticket
    # and waits in order, but gets no more than three HTTP attempts.
    limit=$EVENT_MAX_BANS
    [[ $API_ACTION == unban ]] && limit=16
    tickets=("$STATE"/ticket.*.*."$API_ACTION".*)
    if (( ${#tickets[@]} > limit )); then
        reap_tickets 6>>"$STATE/reaper" 2>/dev/null || true
        tickets=("$STATE"/ticket.*.*."$API_ACTION".*)
        if (( ${#tickets[@]} > limit )); then
            log "WARNING: long retry pool full; short delivery for $IP event_id=$EVENT_ID"
            SHORT=1
            if (( ! EVENT_POST_ATTEMPTS || EVENT_POST_ATTEMPTS > 3 )); then
                EVENT_POST_ATTEMPTS=3
            fi
        fi
    fi
    unset tickets
else
    exec 9>&-
    order_failure "retry state or lock unavailable"
fi
uptime_seconds
REGISTRATION_LEFT=$((DEADLINE - NOW))
if ! command -v logger >/dev/null; then
    log "WARNING: logger unavailable; delivery errors will only be logged locally"
fi

check_ticket() {
    if [[ $UNORDERED == 0 && ! -s $TICKET ]]; then
        log "CANCELLED $API_ACTION for $IP event_id=$EVENT_ID"
        exit 0
    fi
}

TIMESTAMP=$(date -u +%FT%TZ)
VECTOR="unknown"
SRC_PORTS=""
RAW_DETAILS=""
DIRECTION_FIELD=""
case "$DIRECTION" in
    incoming|outgoing) DIRECTION_FIELD="\"direction\":\"$DIRECTION\"," ;;
esac

# Read only the header. Append decimal digits instead of multiplying in
# awk's floating point: truncated Mbit/s needs opposite bounds on each side.
total_rates() {
    awk -v direction="$DIRECTION" -v chosen="$PPS" '
        /^Attack traffic dump|^Flow dump/ { exit }
        function emit(key, n, suffix) {
            if (n !~ /^[0-9]+$/) return
            n = n suffix
            sub(/^0+/, "", n)
            if (!length(n)) n = "0"
            if (length(n) > 19 || (length(n) == 19 && "x" n > "x9223372036854775807")) return
            printf "\"%s\":%s,", key, n
        }
        function is_zero(n) {
            return (n ~ /^[0-9]+$/) && (n !~ /[1-9]/)
        }
        /^Total (incoming|outgoing) (pps|traffic): / {
            key = $2 $3
            if (++count[key] == 1) rate[key] = $4
            else rate[key] = ""
        }
        END {
            if (direction == "incoming" && !count["incomingpps:"]) rate["incomingpps:"] = chosen
            suffix = "999999"
            if (is_zero(rate["incomingpps:"]) && is_zero(rate["incomingtraffic:"])) suffix = ""
            emit("pps", rate["incomingpps:"], "")
            emit("outgoing_pps", rate["outgoingpps:"], "")
            emit("bps", rate["incomingtraffic:"], suffix)
            emit("outgoing_bps", rate["outgoingtraffic:"], "000000")
        }' <<< "$RAW_DETAILS"
}

# True when a rule for protocol $1 would miss most of the incoming traffic.
# FastNetMon counts GRE, ESP and every protocol but TCP, UDP and ICMP only in
# its total, and does not say which threshold it crossed. The native endpoint
# has the same rule:
# - Every protocol needs half of the packets. ICMP and SYN need no more: half
#   of all packets is not a normal share for them.
# - UDP: traffic outside TCP, UDP and ICMP must not have most of the bits.
# - Other TCP: its shares of the packets and of the bits must add up to a
#   whole, or a flood of large packets hides behind small ACKs.
# Mbit/s are truncated, so round the three protocols up.
classify_traffic() {
    awk -v protocol="$1" -v vector="$VECTOR" '
        /^attack traffic dump|^flow dump/ { exit }
        /^total incoming pps: [0-9]+ / { total_pps = $4 }
        /^total incoming traffic: [0-9]+ / { total_mbps = $4 }
        /^incoming (tcp|udp|icmp) pps: [0-9]+ / { pps[$2] = $4 }
        /^incoming (tcp|udp|icmp) traffic: [0-9]+ / { mbps[$2] = $4 + 1 }
        /^incoming syn tcp pps: [0-9]+ / { syn = $5; have_syn = 1 }
        function misses_most_traffic() {
            if (!(protocol in pps) || total_pps + 0 == 0) return 0
            if (protocol == "tcp" && syn * 2 >= total_pps) return 0
            if (pps[protocol] * 2 < total_pps) return 1
            if (total_mbps + 0 == 0) return 0
            if (protocol == "udp" && "tcp" in mbps && "udp" in mbps && "icmp" in mbps)
                return (total_mbps - mbps["tcp"] - mbps["udp"] - mbps["icmp"]) * 2 > total_mbps
            if (protocol == "tcp" && "tcp" in mbps)
                return pps["tcp"] / total_pps + mbps["tcp"] / total_mbps < 1
            return 0
        }
        END {
            # As in the native endpoint, classify before testing traffic share.
            # Keep the token fallback for dumps without both packet counters.
            if (protocol == "tcp" && have_syn && ("tcp" in pps) && pps["tcp"] > 0) {
                udp = ("udp" in pps) ? pps["udp"] : 0
                icmp = ("icmp" in pps) ? pps["icmp"] : 0
                dominant = syn * 5 > pps["tcp"] * 3 && syn > udp && syn > icmp
                vector = dominant ? "syn_flood" : "ack_flood"
            }
            print misses_most_traffic() ? "unknown" : vector
        }' <<< "$RAW_LOWER"
}

if [[ "$API_ACTION" == "ban" ]]; then
    # Attack details come on stdin for a ban only; an unban gets none.
    if [[ ! -t 0 ]]; then
        RAW_DETAILS=$(cat 7>&-)
    fi

    # Infer attack vector from raw details
    RAW_LOWER=$(printf '%s' "$RAW_DETAILS" | tr '[:upper:]' '[:lower:]')

    # FastNetMon lists every protocol it tracks, including idle ones (e.g.
    # "outgoing udp traffic: 0 mbps"). Lines reporting a zero metric carry no
    # attack signal, so drop them before matching -- otherwise a SYN flood whose
    # details also mention udp at 0 mbps was mislabelled as udp_flood. Details
    # without a metric (e.g. "attack type: syn_flood") always survive.
    ZERO_METRIC_RE='(^|[^0-9.])0+(\.0+)?[[:space:]]*(mbps|kbps|gbps|bps|pps|kpps|mpps|fps|flows|packets[[:space:]]+per[[:space:]]+second)([^[:alnum:]_]|$)'
    RAW_SIGNAL=$(printf '%s\n' "$RAW_LOWER" | grep -vE "$ZERO_METRIC_RE" || true)

    # Token boundaries keep "ack" out of "packets" and "attack_type" while
    # preserving "syn_flood"/"tcp_syn".
    has_token() {
        grep -qE "(^|[^[:alnum:]])$1([^[:alnum:]]|\$)" <<< "$RAW_SIGNAL"
    }

    # FastNetMon's own verdict comes first: "Attack protocol: tcp|udp|icmp|unknown",
    # whichever of the three has the most packets toward the victim. Background SYN
    # counters or TCP ACK samples must not turn a UDP flood into a TCP rule.
    ATTACK_PROTOCOL=$(printf '%s\n' "$RAW_LOWER" | awk '/^attack protocol:/ { print $3; exit }' || true)
    case "$ATTACK_PROTOCOL" in
        udp) VECTOR="udp_flood" ;;
        icmp) VECTOR="icmp_flood" ;;
        tcp)
            if has_token syn; then
                VECTOR="syn_flood"
            elif has_token ack; then
                VECTOR="ack_flood"
            fi
            ;;
        # No usable protocol line: infer from tokens, TCP flags before udp.
        *)
            if has_token syn; then
                VECTOR="syn_flood"
            elif has_token ack; then
                VECTOR="ack_flood"
            elif has_token icmp; then
                VECTOR="icmp_flood"
            elif has_token udp; then
                VECTOR="udp_flood"
            fi
            ;;
    esac

    # Attack protocol compares only TCP, UDP and ICMP with each other, so check
    # the winner against all incoming traffic.
    if [[ "$DIRECTION" != outgoing ]]; then
        case "$VECTOR" in
            syn_flood|ack_flood) PROTOCOL=tcp ;;
            unknown) PROTOCOL=$ATTACK_PROTOCOL ;;
            *) PROTOCOL=${VECTOR%_flood} ;;
        esac
        VECTOR=$(classify_traffic "$PROTOCOL")
    fi

    # Reflector source ports (ADR 028). FastNetMon writes one line per sampled
    # packet between "Attack traffic dump" and "Flow dump", such as
    #   2026-10-19 12:00:00.000000 192.0.2.1:123 > 198.51.100.7:40000 protocol: udp frag: 0  packets: 1 size: 468 bytes ttl: 54 sample ratio: 1
    # The sample holds both directions, so an incoming attack counts only packets
    # to the victim: a flooded DNS server's answers are not reflection.
    # Sum sampled UDP packets per source port and keep ports whose share is at
    # least PREFIXD_SRC_PORT_MIN_SHARE, ranked by share, at most 64. prefixd keeps
    # only ports in its reflector-port library. Any parse trouble leaves the
    # vector as udp_flood with no ports.
    if [[ "$VECTOR" == "udp_flood" ]]; then
        SRC_PORTS=$(printf '%s\n' "$RAW_DETAILS" | awk -v share="${PREFIXD_SRC_PORT_MIN_SHARE:-0.2}" \
            -v victim="$IP" -v direction="$DIRECTION" "$ADDRESS_KEY_AWK"'
            BEGIN { victim = address_key(victim) }
            BEGIN { if (share !~ /^(0?\.[0-9]+|1(\.0*)?)$/ || share + 0 <= 0) exit 1 }
            /^Attack traffic dump/ { dump = 1; next }
            /^Flow dump/ { dump = 0 }
            !dump { next }
            {
                src = ""; dst = ""; proto = ""; packets = ""
                for (i = 2; i < NF; i++) {
                    if ($i == ">") { src = $(i - 1); dst = $(i + 1) }
                    else if ($i == "protocol:") proto = $(i + 1)
                    else if ($i == "packets:") packets = $(i + 1)
                }
                if (proto != "udp" || packets !~ /^[0-9]+$/) next
                sub(/:[0-9]+$/, "", dst)
                if (direction != "outgoing" && address_key(dst) != victim) next
                n = split(src, part, ":")
                port = part[n]
                if (n < 2 || port !~ /^[0-9]+$/ || port + 0 > 65535) next
                count[port + 0] += packets
                total += packets
            }
            END {
                if (total <= 0) exit
                for (port in count) if (count[port] >= share * total) print count[port], port
            }' | sort -k1,1nr -k2,2n | head -n 64 | awk '{ printf "%s%s", sep, $2; sep = "," }') || SRC_PORTS=""
        if [[ "$SRC_PORTS" =~ ^[0-9]+(,[0-9]+)*$ ]]; then
            VECTOR="udp_amplification"
        else
            SRC_PORTS=""
        fi
    fi
fi

# A Community ban carries the same 0.9 confidence as the native FastNetMon
# JSON adapter's default ban mapping. /v1/events does not apply that mapping
# itself; omitted confidence counts as zero in correlation.
if [[ "$API_ACTION" == "ban" ]]; then
    SRC_PORTS_FIELD=""
    [[ -n "$SRC_PORTS" ]] && SRC_PORTS_FIELD="\"top_src_ports\":[$SRC_PORTS],"
    RATE_FIELDS=$(total_rates)
    # Classify every sample first. Even six-byte JSON escapes for 64 Ki
    # characters fit comfortably below both 1 MiB request limits.
    RAW_JSON=$(printf '%s' "$RAW_DETAILS" | jq -Rs '
        if length > 65536 then .[:65536] + "\n[truncated by prefixd-fastnetmon]" else . end
    ')
    unset RAW_DETAILS RAW_LOWER RAW_SIGNAL
    PAYLOAD="{\"event_id\":\"$EVENT_ID\",\"timestamp\":\"$TIMESTAMP\",\"source\":\"fastnetmon\",\
\"victim_ip\":\"$IP\",$DIRECTION_FIELD\"vector\":\"$VECTOR\",$SRC_PORTS_FIELD\"action\":\"ban\",\
$RATE_FIELDS\"confidence\":0.9,\
\"raw_details\":{\"raw\":$RAW_JSON,\
\"direction\":\"$(json_escape "$DIRECTION")\"}}"
    unset RAW_JSON
else
    UNBAN_PPS_FIELD=""
    [[ "$DIRECTION" != "outgoing" ]] && UNBAN_PPS_FIELD="\"pps\":$PPS,"
    PAYLOAD="{\"event_id\":\"$EVENT_ID\",\"timestamp\":\"$TIMESTAMP\",\"source\":\"fastnetmon\",\
\"victim_ip\":\"$IP\",$DIRECTION_FIELD\"vector\":\"unknown\",\"action\":\"unban\",$UNBAN_PPS_FIELD\
\"raw_details\":{\"direction\":\"$(json_escape "$DIRECTION")\"}}"
fi

log "Sending $API_ACTION for $IP ($VECTOR, ${PPS} pps, event_id=$EVENT_ID)"

# FastNetMon runs the script once per ban and once per unban and never repeats
# it. Retry transport failures with the same event_id, and HTTP failures whose
# stable error `code` means the request was not processed or can safely be
# resent: request_body_timeout, rate_limited (waiting its bounded
# retry_after_seconds), retryable 503s, and gateway failures.
# Registration orders notifications, but a slow dump is not a failed send.
uptime_seconds
DEADLINE=$((NOW + REGISTRATION_LEFT))
# Only the original sender retries its payload. Wait for every predecessor,
# not just the last: a cancelled or killed middle sender can disappear first.
# Never wait under the registry or a send lock shared with other addresses.
for file in "${OLDER[@]}"; do
    (( ! UNORDERED )) || break
    check_ticket
    if ! { exec 6<"$file"; } 2>/dev/null; then
        [[ ! -e $file ]] || order_failure "cannot read earlier ticket"
        continue
    fi
    while [[ -s $file ]]; do
        uptime_seconds
        (( NOW < DEADLINE )) || break 2
        # Recheck cancellations even if the older call is still reading stdin.
        flock -s -E 75 -w 1 6 7>&- && break
        if [[ $? != 75 ]]; then
            order_failure "cannot wait for earlier report"
            break
        fi
        check_ticket
    done
    exec 6<&-
done
DELAY=$EVENT_POST_DELAY_SECONDS
while true; do
    check_ticket
    LOCKED=0
    if (( ! UNORDERED )); then
        uptime_seconds
        WAIT=$((DEADLINE - NOW))
        if (( WAIT <= 0 )); then
            order_failure "retry budget exhausted"
        elif flock -E 75 -w "$WAIT" 8; then
            LOCKED=1
        elif [[ $? == 75 ]]; then
            continue
        else
            order_failure "send lock unavailable"
        fi
    fi
    check_ticket
    MAX_TIME=$EVENT_MAX_TIME_SECONDS
    if (( ! UNORDERED )); then
        uptime_seconds
        REMAINING=$((DEADLINE - NOW))
        if (( REMAINING <= 0 )); then
            order_failure "retry budget exhausted"
        elif (( MAX_TIME > REMAINING )); then
            MAX_TIME=$REMAINING
        fi
    fi
    CURL_STATUS=0
    RESPONSE=$(curl_config | curl -sS -K - -w "\n%{http_code}" \
        --connect-timeout "$EVENT_CONNECT_TIMEOUT_SECONDS" \
        --max-time "$MAX_TIME" \
        -X POST "$PREFIXD_API/v1/events" \
        -H "Content-Type: application/json" \
        --data-binary @<(printf '%s' "$PAYLOAD") 2>&1) || CURL_STATUS=$?
    if (( LOCKED )) && ! flock -u 8; then
        exec 8>&-
        log "WARNING: send unlock failed; stopping after this attempt for $IP event_id=$EVENT_ID"
        EVENT_POST_ATTEMPTS=$ATTEMPT
    fi

    if (( CURL_STATUS == 126 || CURL_STATUS == 127 )); then
        delivery_error "cannot execute curl (exit $CURL_STATUS)"
    fi
    HTTP_CODE=${RESPONSE##*$'\n'}
    [[ $HTTP_CODE =~ ^[0-9]{3}$ ]] || HTTP_CODE=000
    BODY=$(printf '%s' "$RESPONSE" | sed '$d')

    if [[ "$CURL_STATUS" -eq 0 && "$HTTP_CODE" =~ ^2 ]]; then
        # A 2xx only proves the event was accepted. A ban can be recorded
        # without a mitigation (ownership, correlation, playbooks), and an
        # unban can find nothing live to withdraw; both say so in `status`.
        BODY=$(jq -ce 'objects | {status, event_id, mitigation_id, mitigation_ids, reason, warning}' <<< "$BODY" 2>/dev/null || true)
        STATUS=$(jq -r '.status | strings | select(test("^[a-z_]+$"))' <<< "$BODY" 2>/dev/null || true)
        MITIGATION_ID=$(jq -r '.mitigation_id // empty' <<< "$BODY" 2>/dev/null || true)
        if [[ -z "$MITIGATION_ID" ]]; then
            log "NO_MITIGATION ($HTTP_CODE, status=${STATUS:-unknown}): $BODY"
            exit 0
        fi
        log "SUCCESS ($HTTP_CODE, status=${STATUS:-unknown}): $BODY"
        exit 0
    fi

    # A gateway may send HTML or no body. A present but invalid code is not
    # the same as an absent code, and never authorizes a 503 retry.
    CODE=$(printf '%s' "$BODY" | jq -ers '
        if length == 1 and (.[0] | type == "object")
           and (.[0].code | type == "string" and test("^[a-z][a-z0-9_]{0,63}\\z"))
        then .[0].code
        elif length > 1 or (.[0] | objects | has("code")) then "invalid"
        else empty end
    ' 2>/dev/null || true)

    # A duplicate proves intent only when its recorded outcome says so. A
    # refusal or interrupted outcome must not silently become delivery success.
    if [[ "$CURL_STATUS" -eq 0 && "$API_ACTION" == "ban" && "$ATTEMPT" -gt 1 && "$HTTP_CODE:$CODE" == "409:duplicate_event" ]]; then
        if OUTCOME=$(printf '%s' "$BODY" | jq -ers '
            select(length == 1) | .[0]
            | select(type == "object")
            | select(.code == "duplicate_event")
            | .event_outcome | select(type == "object")
            | select(.outcome == "mitigated" or .outcome == "extended" or .outcome == "covered" or .outcome == "dry_run")
            | select(.outcome_mitigation_ids | type == "array" and length > 0)
            | select(.outcome_mitigation_ids | all(.[];
                type == "string" and length == 36 and test("^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")))
            | .outcome
        ' 2>/dev/null); then
            log "INTENT_RECORDED ($HTTP_CODE, outcome=$OUTCOME) event_id=$EVENT_ID"
            exit 0
        fi
        # A pause recorded the first attempt and acted on nothing. That is
        # final: a resend of this attack ID stays a duplicate after resume.
        if printf '%s' "$BODY" | jq -es '
            length == 1 and (.[0] | type == "object")
            and .[0].code == "duplicate_event"
            and (.[0].event_outcome | type == "object")
            and .[0].event_outcome.outcome == "paused"
            and (.[0].event_outcome.outcome_mitigation_ids | type == "array" and length == 0)
        ' >/dev/null 2>&1; then
            log "PAUSED ($HTTP_CODE): automatic mitigations were paused at the POP; the ban is recorded and not acted on: event_id=$EVENT_ID"
            exit 0
        fi
    fi

    RETRYABLE=0
    RETRY_DELAY=$DELAY
    if (( ATTEMPT > 1 && DELAY > 0 && ! SHORT )); then
        RETRY_DELAY=$((DELAY + RANDOM % 3))
    fi
    if [[ "$CURL_STATUS" -ne 0 ]]; then
        RETRYABLE=1
    else
        case "$HTTP_CODE:$CODE" in
            502:*|504:*|503:|408:request_body_timeout|429:rate_limited|503:storage_unavailable|503:unavailable|\
            503:lookup_unavailable|503:standby|503:fence_lost|503:shutting_down|\
            503:ban_admission_changed|503:automation_changed|503:automation_state_unavailable|\
            503:withdrawal_incomplete|503:withdrawal_unknown)
                RETRYABLE=1
                ;;
        esac
        if [[ "$RETRYABLE" -eq 1 && "$CODE" == "rate_limited" ]]; then
            # retry_after_seconds is untrusted server input: require a whole
            # nonnegative number and clamp it to the configured bound. A
            # missing or invalid value falls back to EVENT_POST_DELAY_SECONDS.
            RATE_WAIT=$(printf '%s' "$BODY" | jq -ers --argjson max "$EVENT_RETRY_AFTER_MAX_SECONDS" '
                if length == 1 and (.[0] | type == "object")
                   and .[0].code == "rate_limited"
                   and (.[0].retry_after_seconds | type == "number")
                   and (.[0].retry_after_seconds == (.[0].retry_after_seconds | floor))
                   and .[0].retry_after_seconds >= 0
                then ([.[0].retry_after_seconds, $max] | min)
                else empty end
            ' 2>/dev/null || true)
            if [[ "$RATE_WAIT" =~ ^[0-9]+$ ]]; then
                RETRY_DELAY="$RATE_WAIT"
            fi
            # A zero server hint or local cap must not create a hot loop.
            (( RETRY_DELAY >= 1 )) || RETRY_DELAY=1
        fi
    fi
    if (( ! RETRYABLE )); then
        DETAIL=$(jq -ers '
            select(length == 1) | .[0] | objects
            | (.error // .message) | strings
            | gsub("[[:cntrl:]]"; "")
        ' <<< "$BODY" 2>/dev/null || true)
        # Redact before truncation so a partial credential cannot escape.
        if [[ -n $TOKEN ]]; then
            DETAIL=${DETAIL//"$TOKEN"/[redacted]}
        fi
        log "ERROR ($HTTP_CODE, code=${CODE:-none}, curl=$CURL_STATUS): event_id=$EVENT_ID ${DETAIL:0:300}"
        exit 1
    fi
    check_ticket
    if (( EVENT_POST_ATTEMPTS && ATTEMPT >= EVENT_POST_ATTEMPTS )); then
        delivery_error "retry attempt limit reached"
    fi
    uptime_seconds
    REMAINING=$((DEADLINE - NOW))
    (( REMAINING > 0 )) || delivery_error "retry budget exhausted"
    (( RETRY_DELAY <= REMAINING )) || RETRY_DELAY=$REMAINING
    log "${API_ACTION^} for $IP not accepted (curl=$CURL_STATUS, http=$HTTP_CODE, code=${CODE:-none}), attempt $ATTEMPT; retrying in ${RETRY_DELAY}s"
    sleep "$RETRY_DELAY" 7>&-
    ATTEMPT=$((ATTEMPT + 1))
    if (( ! SHORT )); then
        DELAY=$((DELAY ? DELAY * 2 : 1))
        (( DELAY <= 15 )) || DELAY=15
    fi
done
