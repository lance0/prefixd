#!/bin/bash
# Invoked under timeout by fastnetmon_vector.rs. Synchronize with the actual
# registration, curl and sleep boundaries, not wall-clock guesses.
set -euo pipefail
script=$1
cd "$2"
export XDG_RUNTIME_DIR=$PWD PREFIXD_LOG=$PWD/log PREFIXD_DEFAULTS_FILE=/dev/null
export PREFIXD_AUTH_MODE=none PREFIXD_API=http://127.0.0.1:1
mkdir bin
export PATH="$PWD/bin:$PATH"
mkfifo ready release dump
exec 3<>ready 4<>release 5<>dump
cat >bin/curl <<'EOF'
#!/bin/bash
cat >/dev/null
echo "$TAG" >> calls
case $TAG in
    old-*)
        if [[ $(grep -cx "$TAG" calls) == 1 ]]; then printf '\n502'; exit 0; fi
        echo inactive >rule ;;
    report-*)
        body=${!#}
        payload=$(cat "${body#@}")
        if jq -e '.pps * 10 < .outgoing_pps and .bps * 10 < .outgoing_bps' <<< "$payload" >/dev/null; then
            echo sent >&3
            printf '{"status":"outgoing_only"}\n202'
            exit 0
        fi
        echo active >rule
        echo sent >&3 ;;
    lost)
        body=${!#}
        jq -er '.event_id' "${body#@}" >>ids || exit 9
        if [[ $(wc -l <ids) == 1 ]]; then exit 28; fi ;;
    in-flight) echo started >&3; read -rt 8 _ <&4 || exit 9 ;;
    independent|pair-*) if [[ $(grep -cx "$TAG" calls) == 1 ]]; then printf '\n502'; exit 0; fi ;;
    busy)
        [[ -e serialized ]] || echo bypassed >>errors
        if [[ $(grep -c '^busy$' calls) -le 3 ]]; then printf '\n502'; exit 0; fi ;;
    waiting*) printf 'bad gateway\n502'; exit 0 ;;
    expire) printf '\n000'; exit 7 ;;
esac
printf '{"status":"accepted"}\n202'
EOF
cat >bin/sleep <<'EOF'
#!/bin/bash
if [[ $TAG == expire ]]; then exec /bin/sleep "$@"; fi
if [[ $TAG == busy ]]; then exit 0; fi
echo waiting >&3
read -rt 8 _ <&4 || exit 1
if [[ $TAG == waiting-dead || $TAG == waiting-kill ]]; then echo released >&3; fi
EOF
cat >bin/logger <<'EOF'
#!/bin/bash
echo "$*" >> errors
EOF
cat >bin/date <<'EOF'
#!/bin/bash
if [[ $TAG == before-input && $2 == +%FT%TZ ]]; then echo registered >&3; fi
exec /bin/date "$@"
EOF
cat >bin/flock <<'EOF'
#!/bin/bash
if [[ $TAG == stalled && ${!#} == 9 ]]; then
    /usr/bin/flock "$@" || exit 1
    echo registering >&3
    read -rt 8 _ <&4
    exit $?
fi
if [[ $1 == -s && ${!#} == 6 && ! -e queued-$TAG ]]; then
    touch "queued-$TAG"
    echo queued >&3
elif [[ $TAG == delayed && ${!#} == 6 && $1 == -s && ! -e still-waiting ]]; then
    touch still-waiting
    echo still-waiting >&3
fi
if [[ ${!#} == 8 && $1 != -u ]]; then
    if [[ $TAG == behind ]]; then
        if /usr/bin/flock -n 8; then echo overtook >&3; else echo contended >&3; fi
    elif [[ $TAG == busy && ! -e contended ]]; then
        touch contended
        exit 75
    elif [[ $TAG == busy ]]; then
        touch serialized
    fi
fi
exec /usr/bin/flock "$@"
EOF
chmod +x bin/*
ready() { local message; read -rt 6 message <&3 && [[ $message == "$1" ]]; }
call() { TAG=$1 bash "$script" "${3:-203.0.113.10}" incoming 100 "$2" </dev/null; }
root=$PWD/prefixd-fastnetmon
scope=$(printf '%s' "$PREFIXD_API" | sha256sum)
state="$root/${scope%% *}"
if [[ ${3:-} == burst ]]; then
    # Stop one registration inside its critical section. No other address
    # in this burst needs that lock, even if the first process stalls.
    call stalled ban 192.0.2.1 &
    first=$!
    ready registering
    pids=()
    for host in {2..33}; do
        call "$host" ban "192.0.2.$host" &
        pids+=("$!")
    done
    failed=0
    for pid in "${pids[@]}"; do wait "$pid" || failed=1; done
    echo release >&4
    wait "$first"
    echo "burst: $(wc -l <calls) of 33 delivered"
    (( failed == 0 ))
    diff <(printf '%s\n' stalled {2..33} | sort) <(sort calls)
    if grep -Eq 'WARNING|ERROR' log; then exit 1; fi
    exit 0
fi
# Release the old retry when the newer report queues or reaches curl.
order() {
    local direction=$1 pps=$2 expected=$3 first second boundary
    echo active >rule
    TAG=old-$direction bash "$script" 203.0.113.10 "$direction" 100 unban </dev/null &
    first=$!
    ready waiting || exit 1
    TAG=report-$direction bash "$script" 203.0.113.10 outgoing 100 ban <<EOF &
Total incoming pps: $pps
Total outgoing pps: 100
Total incoming traffic: 1 mbps
Total outgoing traffic: 100 mbps
EOF
    second=$!
    read -rt 6 boundary <&3 || exit 1
    echo release >&4
    wait "$first" || exit 1
    wait "$second" || exit 1
    if [[ $boundary == queued ]]; then ready sent || exit 1; fi
    echo "$direction unban then outgoing ban: expected $expected, got $(cat rule)"
    [[ $(cat rule) == "$expected" && $(tail -2 calls) == "old-$direction"$'\n'"report-$direction" ]]
}
failed=0
order outgoing 9 inactive || failed=1
order incoming 10 active || failed=1
(( failed == 0 ))
: >calls
# A ban still reading its dump cannot overtake an unban, even with a
# different spelling of the same IPv6 address.
TAG=before-input bash "$script" 2001:0db8:0113::0010 incoming 100 ban <dump 5>&- &
first=$!
ready registered
call end unban 2001:db8:113::10
exec 5>&-
wait "$first"
[[ $(cat calls) == end ]]
# The request already running completes before the opposite request starts.
TAG=in-flight bash "$script" 203.0.113.10 incoming 100 ban </dev/null &
first=$!
ready started
call behind unban &
second=$!
ready contended
[[ $(tail -1 calls) == in-flight ]]
echo release >&4
wait "$first"
wait "$second"
[[ $(tail -1 calls) == behind ]]
# A busy send lock must not permit a post outside the lock.
call busy ban
[[ $(grep -c '^busy$' calls) == 4 ]]
# The other controller's unban must not cancel this retry.
call independent ban &
first=$!
ready waiting
PREFIXD_API=http://127.0.0.1:2 call other unban
echo release >&4
wait "$first"
[[ $(grep -c '^independent$' calls) == 2 ]]
# Old call waits in backoff. One post means cancelled, two means delivered.
pair() {
    local tag=pair-$1-$2-$3 first second next=unban
    if [[ $1 == unban ]]; then next=ban; fi
    TAG=$tag bash "$script" 203.0.113.10 "$2" 100 "$1" </dev/null &
    first=$!
    ready waiting
    TAG=new-$tag bash "$script" 203.0.113.10 "$3" 100 "$next" </dev/null &
    second=$!
    if [[ $4 == 2 ]]; then ready queued; else wait "$second"; fi
    echo release >&4
    wait "$first"
    if [[ $4 == 2 ]]; then wait "$second"; fi
    [[ $(grep -cx "$tag" calls) == "$4" && $(tail -1 calls) == new-"$tag" ]]
}
#                 older    newer
pair ban          incoming incoming 1
pair ban          outgoing incoming 1
pair ban          incoming outgoing 2
pair ban          outgoing outgoing 1
pair ban          unknown  outgoing 2
pair ban          incoming unknown  1
pair ban          outgoing unknown  1
pair unban        incoming incoming 2
pair unban        outgoing incoming 2
pair unban        incoming outgoing 2
pair unban        outgoing outgoing 2
pair unban        unknown  unknown  2
pair unban        unknown  incoming 2
# Ban, unban, ban, unban through an outage. The first unban loses its
# reply. The last unban cancels the middle ban but waits for that replay.
call waiting-start ban &
start=$!
ready waiting
call lost unban &
first=$!
ready waiting
call middle ban &
second=$!
ready queued
call last unban &
third=$!
ready queued
# A different address sharing the send lock can still post during backoff.
call parallel ban 203.0.112.10
printf '\n\n' >&4
wait "$start"
wait "$first"
wait "$second"
wait "$third"
[[ $(tail -5 calls) == $'waiting-start\nlost\nparallel\nlost\nlast' ]]
[[ $(wc -l <ids) == 2 && $(head -1 ids) == "$(tail -1 ids)" ]]
# A waiting successor can proceed when its predecessor dies in backoff.
TAG=waiting-dead bash "$script" 203.0.113.10 incoming 100 unban </dev/null &
first=$!
ready waiting
call successor ban &
second=$!
ready queued
kill -KILL "$first"
wait "$first" 2>/dev/null || true
wait "$second"
echo release >&4
ready released
[[ $(tail -1 calls) == successor ]]
# Only one ban slot. A killed script leaves no permanent reservation.
export EVENT_MAX_BANS=1
TAG=waiting-kill bash "$script" 203.0.113.11 incoming 100 ban </dev/null &
first=$!
ready waiting
[[ $(stat -c %a "$state") == 700 && $(stat -c %a "$state"/ticket.*.ban.*) == 600 ]]
call overflow ban
[[ $(tail -1 calls) == overflow && ! -s errors ]]
grep -q 'long retry pool full' log
call reserved unban
# Overflow waits longer than a single request timeout. Releasing the
# earlier ticket after the first timed lock wait must not lose the ban.
EVENT_MAX_TIME_SECONDS=1 call delayed ban 203.0.113.11 &
second=$!
ready queued
ready still-waiting
[[ $(tail -1 calls) == reserved ]]
kill -KILL "$first"
wait "$first" 2>/dev/null || true
echo release >&4
ready released
wait "$second"
[[ $(tail -1 calls) == delayed ]]
if grep -q 'unordered ban' log; then exit 1; fi
# Pressure from a dead ban on a different stripe must not cost a slot.
before=$(grep -c 'long retry pool full' log)
call reclaimed ban
[[ $(grep -c 'long retry pool full' log) == "$before" ]]
[[ $(tail -1 calls) == reclaimed ]]
! compgen -G "$state/ticket.*" || exit 1
# Broken bookkeeping must not silence detection or follow a symlink.
mv "$state" private
ln -s private "$state"
call symlink ban
if call unsafe unban; then exit 1; fi
[[ $(tail -1 calls) == symlink ]]
grep -q 'retry state or lock unavailable; sending one unordered ban' log
grep -q 'user.err.*retry state or lock unavailable action=unban' errors
rm "$state"
mv private "$state"
# Hold the registry past the retry budget. Only a ban gets a last attempt.
exec 6>>"$state/registry.0a"
flock 6
EVENT_RETRY_SECONDS=2 call locked ban &
first=$!
if EVENT_RETRY_SECONDS=2 call locked-unban unban; then exit 1; fi
wait "$first"
flock -u 6
[[ $(tail -1 calls) == locked && $(grep -cx locked calls) == 1 ]]
[[ $(grep -c 'sending one unordered ban' log) == 2 ]]
[[ $(grep -c 'user.err.*retry state or lock unavailable action=unban' errors) == 2 ]]
if EVENT_RETRY_SECONDS=3 EVENT_POST_DELAY_SECONDS=10 call expire ban; then exit 1; fi
[[ $(grep -c 'user.err.*retry budget exhausted action=' errors) == 1 ]]
[[ $(grep -c '^expire$' calls) == 1 ]]
