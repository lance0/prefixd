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
    in-flight) echo started >&3; read -rt 8 _ <&4 || exit 9 ;;
    waiting*) printf 'bad gateway\n502'; exit 0 ;;
    expire) printf '\n000'; exit 7 ;;
esac
printf '{"status":"accepted"}\n202'
EOF
cat >bin/sleep <<'EOF'
#!/bin/bash
if [[ $TAG == expire ]]; then exec /bin/sleep "$@"; fi
echo waiting >&3
read -rt 8 _ <&4
EOF
cat >bin/logger <<'EOF'
#!/bin/bash
if [[ $1 == --version ]]; then
    if [[ $TAG == before-input || $TAG == behind ]]; then echo registered >&3; fi
else
    echo "$*" >> errors
fi
EOF
chmod +x bin/*
ready() { local message; read -rt 6 message <&3 && [[ $message == "$1" ]]; }
call() { TAG=$1 bash "$script" "${3:-203.0.113.10}" incoming 100 "$2" </dev/null; }
state=$PWD/prefixd-fastnetmon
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
ready registered
[[ $(tail -1 calls) == in-flight ]]
echo release >&4
wait "$first"
wait "$second"
[[ $(tail -1 calls) == behind ]]
# Backoff never owns a send lock. Both directions must stop when superseded.
for action in ban unban; do
    next=unban
    if [[ $action == unban ]]; then next=ban; fi
    call "waiting-$action" "$action" &
    first=$!
    ready waiting
    call "new-$next" "$next"
    echo release >&4
    wait "$first"
    [[ $(grep -c "^waiting-$action$" calls) == 1 && $(tail -1 calls) == "new-$next" ]]
done
# Only one ban slot. A killed script leaves no permanent reservation.
export EVENT_MAX_BANS=1
TAG=waiting-kill bash "$script" 203.0.113.11 incoming 100 ban </dev/null &
first=$!
ready waiting
[[ $(stat -c %a "$state") == 700 && $(stat -c %a "$state"/ticket.*) == 600 ]]
if call overflow ban; then exit 1; fi
! grep -q '^overflow$' calls || exit 1
grep -q 'capacity exhausted' errors
call reserved unban
kill -KILL "$first"
wait "$first" 2>/dev/null || true
echo release >&4
call reclaimed ban
[[ $(tail -1 calls) == reclaimed ]]
! compgen -G "$state/ticket.*" || exit 1
# Broken bookkeeping must not silence detection or follow a symlink.
mv "$state" private
ln -s private "$state"
call symlink ban
grep -q 'short delivery' log
rm "$state"
mv private "$state"
exec 6>>"$state/registry"
flock 6
call locked ban
flock -u 6
[[ $(tail -1 calls) == locked && $(grep -c 'short delivery' log) == 2 ]]
if EVENT_RETRY_SECONDS=3 EVENT_POST_DELAY_SECONDS=10 call expire ban; then exit 1; fi
[[ $(grep -c 'user.err.*retry budget exhausted' errors) == 1 ]]
[[ $(grep -c '^expire$' calls) == 1 ]]
