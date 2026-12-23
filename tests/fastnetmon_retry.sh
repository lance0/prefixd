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
    independent|pair-*) if [[ $(grep -cx "$TAG" calls) == 1 ]]; then printf '\n502'; exit 0; fi ;;
    busy) if [[ $(grep -c '^busy$' calls) -le 3 ]]; then printf '\n502'; exit 0; fi ;;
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
read -rt 8 _ <&4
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
if [[ ${!#} == 8 && $1 != -u ]]; then
    if [[ $TAG == behind ]]; then
        if /usr/bin/flock -n 8; then echo overtook >&3; else echo contended >&3; fi
    elif [[ $TAG == busy ]]; then
        exit 75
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
# Even a wait longer than the lock deadline does not cut the retry budget.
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
    local tag=pair-$1-$2-$3 first next=unban
    if [[ $1 == unban ]]; then next=ban; fi
    TAG=$tag bash "$script" 203.0.113.10 "$2" 100 "$1" </dev/null &
    first=$!
    ready waiting
    TAG=new bash "$script" 203.0.113.10 "$3" 100 "$next" </dev/null
    echo release >&4
    wait "$first"
    [[ $(grep -cx "$tag" calls) == "$4" ]]
}
#                 older    newer
pair ban          incoming incoming 1
pair ban          outgoing incoming 1
pair ban          incoming outgoing 2
pair ban          outgoing outgoing 1
pair ban          unknown  outgoing 2
pair ban          incoming unknown  1
pair ban          outgoing unknown  1
pair unban        incoming incoming 1
pair unban        outgoing incoming 2
pair unban        incoming outgoing 2
pair unban        outgoing outgoing 1
pair unban        unknown  unknown  1
pair unban        unknown  incoming 2
# Only one ban slot. A killed script leaves no permanent reservation.
export EVENT_MAX_BANS=1
TAG=waiting-kill bash "$script" 203.0.113.11 incoming 100 ban </dev/null &
first=$!
ready waiting
[[ $(stat -c %a "$state") == 700 && $(stat -c %a "$state"/ticket.*) == 600 ]]
call overflow ban
[[ $(tail -1 calls) == overflow && ! -s errors ]]
grep -q 'long retry pool full' log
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
grep -q 'retry state or lock unavailable' log
rm "$state"
mv private "$state"
exec 6>>"$state/registry"
flock 6
call locked ban
flock -u 6
[[ $(tail -1 calls) == locked && $(grep -c 'retry state or lock unavailable' log) == 2 ]]
if EVENT_RETRY_SECONDS=3 EVENT_POST_DELAY_SECONDS=10 call expire ban; then exit 1; fi
[[ $(grep -c 'user.err.*retry budget exhausted' errors) == 1 ]]
[[ $(grep -c '^expire$' calls) == 1 ]]
