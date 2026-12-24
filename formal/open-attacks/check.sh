#!/usr/bin/env bash
# check.sh        the bounded check
# check.sh deep   larger bounds, no controls
# JOBS sets how many controls run at once, each with one TLC worker.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)

# run 'FAULT|RULE|SETTING ...' in a directory of its own. Without a rule every
# property must hold. With one, only that rule is checked and it must fail. A
# parse error, a timeout or another failure never counts.
run() {
    local fault rule settings setting op dir java='' status=0 expected=0 kind=INVARIANT flags=()
    local message='Model checking completed. No error has been found.'
    IFS='|' read -r fault rule settings <<< "$1"
    dir=$(mktemp -d "$work/run.XXXXXX")
    cd "$dir"
    cp "$here/OpenAttacks.tla" .
    cp "$here/OpenAttacks.cfg" run.cfg
    for setting in $settings; do
        op='='
        if [[ $setting == Shapes=* ]]; then op='<-'; fi
        grep -q "^${setting%%=*} " run.cfg || { echo "No setting ${setting%%=*}" >&2; exit 1; }
        sed -i "s/^${setting%%=*} .*/${setting%%=*} $op ${setting#*=}/" run.cfg
    done
    sed -i "s/^Fault = .*/Fault = \"$fault\"/" run.cfg
    # The release before renewal defers rules that another attack lists, and lets
    # a late retry pass the stop. The new release can inherit both. The upgrade can
    # come first, so these runs include all others and also check RulesEnd.
    if [[ $settings == *Upgrade=TRUE* ]]; then
        echo 'PROPERTY RulesEnd' >> run.cfg
        sed -i '/^INVARIANT \(HeldHasNoHolder\|EndsByStop\)$/d' run.cfg
    fi
    if [[ -n $rule ]]; then
        # TLC reads a state formula in every state only as an INVARIANT. As a
        # PROPERTY it would hold as soon as the first state satisfies it.
        expected=12
        message="Error: Invariant $rule is violated."
        if grep -q "^$rule == \[\]\[" OpenAttacks.tla; then
            kind=PROPERTY expected=13 message="Error: Action property $rule is violated."
        elif [[ $rule == RulesEnd ]]; then
            kind=PROPERTY expected=13 message='Error: Temporal properties were violated.'
        fi
        sed -i '/^INVARIANT /d; /^PROPERTY /d' run.cfg
        echo "$kind $rule" >> run.cfg
    fi
    # Coverage is slow. The bounded runs of one layout already reach every action.
    if [[ -f $work/covered && $settings == *OneShape* ]]; then flags=(-coverage 1); fi
    # A control ends soon, so the full compiler of Java costs more than it saves.
    if [[ $expected != 0 ]]; then flags=(-workers 1) java=-XX:TieredStopAtLevel=1; fi
    JAVA_TOOL_OPTIONS=$java timeout "${TLC_TIMEOUT:-300}" \
        bash "$here/../tlc.sh" "${flags[@]}" -config run.cfg OpenAttacks > run.log 2>&1 || status=$?
    if [[ $status != "$expected" ]] || ! grep -Fq "$message" run.log; then
        echo "Failed: $1" >&2
        cat run.log >&2
        exit 1
    fi
    if [[ $expected == 0 ]]; then
        echo "holds: $1"
        if [[ $fault != none ]]; then echo "$fault" >> "$work/caught"; fi
        grep -E 'states generated, .*distinct states found|Finished in' run.log | tail -2
        if [[ ! -f $work/covered ]]; then rm -rf "$dir"; return; fi
        awk '/^<.* line .* of module OpenAttacks[^>]*>:/ && $NF ~ /:[1-9][0-9]*$/ {print substr($1,2)}' run.log >> "$work/covered"
    else
        echo "$fault" >> "$work/caught"
        echo "caught: $1"
        if [[ ${SHOW_TRACES:-0} == 1 ]]; then cat run.log; fi
    fi
    rm -rf "$dir"
}

if [[ ${1:-} == one ]]; then
    run "$2"
    exit
fi
work=$(mktemp -d)
export work
trap 'rm -rf "$work"' EXIT
holds() { while read -r line; do bash "$0" one "$line" < /dev/null; done; }

if [[ ${1:-} == deep ]]; then
    export TLC_TIMEOUT=3600
    holds << 'END'
none||Shapes=AllShapes Budget=0
none||
none||Shapes=AllShapes Rules={1}
none||Budget=2 Rules={1}
none||Budget=2 Shapes=OneShape
none||Budget=0 Shapes=OneShape Rules={1,2,3}
old holder||Rules={1}
none||Upgrade=TRUE Shapes=OneShape
none||Age=4 Horizon=5 Rules={1}
none||Shapes=OneShape Rules={1} SplitExpiry=TRUE Age=5 Horizon=6
END
    exit
fi

touch "$work/covered"
# The run with TTL=4 has a finer clock: renewal starts with 2 of 4 left. With
# MinTTL=3, a final renewal clipped to the stop leaves less than the minimum;
# TTL=2 with MinTTL=3 must not renew. The run without `old holder`
# shows that other guards already imply this one.
holds << 'END'
none||Budget=0
none||Rules={1}
none||Budget=0 Shapes=OneShape Kind="manual"
none||Budget=0 Shapes=OneShape Kind="blackhole"
none||Budget=0 Shapes=OneShape Life=3
none||Budget=0 Rules={1} Age=5 Life=4 Horizon=6
none||Shapes=OneShape Rules={1} Lease=TRUE
none||Shapes=OneShape Rules={1} SplitExpiry=TRUE
none||Shapes=OneShape Rules={1} Upgrade=TRUE
old holder||Budget=0 Rules={1}
none||Budget=0 Shapes=OneShape Rules={1} TTL=4 Age=6 LastBan=2 Horizon=8
none||Budget=0 Shapes=OneShape Rules={1} TTL=4 Age=6 LastBan=2 Horizon=8 MinTTL=3
none||Budget=0 Shapes=OneShape Rules={1} TTL=2 MinTTL=3
none||Budget=0 Shapes=OneShape Rules={1} TTL=2 SecondTTL=4 Age=7 Horizon=8 Witness=TRUE
none||Budget=0 Shapes=OneShape Rules={1} TTL=4 SecondTTL=2 Age=7 Horizon=8 Witness=TRUE
none||Budget=0 Shapes=OneShape Rules={1} Witness=TRUE
END

# Every action in Input, Work and Next must generate a successor.
sed -n '/^Input ==/,/^Next ==/p' "$here/OpenAttacks.tla" | grep -oE '[A-Z][A-Za-z]+' \
    | grep -Ev '^(Input|Work|Next)$' | sort -u > "$work/actions"
missing=$(sort -u "$work/covered" | comm -23 "$work/actions" -)
if [[ -n $missing ]]; then echo "Uncovered: $missing" >&2; exit 1; fi
echo "Covered $(wc -l < "$work/actions") actions"

# In order: renewal without one guard; renewal that trusts its first read; an
# end that is not stored or not found; an unban without one part of its
# decision, and a replay that decides again; each row of the result table is
# reached; and the limits of the design that the README explains.
xargs -d '\n' -P "${JOBS:-4}" -n 1 bash "$0" one << 'END'
ended holder|NotAfterEnd|Rules={1}
unknown holds|NotAfterEnd|Rules={1}
refused holds|NotAfterEnd|Rules={1}
age|NotPastStop|Budget=0 Rules={1}
lifetime|WithinLifetime|Budget=0 Rules={1} Life=3
deadline|NotPastDeadline|Budget=0 Rules={1}
pause|NotPaused|Rules={1}
withdrawal|NotWithdrawing|
deferral|NotDeferred|Shapes=OneShape Rules={1} Upgrade=TRUE
safelist|NotSafelisted|Rules={1}
setting|NotOff|Rules={1}
policy|NotChanged|Rules={1}
turn|NotChanged|Rules={1}
turn|NotWithoutTurn|Rules={1}
kind|NotManual|Budget=0 Rules={1} Kind="manual"
kind|NotManual|Budget=0 Rules={1} Kind="blackhole"
later|NeverShorter|Budget=0 Shapes=OneShape Rules={1} TTL=4 Age=6 LastBan=2 Horizon=8
half|Paced|Budget=0 Shapes=OneShape Rules={1} TTL=4 Age=6 LastBan=2 Horizon=8
minimum|Paced|Budget=0 Shapes=OneShape Rules={1} TTL=2 MinTTL=3
unknown lease|LeaseRaisesStored|Rules={1} Lease=TRUE
rule lock|LandsAsDecided|Rules={1}
version|FreshExpiry|Shapes=OneShape Rules={1} SplitExpiry=TRUE
stamp|FreshExpiry|Shapes=OneShape Rules={1} SplitExpiry=TRUE
none|SeeExpirySkip|Shapes=OneShape Rules={1} SplitExpiry=TRUE
none|SeeExpirySave|Shapes=OneShape Rules={1} SplitExpiry=TRUE
step|RightDeadline|Budget=0 Rules={1} Age=5 Horizon=6
latest stop|RightDeadline|Budget=0 Shapes=OneShape Rules={1} TTL=2 SecondTTL=4 Age=7 Horizon=8 Witness=TRUE
shortest ttl|RightDeadline|Budget=0 Shapes=OneShape Rules={1} TTL=4 SecondTTL=2 Age=7 Horizon=8 Witness=TRUE
event order|RightHolder|Budget=0 Shapes=OneShape Rules={1} Witness=TRUE
check again|NotAfterEnd|Rules={1}
check again|NotPastDeadline|Budget=0 Rules={1}
check again|NotPaused|Rules={1}
check again|NotDeferred|Rules={1}
check again|NotWithdrawing|Rules={1}
check again|NotSafelisted|Rules={1}
unban end|NotAfterEnd|Rules={1}
unban end|NoneLeft|Rules={1}
withdraw end|NeverReopens|Rules={1}
safelist end|NotAfterEnd|Rules={1}
setting end|NotAfterEnd|Rules={1}
unknown end|NotAfterEnd|Budget=2 Shapes=OneShape Rules={1}
late answer|NotAfterEnd|Budget=2 Shapes=OneShape Rules={1}
added end|NotAfterEnd|Budget=0 Rules={1}
paired end|NotAfterEnd|Budget=0 Rules={1}
paired end|NotAfterEnd|Budget=0 Shapes=JsonShape Rules={1}
own source|UnbanEndsIts|Budget=0 Rules={1}
one ban|UnbanEndsIts|Budget=0 Rules={1}
late retry|EndsByStop|Rules={1}
expiry|RulesEnd|Budget=0 Shapes=OneShape Rules={1}
keep|UnbanSpares|Budget=0 Rules={1}
unknown keeps|UnbanSpares|Rules={1}
old keeps|ResultTable|Budget=0 Rules={1}
decide locked|UnbanSpares|Rules={1}
read again|ResultTable|Rules={1}
own rules|ResultTable|Budget=0 Rules={1}
last writer|LastKeepsTTL|Rules={1}
stored end|LastKeepsTTL|Rules={1}
kept ids|SameAnswer|Budget=0 Rules={1}
replay sets|SameAnswer|Budget=0 Rules={1}
replay plans|SameAnswer|Budget=0 Rules={1}
replay plans|ReplayIdle|Budget=0 Rules={1}
replay ends|ReplayIdle|Budget=0 Rules={1}
none|SeeSameFirst|Budget=0 Rules={1} Witness=TRUE
none|SeeSameLast|Budget=0 Rules={1} Witness=TRUE
none|SeeOwnerLast|Budget=0 Rules={1} Witness=TRUE
none|SeeOwnerFirst|Budget=0 Rules={1} Witness=TRUE
none|SeeMixed|Budget=0
none|SeeAllThree|Budget=0 Shapes=OneShape Rules={1,2,3}
none|SeeShortFinal|Budget=0 Shapes=OneShape Rules={1} TTL=4 MinTTL=4 Age=5 Horizon=6
none|SeeLater|Budget=0 Rules={1} Witness=TRUE
none|SeeAgain|Budget=0 Rules={1} Witness=TRUE
none|SeeEarlyEnd|Budget=0 Shapes=JsonShape Rules={1}
none|SeeEndLast|Rules={1}
none|SeeBanLast|Rules={1}
none|SeeRenewalWaits|Rules={1}
none|SeeUnbanWaits|Rules={1}
none|SeeUnbanAgain|Rules={1}
none|SeeTwoStores|Rules={1}
none|SeeTwoLinks|
none|SeeLateRenewal|Rules={1}
none|StopStays|Budget=0 Rules={1}
none|EntryEndsAll|Rules={1}
none|EntryEndsStored|Rules={1}
none|OffEndsAll|Budget=2 Rules={1}
none|EndStopsLate|Shapes=TwoShape Rules={1}
none|UnbanFindsAll|Rules={1}
none|WithdrawalsEndAll|Budget=2 Shapes=OneShape
END

# Every switch in the model needs a control above.
grep -oE 'On\("[a-z ]+"\)' "$here/OpenAttacks.tla" | cut -d'"' -f2 | sort -u > "$work/switches"
missing=$(sort -u "$work/caught" | comm -23 "$work/switches" -)
if [[ -n $missing ]]; then echo "No control for: $missing" >&2; exit 1; fi
echo "Covered $(wc -l < "$work/switches") guards"
