#!/usr/bin/env bash
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cp "$here/Ownership.tla" "$here/Numbers.tla" "$work/"
cd "$work"

# Generate each setting from the same list of properties. A negative control
# checks just its named rule; a parse error or a timeout never counts.
run() {
    local kind=$1 count=$2 guard=$3 fault=$4 rule=${5:-} add=TRUE del=TRUE
    local status=0 expected=0 message='Model checking completed. No error has been found.'
    if [[ $guard != owner || ($fault == none && $rule == KeepsReplacement) ]]; then del=FALSE; fi
    if [[ $guard != owner || ($fault == none && $rule == NoReturn) ]]; then add=FALSE; fi
    printf '%s/%s/%s: %s %s\n' "$kind" "$count" "$guard" "$fault" "$rule"
    sed -e "s/^Kind = .*/Kind = \"$kind\"/" -e "s/^Controllers = .*/Controllers = $count/" \
        -e "s/^Guard = .*/Guard = \"$guard\"/" -e "s/^Fault = .*/Fault = \"$fault\"/" \
        -e "s/^AllowLateAdd = .*/AllowLateAdd = $add/" -e "s/^AllowLateDelete = .*/AllowLateDelete = $del/" \
        "$here/Ownership.cfg" > run.cfg
    if [[ -n $rule ]]; then
        sed -i '/^INVARIANT /d; /^PROPERTY /d' run.cfg
        if [[ $rule == *Convergence || $rule == Converges ]]; then
            echo "PROPERTY $rule" >> run.cfg
            expected=13
            message='Error: Temporal properties were violated.'
        else
            echo "INVARIANT $rule" >> run.cfg
            expected=12
            message="Error: Invariant $rule is violated."
        fi
    fi
    timeout 100 bash "$here/../tlc.sh" -coverage 1 -config run.cfg Ownership > run.log 2>&1 || status=$?
    if [[ $status != "$expected" ]] || ! grep -Fq "$message" run.log; then
        cat run.log >&2
        exit 1
    fi
    if [[ -z $rule ]]; then
        grep -E 'states generated, .*distinct states found|Finished in' run.log | tail -2
        awk '/^<.* line .* of module Ownership>:/ && $NF ~ /:[1-9][0-9]*$/ {print substr($1,2)}' run.log >> covered
    else
        echo "  caught: $rule"
        if [[ ${SHOW_TRACES:-0} == 1 ]]; then cat run.log; fi
    fi
}

for n in 1 2; do
    for kind in flowspec blackhole; do run "$kind" "$n" owner none; done
done
for kind in flowspec blackhole; do
    run "$kind" 2 'delete only' none
    run "$kind" 2 barrier none
    run "$kind" 2 number none
done

# Every action in Input and Work plus StopInputs must generate a successor.
sed -n '/^Input ==/,/^Next ==/p' Ownership.tla | grep -oE '[A-Z][A-Za-z]+' | grep -Ev '^(Input|Work|Next)$' | sort -u > actions
sort -u -o covered covered
missing=$(comm -23 actions covered)
if [[ -n $missing ]]; then echo "Uncovered: $missing" >&2; exit 1; fi
echo "Covered $(wc -l < actions) actions"

for kind in flowspec blackhole; do
    run "$kind" 1 owner none NoReturn
    run "$kind" 1 owner none KeepsReplacement
    run "$kind" 1 owner none AfterRepair
    run "$kind" 1 number 'ignore payload' ExactAdoption
done
run flowspec 1 owner none StrictConvergence
run flowspec 1 window none NoReturn
run blackhole 2 owner restore NoReturn
run flowspec 2 owner reuse KeepsReplacement
run flowspec 2 owner expired FreshAdd
run blackhole 1 owner 'no reread' OneCleanup
run flowspec 1 owner precision RetiresRefusal
run flowspec 1 owner 'ignore owner' KeepsForeign
run flowspec 1 owner rewrite KeepsRequest
run flowspec 1 owner failed CompleteRead
run flowspec 1 owner partial CompleteRead
run blackhole 1 owner 'blind cleanup' CompleteRead
run flowspec 1 owner 'no repair' Converges
run blackhole 1 owner 'no repair' Converges

numbers() {
    local fault=$1 rule=${2:-} status=0 expected=0
    local message='Model checking completed. No error has been found.'
    printf 'Numbers: %s %s\n' "$fault" "$rule"
    printf 'INIT Init\nNEXT Next\nCONSTANT Fault = "%s"\n' "$fault" > numbers.cfg
    if [[ -n $rule ]]; then
        echo "INVARIANT $rule" >> numbers.cfg
        expected=12
        message="Error: Invariant $rule is violated."
    else
        echo 'INVARIANTS NoReturn KeepsReplacement CanWithdraw FloorMonotone RowMonotone Reseeded' >> numbers.cfg
    fi
    timeout 60 bash "$here/../tlc.sh" -config numbers.cfg Numbers > numbers.log 2>&1 || status=$?
    if [[ $status != "$expected" ]] || ! grep -Fq "$message" numbers.log; then
        cat numbers.log >&2
        exit 1
    fi
    if [[ -z $rule ]]; then
        grep 'distinct states found' numbers.log
    elif [[ ${SHOW_TRACES:-0} == 1 ]]; then
        cat numbers.log
    else
        echo "  caught: $rule"
    fi
}
numbers none
numbers 'no incarnation' NoReturn
numbers 'late add' NoReturn
numbers 'early delete' CanWithdraw
numbers fall FloorMonotone
numbers overwrite RowMonotone
numbers 'no reseed' CanWithdraw
numbers 'skip absent' NoReturn
numbers undrained NoReturn
numbers undrained KeepsReplacement
numbers 'late delete' KeepsReplacement
