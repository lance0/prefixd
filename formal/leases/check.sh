#!/usr/bin/env bash
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cp "$here/Leases.tla" "$here/Helper.tla" "$work/"
cd "$work"

run() {
    local scenario=$1 fault=${2:-none} rule=${3:-} lease=${4:-} status=0 expected=0
    local module=Leases
    if [[ $scenario == helper ]]; then module=Helper; fi
    local message='Model checking completed. No error has been found.' flags=(-coverage 1)
    sed -e "s/^Case = .*/Case = \"$scenario\"/" -e "s/^Fault = .*/Fault = \"$fault\"/" \
        -e "s/^Interval = .*/Interval = $interval/" -e "s/^Window = .*/Window = $window/" \
        -e "s/^Original = .*/Original = $original/" "$here/$module.cfg" > run.cfg
    if [[ -n $lease ]]; then sed -i "s/^Lease = .*/Lease = $lease/" run.cfg; fi
    if [[ -n $rule ]]; then
        sed -i '/^INVARIANT /d' run.cfg
        echo "INVARIANT $rule" >> run.cfg
        expected=12
        message="Error: Invariant $rule is violated."
        if [[ $module == Helper ]]; then flags=(-workers 4); else flags=(-workers 1); fi
    fi
    echo "$scenario: $fault $rule"
    timeout "$limit" bash "$here/../tlc.sh" "${flags[@]}" -config run.cfg "$module" > run.log 2>&1 || status=$?
    if [[ $status != "$expected" ]] || ! grep -Fxq "$message" run.log; then
        cat run.log >&2
        exit 1
    fi
    if [[ -z $rule ]]; then
        grep -E 'states generated, .*distinct states found|Finished in' run.log | tail -2
        awk '/^<.* line .* of module .*>:/ && $NF ~ /:[1-9][0-9]*$/ {print substr($1,2)}' run.log >> "$module.covered"
    else
        echo "$fault" >> "$module.caught"
        if [[ ${SHOW_TRACES:-0} == 1 ]]; then cat run.log; fi
    fi
}

interval=2 window=1 original=9 limit=120
if [[ ${1:-} == deep ]]; then interval=4 window=4 original=13 limit=600; fi
for scenario in healthy shared outage extension withdraw speaker restart late standby handoff batch upgrade; do
    run "$scenario"
done
run helper
for module in Leases Helper; do
    sed -n '/^Next ==/,/^$/p' "$module.tla" | grep -oE '[A-Z][A-Za-z]+' | grep -vx Next | sort -u > actions
    missing=$(sort -u "$module.covered" | comm -23 actions -)
    if [[ -n $missing ]]; then echo "Uncovered $module: $missing" >&2; exit 1; fi
    echo "Covered $(wc -l < actions) $module actions"
done
if [[ ${1:-} == deep ]]; then exit; fi

# One mutation per run. The two historical faults must keep a route alive.
run outage cutoff OutageBound
run restart startup LoopBound
run restart overdue StartupStop
run outage 'rpc budget' Gone
run extension 'unknown write' Published
run batch 'unknown write' Published
run batch 'batch maximum' BatchBound
run batch watermark BatchBound
run outage 'failed read' Published
run healthy watermark Continuous
run shared 'owner maximum' Continuous
run late generation Local
run speaker incarnation CurrentPair
run outage live NoRevival
run standby replace Fresh
run standby replace Restored
run upgrade shorten Preserved
run upgrade keep Normal
run upgrade empty Preserved
run upgrade plenty Continuous
run upgrade 'ready wake' Normal

# One 20-second floor leaves the lease alive through Latest - Lease; 15 and 17 do not.
run helper none Alive 15
run helper none Alive 17

# Each helper decision has its own control.
run helper floor Floor
run helper shorten NoShorten
run helper fresh NoShorten
run helper margin LatestBound
run helper cutoff ReadCutoff

# Unmutated design: require both ADR 036 limits and positive histories.
run late none LateLimit
run standby none StandbyLimit
run healthy none NoRenewal
run healthy none NoOverlap
run batch none NoBatchHandoff
run batch none NoLostBatch
run batch none NoOverlap
run batch none NoFormer
run handoff none NoTakeover
run handoff none NoFormer
run outage none NoShort
run outage none NoLong
run late none NoRecovery
run standby none NoRecovery
run restart none NoLoop
run speaker none NoRepair
run upgrade none NoReadyRestart

run helper none NoOrderCH
run helper none NoOrderHC
run helper none NoLongCut
run helper none NoLateSecond

for module in Leases Helper; do
    grep -oE 'On\("[a-z ]+"\)' "$module.tla" | cut -d'"' -f2 | sort -u > switches
    missing=$(sort -u "$module.caught" | comm -23 switches -)
    if [[ -n $missing ]]; then echo "Missing $module controls: $missing" >&2; exit 1; fi
    echo "Covered $(wc -l < switches) $module guards"
done
