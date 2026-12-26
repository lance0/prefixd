----------------------------- MODULE Helper -----------------------------
EXTENDS Naturals, TLC
CONSTANTS Fault

\* Seconds. Lease is the minimum lease_seconds for a leased upgrade.
Lease == 20
Answer == 5
Stop == 2
Latest == 30
Short == 5
Horizon == Latest
Durations == {Short, Lease, Lease + 3}
On(name) == Fault # name

VARIABLE now, until, fresh, cPhase, cDue, hPhase, hDue, hDur,
         lastC, lastH, orderCH, orderHC, longSeen, shortDur, cutoffSeen

Init ==
    /\ now = 0
    /\ until = Lease
    /\ fresh = Lease
    /\ cPhase = "idle" /\ cDue = 0
    /\ hPhase = "idle" /\ hDue = 0 /\ hDur = Lease
    /\ lastC = FALSE /\ lastH = FALSE
    /\ orderCH = FALSE /\ orderHC = FALSE
    /\ longSeen = FALSE /\ shortDur = FALSE /\ cutoffSeen = FALSE

\* The old controller can dispatch one renewal before it stops. It always
\* asks for lease_seconds. Arrival can be delayed up to the answer budget.
SendC ==
    /\ cPhase = "idle" /\ now <= Stop
    /\ \E delay \in 0..Answer :
        /\ cPhase' = "flight"
        /\ cDue' = now + delay
    /\ UNCHANGED <<now, until, fresh, hPhase, hDue, hDur, lastC, lastH,
                    orderCH, orderHC, longSeen, shortDur, cutoffSeen>>

DeliverC ==
    /\ cPhase = "flight" /\ now = cDue
    /\ until' = now + Lease
    /\ fresh' = now + Lease
    /\ cPhase' = "done"
    /\ orderHC' = (orderHC \/ lastH)
    /\ lastC' = TRUE /\ lastH' = FALSE
    /\ UNCHANGED <<now, cDue, hPhase, hDue, hDur, orderCH, longSeen,
                    shortDur, cutoffSeen>>

\* The helper never asks for less than lease_seconds and, within the
\* latest time, leaves room for the answer budget. Its duration varies.
SendH ==
    /\ hPhase = "idle"
    /\ (On("cutoff") => (now + Lease + Answer <= Latest))
    /\ \E d \in Durations :
        /\ (On("floor") => (d >= Lease))
        /\ (On("cutoff") => (now + Answer + d <= Latest))
        /\ \E delay \in 0..Answer :
            /\ hPhase' = "flight"
            /\ hDue' = now + delay
            /\ hDur' = d
    /\ UNCHANGED <<now, until, fresh, cPhase, cDue, lastC, lastH,
                    orderCH, orderHC, longSeen, shortDur, cutoffSeen>>

DeliverH ==
    /\ hPhase = "flight" /\ now = hDue
    /\ until' = now + hDur
    /\ hPhase' = "idle"
    /\ orderCH' = (orderCH \/ lastC)
    /\ lastC' = FALSE /\ lastH' = TRUE
    /\ longSeen' = (longSeen \/ (hDur > Lease))
    /\ shortDur' = (shortDur \/ (hDur < Lease))
    /\ UNCHANGED <<now, fresh, cPhase, cDue, hDue, hDur, orderHC,
                    cutoffSeen>>

Tick ==
    /\ now < Horizon
    /\ (cPhase /= "flight" \/ cDue > now)
    /\ (hPhase /= "flight" \/ hDue > now)
    /\ now' = now + 1
    /\ cutoffSeen' = (cutoffSeen \/ ((now + 1 > Latest - Lease - Answer)
                                    /\ until >= now + 1))
    /\ UNCHANGED <<until, fresh, cPhase, cDue, hPhase, hDue, hDur,
                    lastC, lastH, orderCH, orderHC, longSeen, shortDur>>

Next == SendC \/ DeliverC \/ SendH \/ DeliverH \/ Tick

\* The helper never leaves less than the controller's fresh lease, never
\* asks for less than Lease, and never renews past the latest time.
Protected == until >= fresh
Floor == ~shortDur
LatestBound == until <= Latest

\* Positive histories: each is false in a reachable state.
NoOrderCH == ~orderCH
NoOrderHC == ~orderHC
NoLong == ~longSeen
NoCutoff == ~cutoffSeen
=============================================================================
