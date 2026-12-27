----------------------------- MODULE Helper -----------------------------
EXTENDS Integers, TLC
CONSTANTS Lease, Fault

\* Seconds. The helper starts a read every Sample seconds, gives a read
\* Read seconds to answer, and gives a repair Answer seconds from send to
\* reply, delivery before reply. Latest-Lease is the survival horizon.
\* Controller deliveries finish by Horizon and Docker stops on time. A late
\* controller RPC (30 s wire deadline) or stalled stop is outside this model.
Answer == 5
Sample == 2
Read == 5
Short == Lease - 1
\* Same shortened upgrade window in both runs. It must outlast even
\* the 20-second initial lease: doing nothing is not a passing history.
\* 22 reaches the full 17-second repair chain: Lease = 17 fails Alive.
\* The implementation's separate 1-second fence confirmation probe is not
\* modelled here; see README.md for the 18-second production chain.
Horizon == 22
Latest == Horizon + Lease
Cutoff == Latest - Lease - Answer
End == Horizon + Answer
On(name) == Fault # name
RepairTimings ==
    {[deliver |-> 0, reply |-> 0],
     [deliver |-> 0, reply |-> Answer],
     [deliver |-> Sample, reply |-> Answer - Sample],
     [deliver |-> Answer, reply |-> 0]}

VARIABLE now, until, fresh, cPhase, cDue, cCount,
         hPhase, hSend, hDeliver, hReply, hDur,
         reads, readTick,
         lastC, lastH, orderCH, orderHC,
         longSeen, shortDur, shortened, lateH,
         lateSecond, cutoffSeen

Init ==
    /\ now = 0
    /\ until = Lease
    /\ fresh = -1
    /\ cPhase = "idle" /\ cDue = 0 /\ cCount = 0
    /\ hPhase = "idle" /\ hSend = 0 /\ hDeliver = 0 /\ hReply = 0
    /\ hDur = 0
    /\ reads = {} /\ readTick = 0
    /\ lastC = FALSE /\ lastH = FALSE
    /\ orderCH = FALSE /\ orderHC = FALSE
    /\ longSeen = FALSE /\ shortDur = FALSE
    /\ shortened = FALSE /\ lateH = FALSE
    /\ lateSecond = FALSE /\ cutoffSeen = FALSE

\* The helper watches only while more than the last lease and its reply
\* budget remain before Latest.
Watch ==
    IF On("cutoff")
    THEN now + Lease + Answer < Latest
    ELSE now < Horizon

Margin == IF On("margin") THEN Answer ELSE 0
Room ==
    LET left == Latest - now
    IN IF left > Margin THEN left - Margin ELSE 0

\* The helper requests at least Lease, subtracting its reply budget unless
\* the margin decision is broken.
Candidate ==
    IF On("floor")
    THEN Room
    ELSE Short

\* The old controller can renew at the start, and a not-yet-ready new
\* controller can renew a second time at or just before the helper cutoff.
\* Each sends Lease; arrival is immediate or after the answer budget.
ControllerTimes == {0, Cutoff - 1, Cutoff}
SendC ==
    /\ cPhase = "idle"
    /\ cCount < 2
    /\ now \in ControllerTimes
    /\ \E delay \in {0, Answer} :
        /\ now + delay <= Horizon
        /\ cPhase' = "flight"
        /\ cDue' = now + delay
    /\ UNCHANGED <<now, until, fresh, cCount, hPhase, hSend, hDeliver,
                    hReply, hDur, reads, readTick, lastC, lastH, orderCH,
                    orderHC, longSeen, shortDur, shortened, lateH,
                    lateSecond, cutoffSeen>>

DeliverC ==
    /\ cPhase = "flight" /\ now = cDue
    /\ until' = now + Lease
    /\ cPhase' = "idle"
    /\ cCount' = cCount + 1
    /\ orderHC' = (orderHC \/ lastH)
    /\ lastC' = TRUE /\ lastH' = FALSE
    /\ lateSecond' = (lateSecond
        \/ ((cCount >= 1) /\ now >= Cutoff /\ now + Lease < until))
    /\ UNCHANGED <<now, fresh, cDue, hPhase, hSend, hDeliver, hReply,
                    hDur, reads, readTick, orderCH, longSeen, shortDur,
                    shortened, lateH, cutoffSeen>>

\* A scheduled read starts, samples the lease as of its start, and answers
\* after an arbitrary delay up to Read.
ReadStart ==
    /\ Watch /\ now = readTick
    /\ \E delay \in 0..Read :
        /\ reads' = reads \cup {[start |-> now, due |-> now + delay,
                                rem |-> IF until >= now THEN until - now ELSE 0]}
        /\ readTick' = readTick + Sample
    /\ UNCHANGED <<now, until, fresh, cPhase, cDue, cCount, hPhase, hSend,
                    hDeliver, hReply, hDur, lastC, lastH, orderCH, orderHC,
                    longSeen, shortDur, shortened, lateH, lateSecond,
                    cutoffSeen>>

\* A read reply can dispatch one repair if no write is outstanding, the
\* helper is still watching, the read started after the last repair reply
\* when fresh is enforced, and the request would extend the sampled lease
\* when shortening is forbidden. Delivery then reply stay within Answer.
ReadReply ==
    /\ \E r \in reads :
        /\ r.due = now
        /\ LET d == Candidate
               can == hPhase = "idle" /\ Watch
                      /\ Room >= Lease
                      /\ (On("fresh") => r.start > fresh)
                      /\ (On("shorten") => d > r.rem)
           IN \/ /\ can
                 /\ \E t \in RepairTimings :
                      /\ now + t.deliver + t.reply <= End
                      /\ reads' = reads \ {r}
                      /\ hPhase' = "deliver"
                      /\ hSend' = now
                      /\ hDeliver' = now + t.deliver
                      /\ hReply' = now + t.deliver + t.reply
                      /\ hDur' = d
                      /\ shortDur' = (shortDur \/ (d < Lease))
                      /\ longSeen' = (longSeen \/ (d > Lease))
                      /\ UNCHANGED <<now, until, fresh, cPhase, cDue, cCount,
                                      lastC, lastH, orderCH, orderHC, shortened,
                                      lateH, lateSecond, cutoffSeen,
                                      readTick>>
                 \/ /\ ~can
                    /\ reads' = reads \ {r}
                    /\ UNCHANGED <<now, until, fresh, cPhase, cDue, cCount,
                                   hPhase, hSend, hDeliver, hReply, hDur,
                                   lastC, lastH, orderCH, orderHC, longSeen,
                                   shortDur, shortened, lateH, lateSecond,
                                   cutoffSeen, readTick>>

DeliverH ==
    /\ hPhase = "deliver" /\ now = hDeliver
    /\ until' = now + hDur
    /\ shortened' = (shortened \/ (now + hDur < until))
    /\ lateH' = (lateH \/ (now + hDur > Latest))
    /\ orderCH' = (orderCH \/ lastC)
    /\ lastH' = TRUE /\ lastC' = FALSE
    /\ hPhase' = "reply"
    /\ UNCHANGED <<now, fresh, cPhase, cDue, cCount, hSend, hDeliver,
                    hReply, hDur, reads, readTick, orderHC, longSeen,
                    shortDur, lateSecond, cutoffSeen>>

ReplyH ==
    /\ hPhase = "reply" /\ now = hReply
    /\ hPhase' = "idle"
    /\ fresh' = now
    /\ UNCHANGED <<now, until, cPhase, cDue, cCount, hSend, hDeliver,
                    hReply, hDur, reads, readTick, lastC, lastH, orderCH,
                    orderHC, longSeen, shortDur, shortened, lateH,
                    lateSecond, cutoffSeen>>

Tick ==
    /\ now < End
    /\ (cPhase /= "flight" \/ cDue > now)
    /\ (hPhase = "idle"
        \/ (hPhase = "deliver" /\ hDeliver > now)
        \/ (hPhase = "reply" /\ hReply > now))
    /\ \A r \in reads : r.due > now
    /\ (now # readTick \/ ~Watch)
    /\ now' = now + 1
    /\ cutoffSeen' = (cutoffSeen \/ ((now + 1 >= Cutoff) /\ until > now + 1))
    /\ UNCHANGED <<until, fresh, cPhase, cDue, cCount, hPhase, hSend,
                    hDeliver, hReply, hDur, reads, readTick, lastC, lastH,
                    orderCH, orderHC, longSeen, shortDur, shortened, lateH,
                    lateSecond>>

Next == ReadStart \/ ReadReply \/ SendC \/ DeliverC \/ DeliverH \/ ReplyH \/ Tick

\* Safety: a helper request is at least Lease, never shortens a lease, never
\* ends after Latest, and the lease survives through Latest - Lease.
Floor == ~shortDur
NoShorten == ~shortened
LatestBound == ~lateH
Alive == now <= Horizon => until > now
ReadCutoff == readTick - Sample < Cutoff

\* Positive histories: each is false in a reachable state.
NoOrderCH == ~orderCH
NoOrderHC == ~orderHC
NoLongCut == ~(longSeen /\ cutoffSeen)
NoLateSecond == ~lateSecond
=============================================================================
