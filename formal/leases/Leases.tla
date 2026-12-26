----------------------------- MODULE Leases -----------------------------
EXTENDS Naturals, TLC
CONSTANTS Case, Original, Interval, Window, Fault
VARIABLE s

\* One step is a renewal interval. Expiry is exclusive, including at the speaker.
Lease == 3
Margin == IF Interval + 1 > Lease THEN Interval + 1 ELSE Lease
Hold == 2
Extended == Original + Lease + 4
Horizon == Extended + Margin + Lease + 1
Batch == Case = "batch"
Controllers == IF Batch \/ Case \in {"handoff", "standby"} THEN {1, 2} ELSE {1}
Workers == IF Case = "standby" THEN {2} ELSE Controllers
Other == IF Batch \/ Case = "shared" THEN Original + 2 ELSE 0
Max(a,b) == IF a > b THEN a ELSE b
On(name) == Fault # name
Upgrade == Case = "upgrade"
Healthy == Case \in {"healthy", "shared", "upgrade"}
InitialEnd == IF Upgrade THEN 2 * Lease + 2 ELSE Lease

\* In shared and batch both rows use the same lease. high is
\* historical evidence, never an input to renewal. zero means no active row.
Inventory == Max(s.row, s.other)
Present == s.route /\ s.now < s.until
Keeper == [phase |-> "up", bound |-> Max(Original, Other), written |-> 0,
           sample |-> 0, invalid |-> FALSE, pair |-> 1, tried |-> FALSE]
Stopped == [Keeper EXCEPT !.phase = "off", !.pair = 0, !.bound = 0]
Init == s = [now |-> 0, row |-> Original, other |-> Other, high |-> Max(Original, Other),
    route |-> TRUE, until |-> InitialEnd, incarnation |-> 1, fence |-> 1,
    ready |-> IF Upgrade THEN Horizon + 1 ELSE 0, observed |-> InitialEnd,
    shortened |-> FALSE,
    db |-> "up", tx |-> "idle", pending |-> FALSE, boots |-> 0,
    k |-> [i \in Controllers |-> IF Case = "handoff" /\ i = 2 THEN Stopped ELSE Keeper],
    rpc |-> [i \in Controllers |-> 0],
    sent |-> [i \in Controllers |-> 0], renewed |-> 0, oldRead |-> FALSE,
    corrected |-> FALSE, localLower |-> FALSE, sampledOld |-> FALSE,
    short |-> FALSE, tookOver |-> FALSE, former |-> FALSE, staleAtTimeout |-> FALSE,
    wrongPair |-> FALSE, revived |-> FALSE, evidence |-> Max(Original, Other),
    fresh |-> FALSE, stopped |-> FALSE, overdueBoot |-> FALSE, between |-> FALSE]

\* Inventory is one MVCC snapshot. The generation spans the read, not the
\* COMMIT: a read started after a timeout can see the old row (ADR 036).
Read ==
    /\ s.db # "down" /\ s.now <= Window + Hold
    /\ Case \notin {"speaker", "restart", "upgrade"}
    /\ Batch => s.now = 0
    /\ \E i \in Workers :
        /\ s.k[i].phase = "up" /\ s.k[i].sample = 0
        /\ s' = [s EXCEPT !.k[i].sample = Inventory + 1]
Publish ==
    \E i \in Controllers :
      LET k == s.k[i]
          d == IF k.sample = 0 THEN 0 ELSE k.sample - 1
          valid == ~k.invalid \/ ~On("generation")
          read == IF d = 0 THEN s.now ELSE d
          b == IF ~On("replace") THEN Max(read, k.bound)
               ELSE IF On("watermark") THEN Max(read, k.written) ELSE read
      IN /\ k.phase = "up" /\ k.sample # 0
         /\ s' = [s EXCEPT !.k[i].sample = 0, !.k[i].invalid = FALSE,
              !.k[i].bound = IF valid THEN b ELSE @,
              !.k[i].written = IF valid THEN 0 ELSE @,
              !.evidence = IF valid THEN Max(@, d) ELSE @,
              !.sampledOld = @ \/ (valid /\ d = Max(Original, Other) /\ k.written = Extended),
              !.oldRead = @ \/ (valid /\ d = Original /\ s.tx = "uncertain" /\ ~k.invalid),
              !.staleAtTimeout = @ \/ (valid /\ d = Original /\ s.localLower /\ ~k.invalid),
              !.fresh = @ \/ (valid /\ d = Hold /\ s.localLower /\ (Case = "late" \/ i = 2)),
              !.corrected = @ \/ (valid /\ d = Hold /\ s.now <= Hold /\ s.localLower /\
                                    (Case = "late" \/ i = 2))]
ReadFails ==
    /\ s.db = "down"
    /\ \E i \in Controllers :
        /\ s.k[i].phase = "up" /\ s.k[i].sample # 0
        /\ s' = [s EXCEPT !.k[i].sample = 0, !.k[i].invalid = FALSE,
                 !.k[i].bound = IF On("failed read") THEN @ ELSE s.now]

\* Separate COMMIT dispatch, database visibility and notification. Only a
\* successful extension reply raises the local bound; lost replies need a read.
Extend ==
    /\ (Batch \/ Case \in {"healthy", "extension"}) /\ s.tx = "idle" /\ s.now <= Window
    /\ s.fence = 1 /\ s.db # "down" /\ s' = [s EXCEPT !.tx = "extend"]
ExtensionLands ==
    /\ s.tx \in {"extend", "lost"}
    /\ s' = [s EXCEPT !.row = IF Batch THEN Extended - 2 ELSE Extended,
             !.other = IF Batch THEN Extended ELSE @, !.high = Extended,
             !.tx = IF @ = "lost" THEN "unconfirmed" ELSE "ack"]
Acknowledge ==
    /\ s.tx = "ack"
    /\ LET deadline == IF On("batch maximum") THEN Inventory ELSE s.row
       IN s' = [s EXCEPT !.tx = "done", !.k[1].bound = deadline, !.evidence = Inventory,
                !.k[1].written = deadline]
LoseReply ==
    /\ (Batch \/ Case = "extension") /\ s.tx \in {"extend", "ack"}
    /\ s' = [s EXCEPT !.tx = IF @ = "ack" THEN "unconfirmed" ELSE "lost",
             !.k[1].bound = IF On("unknown write") THEN @ ELSE Extended]
Rollback ==
    /\ s.tx \in {"lost", "uncertain"} /\ s' = [s EXCEPT !.tx = "aborted"]

Defer ==
    /\ Case \in {"late", "handoff", "standby", "shared"} /\ s.tx = "idle"
    /\ s.fence = 1 /\ s.db # "down" /\ s.now < Hold
    /\ s' = [s EXCEPT !.tx = "defer"]
DeferralLands ==
    /\ s.tx \in {"defer", "uncertain"}
    /\ s' = [s EXCEPT !.row = Hold, !.tx = IF @ = "defer" THEN "lower" ELSE "done"]
Lower ==
    /\ s.tx = "lower" \/ (Case = "late" /\ s.tx = "defer")
    /\ s' = [s EXCEPT !.tx = IF @ = "lower" THEN "done" ELSE "uncertain",
             !.localLower = TRUE, !.k[1].written = 0,
             !.k[1].bound = IF On("owner maximum") THEN Max(Hold, Other) ELSE Hold,
             !.k[1].invalid = s.k[1].sample # 0]

\* Withdrawal: intent first, speaker delete, terminal database write last.
Withdraw ==
    /\ Case = "withdraw" /\ s.tx = "idle" /\ s.now <= Window /\ s.db # "down"
    /\ s' = [s EXCEPT !.pending = TRUE, !.tx = "delete"]
Delete == s.pending /\ s.route /\ s' = [s EXCEPT !.route = FALSE]
Finish == s.pending /\ ~s.route /\ s.db # "down"
          /\ s' = [s EXCEPT !.pending = FALSE, !.row = 0, !.tx = "done"]

Outage ==
    /\ ~Healthy /\ Case # "restart" /\ s.db = "up" /\ s.now <= Window + Hold
    /\ s' = [s EXCEPT !.db = "down"]
Reconnect == Case = "outage" /\ s.db = "down" /\ s.now <= Window + Lease
             /\ s' = [s EXCEPT !.db = "back"]
LoseFence == (Case = "handoff" \/ (Batch /\ s.tx # "idle")) /\ s.fence = 1 /\ s.now <= Window
             /\ s' = [s EXCEPT !.fence = 0]
Takeover == (Batch \/ Case = "handoff") /\ s.fence = 0 /\ s.db # "down" /\ s.k[2].phase = "up"
            /\ s' = [s EXCEPT !.fence = 2, !.between = s.tx = "ack"]
Crash ==
    /\ Case \in {"restart", "handoff", "upgrade"} /\ s.k[1].phase = "up"
    /\ (Case = "restart" \/ (s.fence # 1 /\ s.tx = "done")
        \/ (Upgrade /\ s.now < s.ready /\ s.now < Original))
    /\ s' = [s EXCEPT !.k[1] = Stopped]
Boot == IF Case = "handoff" THEN 2 ELSE 1
Adopt ==
    /\ Case \in {"restart", "handoff", "upgrade"} /\ s.k[Boot].phase = "off" /\ Present
    /\ s.db # "down" /\ (Case # "handoff" \/ s.now <= Window)
    /\ s' = [s EXCEPT !.k[Boot].phase = "seed", !.k[Boot].pair = s.incarnation,
             !.observed = IF Upgrade THEN s.until ELSE @]
SeedRead ==
    /\ s.k[Boot].phase = "seed" /\ s.db # "down"
    /\ s' = [s EXCEPT !.k[Boot].phase = "start", !.k[Boot].sample = Inventory + 1]
Start ==
    /\ s.k[Boot].phase = "start"
    /\ LET d == s.k[Boot].sample - 1
       IN s' = [s EXCEPT !.k[Boot].phase = "up", !.k[Boot].sample = 0,
           !.boots = IF @ < 2 THEN @ + 1 ELSE @,
           !.overdueBoot = Case = "restart" /\ s.now >= s.row,
           !.k[Boot].bound = IF ~On("startup") THEN s.now
                             ELSE IF d > s.now \/ ~On("overdue") THEN d ELSE 0]
\* Recovery succeeded. Further status reads can fail independently of renewals.
Status ==
    /\ Upgrade /\ s.now < s.ready /\ s.k[1].phase = "up" /\ Present
    /\ \E success \in BOOLEAN :
        s' = [s EXCEPT !.observed = IF success THEN s.until
                ELSE IF ~On("empty") THEN 0 ELSE IF ~On("plenty") THEN Horizon ELSE @]
Ready ==
    /\ Upgrade /\ s.now < s.ready /\ s.k[1].phase = "up"
    /\ s' = [s EXCEPT !.ready = s.now, !.k[1].tried = IF On("ready wake") THEN FALSE ELSE @]
SpeakerRestart ==
    /\ Case = "speaker" /\ s.incarnation = 1 /\ s.now <= Window
    /\ s' = [s EXCEPT !.incarnation = 2, !.until = 0, !.route = FALSE]
Repair ==
    /\ Case = "speaker" /\ ~s.route /\ s.db # "down" /\ s.now < s.row
    /\ s' = [s EXCEPT !.route = TRUE, !.until = s.now + Lease, !.k[1].pair = s.incarnation]

\* One renewal opportunity per time unit. A dispatched RPC may finish on
\* either side of the next tick, even after a crash, but not later (ADR 003).
Try ==
    \E i \in Workers :
      LET k == s.k[i]
          budget == IF On("rpc budget") THEN 1 ELSE 0
          due == ~Upgrade \/ ~On("shorten") \/ (s.now >= s.ready /\ On("keep"))
                 \/ s.observed < s.now + Lease
          allowed == due /\ (~On("cutoff") \/ (k.bound # 0 /\ s.now + budget <= k.bound + Margin))
      IN /\ k.phase = "up" /\ ~k.tried /\ s.rpc[i] = 0
         /\ s' = [s EXCEPT !.k[i].tried = TRUE,
                 !.stopped = @ \/ (Case = "outage" /\ ~allowed /\ Present /\ s.db = "down"),
                 !.rpc[i] = IF allowed THEN k.pair ELSE 0,
                 !.sent[i] = IF allowed THEN s.now ELSE 0]
Deliver ==
    \E i \in Controllers :
      LET ok == (~On("incarnation") \/ s.rpc[i] = s.incarnation) /\
                (~On("live") \/ s.until > s.now)
      IN /\ s.rpc[i] # 0
         /\ s' = [s EXCEPT !.rpc[i] = 0, !.sent[i] = 0,
              !.until = IF ok THEN s.now + Lease ELSE @,
              !.shortened = @ \/ (ok /\ s.now < s.ready /\ s.now + Lease < s.until),
              !.wrongPair = @ \/ (ok /\ s.rpc[i] # s.incarnation),
              !.revived = @ \/ (ok /\ s.until <= s.now),
              !.former = IF ok /\ s.now + Lease > s.until THEN i = 1 /\ s.fence # 1 ELSE @,
              !.tookOver = IF ok /\ s.now + Lease > s.until THEN i = 2 /\ s.fence = 2 ELSE @,
              !.renewed = IF ok /\ s.now + Lease > s.until THEN i ELSE @]
Drop == ~Healthy /\ \E i \in Controllers : s.rpc[i] # 0 /\
        s' = [s EXCEPT !.rpc[i] = 0, !.sent[i] = 0]
Tick ==
    /\ s.now < Horizon
    \* Batch explores order within one tick, then runs both keepers to cutoff.
    /\ Batch => (s.fence = 2 /\ s.tx \in {"done", "unconfirmed", "aborted"}
                 /\ \A i \in Controllers : s.k[i].sample = 0)
    /\ \A i \in Controllers : s.rpc[i] = 0 \/ s.sent[i] = s.now
    /\ Healthy => (s.k[1].tried /\ s.tx \notin {"ack", "extend", "lower", "defer"})
    /\ Upgrade => s.k[1].phase = "up"
    /\ s' = [s EXCEPT !.now = @ + 1,
             !.short = @ \/ (Case = "outage" /\ s.db = "down" /\ Present),
             !.until = IF @ <= s.now + 1 THEN 0 ELSE @,
             !.k = [i \in Controllers |-> [s.k[i] EXCEPT !.tried = FALSE]]]

Next == Read \/ Publish \/ ReadFails \/ Extend \/ ExtensionLands \/ Acknowledge
        \/ LoseReply \/ Rollback \/ Defer \/ DeferralLands \/ Lower
        \/ Withdraw \/ Delete \/ Finish \/ Outage \/ Reconnect \/ LoseFence \/ Takeover
        \/ Crash \/ Adopt \/ SeedRead \/ Start \/ SpeakerRestart \/ Repair
        \/ Status \/ Ready \/ Try \/ Deliver \/ Drop \/ Tick

\* Oracle: high changes only at database visibility, never at a notification.
Gone == s.now >= s.high + Margin + Lease => ~Present
OutageBound == s.db = "down" => Gone
LoopBound == s.boots = 2 => Gone
StartupStop == s.overdueBoot => s.k[1].bound = 0
Published == \A i \in Controllers : s.row # 0 => s.k[i].bound <= s.evidence
BatchBound == Batch /\ s.tx = "done" => s.k[1].bound >= s.high
CurrentPair == ~s.wrongPair
NoRevival == ~s.revived
Continuous == Healthy /\ s.now < Inventory => Present
Preserved == ~s.shortened
Normal == Upgrade /\ s.now >= s.ready + 2 => s.until <= s.now + Lease
NoReadyRestart == ~(Upgrade /\ s.boots = 2 /\ s.ready < InitialEnd - Lease /\ s.now > InitialEnd /\ Present)
Fresh == s.fresh => (\A i \in Controllers : s.k[i].bound <= Hold)
Local == Case = "late" /\ s.localLower /\ ~s.staleAtTimeout /\ s.tx # "aborted"
         /\ s.row = Hold => s.k[1].bound <= Hold
Restored == s.corrected /\ s.now >= Hold + Margin + Lease => ~Present

\* Expected counterexamples. Require the indicated history, not just a long TTL.
Strict == s.now >= Hold + Margin + Lease => ~Present
StandbyLimit == (s.tx = "done" /\ s.db = "down" /\ s.fence = 1 /\ s.renewed = 2) => Strict
LateLimit == (s.tx = "done" /\ s.oldRead /\ s.db = "down") => Strict
NoRenewal == s.renewed = 0
NoTakeover == ~(s.tookOver /\ Present /\ s.now > Lease)
NoFormer == ~(s.former /\ Present /\ s.now > Lease)
NoShort == ~(s.short /\ s.db = "back" /\ s.now > Lease /\ Present /\ s.renewed # 0)
NoLong == ~(s.db = "down" /\ s.stopped /\ s.renewed # 0 /\ s.now = Horizon /\ ~Present)
NoRecovery == ~(s.corrected /\ (Case # "late" \/ s.oldRead) /\ s.now = Horizon /\ ~Present)
NoOverlap == ~s.sampledOld
NoBatchHandoff == ~(s.between /\ s.tx = "done" /\ s.k[1].bound = Extended)
NoLostBatch == ~(s.between /\ s.tx = "unconfirmed" /\ s.k[2].bound = Extended
                 /\ s.k[1].bound = Other /\ s.tookOver)
NoLoop == ~(s.boots = 2 /\ s.now > Original /\ Present)
NoRepair == ~(s.incarnation = 2 /\ s.route /\ Present)
=============================================================================
