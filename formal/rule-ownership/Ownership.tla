----------------------------- MODULE Ownership -----------------------------
EXTENDS Naturals, TLC
CONSTANTS Kind, Controllers, Guard, AllowLateAdd, AllowLateDelete, Fault
VARIABLE s

\* One leased key. The numbers on local routes identify the admission that
\* wrote them, not the shared owner lease. In the numbered projection all
\* adds for admission i precede its delete, which precedes every add for
\* admission i+1. Numbers.tla checks the comparisons behind that projection.
Mine == {1, 2}
Foreign == 3
Stale == 4
Legacy == 5
WrongPayload == 6
BH == Kind = "blackhole"
Active == s.phase = "live"
Pending == s.phase = "withdrawing"
Closed == s.phase = "closed"
Idle == s.holder # 0 /\ s.job = "idle" /\ s.saved.by # s.holder
NoTurn == [by |-> 0, op |-> "idle", gen |-> 0]
Adding == s.job \in {"create", "repair"}
Intent(g, why) == [rule |-> <<Kind, g>>, actor |-> IF why = "ttl" THEN "scheduler" ELSE "operator",
                   reason |-> why, operation |-> g]

Empty == [holder |-> 1, saved |-> NoTurn, job |-> "idle", quiet |-> FALSE,
             gen |-> 0, phase |-> "closed", ttl |-> 0, request |-> Intent(0,"none"),
             cause |-> "none", rib |-> 0, walk |-> "none", add |-> 0, del |-> 0,
             late |-> 0, removed |-> "none", expiredSend |-> FALSE,
             foreignDelete |-> FALSE, blind |-> FALSE, duplicate |-> FALSE,
             refused |-> 0, installed |-> FALSE, repaired |-> FALSE, badAdoption |-> FALSE]

\* Cutover starts just after activation blocks legacy writers. A matching
\* retained rule can be adopted in place; a conflict needs outside resolution.
Init == s = Empty \/ (Guard = "number" /\
          \E row \in {Legacy, WrongPayload} :
              s = [Empty EXCEPT !.gen = 1, !.phase = "live", !.ttl = 1,
                   !.rib = row, !.installed = row = Legacy])

\* One interrupted turn can be kept across a takeover. Its owner cannot start
\* another local operation until it has unwound. A restart forgets local work,
\* not the database, the route or an RPC already outside the process.
Lose ==
    /\ ~s.quiet /\ s.holder # 0
    /\ LET keep == s.saved = NoTurn /\ (Adding \/ s.job = "delete")
       IN s' = [s EXCEPT !.holder = 0, !.job = "idle", !.walk = "none",
                !.saved = IF keep THEN [by |-> s.holder, op |-> s.job, gen |-> s.gen] ELSE @]
Restart ==
    /\ ~s.quiet /\ s.holder # 0
    /\ s' = [s EXCEPT !.holder = 0, !.job = "idle", !.walk = "none",
             !.saved = IF s.saved.by = s.holder THEN NoTurn ELSE @]
Acquire ==
    /\ s.holder = 0
    /\ \E c \in 1..Controllers : s' = [s EXCEPT !.holder = c]

\* A regained lock is not a continuation of the old turn. The switches
\* replay an old decision at dispatch, NOT a call that was already sent.
Resume ==
    /\ s.holder # 0 /\ s.saved.by = s.holder
    /\ LET old == s.saved
           resumeAdd == old.op = "repair" /\ (Fault = "expired" \/ (Fault = "restore" /\ s.ttl > 0))
           delete == old.op = "delete" /\ Fault = "reuse"
           next == IF s.rib = Foreign THEN Foreign ELSE IF resumeAdd THEN old.gen
                   ELSE IF delete THEN 0 ELSE s.rib
       IN s' = [s EXCEPT !.saved = NoTurn, !.rib = next,
                !.late = IF next # s.rib THEN 0 ELSE @,
                !.expiredSend = resumeAdd /\ Active /\ s.ttl = 0,
                !.removed = IF delete /\ s.rib \in Mine /\ s.rib > old.gen THEN "old turn" ELSE @]

\* Commit precedes dispatch. With an unknown commit result either no row
\* changed or the new row exists but no immediate RPC follows it.
Create ==
    /\ ~s.quiet /\ Idle /\ Closed /\ s.gen < 2
    /\ \E result \in {"ok", "unknown committed", "unknown aborted"} :
        s' = IF result = "unknown aborted" THEN s ELSE
            [s EXCEPT !.gen = @ + 1, !.phase = "live", !.ttl = 1,
             !.installed = FALSE, !.repaired = FALSE,
             !.job = IF result = "ok" THEN "create" ELSE "idle"]
Extend ==
    /\ ~s.quiet /\ Idle /\ Active /\ s.ttl = 1
    /\ s' = [s EXCEPT !.ttl = 2]
Tick ==
    /\ ~s.quiet /\ Active /\ s.ttl > 0
    /\ s' = [s EXCEPT !.ttl = @ - 1]
Begin(why) == [s EXCEPT !.phase = "withdrawing", !.cause = why, !.request = Intent(s.gen, why)]
Withdraw ==
    /\ ~s.quiet /\ Idle /\ Active /\ s.ttl > 0
    /\ s' = Begin("manual")
Expire ==
    /\ Idle /\ Active /\ s.ttl = 0
    /\ s' = Begin("ttl")

\* A complete inventory is required to select a repair. A failed family
\* cannot drive a mutation. A pending withdrawal has its own authority.
Missing == Active /\ s.ttl > 0 /\ s.rib \notin {Foreign, Legacy, WrongPayload, s.gen}
Adopt ==
    /\ Idle /\ Active /\ s.ttl > 0
    /\ s.rib = Legacy \/ (s.rib = WrongPayload /\ Fault = "ignore payload")
    /\ s' = [s EXCEPT !.rib = s.gen, !.badAdoption = s.rib = WrongPayload]
Repair ==
    /\ Idle /\ Missing
    /\ ~(Fault = "no repair" /\ s.removed = "after repair")
    /\ s' = [s EXCEPT !.job = "repair"]
BadRead ==
    /\ ~s.quiet /\ Idle
    /\ \E result \in {"failed", "partial"} :
        LET add == Fault = result /\ Active /\ s.ttl > 0
            drop == BH /\ Closed /\ s.rib \in Mine /\ Fault = "blind cleanup"
        IN s' = [s EXCEPT !.job = IF add THEN "repair" ELSE @,
                 !.rib = IF drop THEN 0 ELSE @, !.blind = add \/ drop]

\* Only an explicit owner refusal on a new admission retires the new row.
\* The old comparison used nanoseconds against stored microseconds.
Refuse ==
    /\ Adding /\ s.ttl > 0 /\ s.rib = Foreign
    /\ LET fresh == s.job = "create"
           nanos == 1001
           storedMicros == 1
           matches == IF Fault = "precision" THEN nanos = storedMicros * 1000
                      ELSE nanos \div 1000 = storedMicros
       IN s' = [s EXCEPT !.job = "idle", !.refused = IF fresh THEN s.gen ELSE @,
                !.phase = IF fresh /\ matches THEN "closed" ELSE @]
CancelExpired ==
    /\ Adding /\ s.ttl = 0
    /\ s' = [s EXCEPT !.job = "idle"]
Add ==
    /\ Adding /\ s.ttl > 0 /\ s.rib # Foreign
    /\ Guard = "owner" \/ s.rib \in {0, s.gen}
    /\ s' = [s EXCEPT !.rib = s.gen, !.late = 0, !.job = "idle",
             !.installed = TRUE, !.repaired = s.job = "repair" /\ s.installed /\ s.rib = 0,
             !.expiredSend = s.ttl = 0]
DelayAdd ==
    /\ ~s.quiet /\ Adding /\ s.ttl > 0 /\ s.add = 0
    /\ Guard # "delete only"
    /\ s' = [s EXCEPT !.add = s.gen, !.job = "idle", !.expiredSend = s.ttl = 0]
LandAdd ==
    /\ s.add # 0
    /\ LET accept == s.add # Stale /\ s.rib # Foreign /\ (Guard = "owner" \/ s.rib \in {0, s.add})
       IN s' = [s EXCEPT !.add = 0, !.rib = IF accept THEN s.add ELSE @,
                !.late = IF accept THEN s.add ELSE @, !.repaired = ~accept /\ @,
                !.installed = @ \/ (accept /\ s.add = s.gen)]
WindowEnds ==
    /\ Guard \in {"barrier", "window"} /\ s.add # 0
    /\ s' = [s EXCEPT !.add = 0]

\* A timed-out caller cannot recall a sent delete. Losing its reply or the
\* final database commit leaves the original request available to retry.
\* Project the floor onto the one outstanding add. An older delete cannot
\* invalidate a replacement's add, even if the key is currently absent.
FenceAdd(g) ==
    IF Guard = "number" /\ s.add \in Mine /\ s.add <= g
    THEN Stale ELSE s.add
SelectDelete ==
    /\ Idle /\ Pending /\ (Guard # "barrier" \/ s.add = 0)
    /\ ~s.quiet \/ s.rib \notin {Foreign, WrongPayload}
    /\ s' = [s EXCEPT !.job = "delete"]
DelayDelete ==
    /\ ~s.quiet /\ s.job = "delete" /\ s.del = 0
    /\ s' = [s EXCEPT !.del = s.gen, !.job = "idle"]
LandDelete ==
    /\ s.del # 0
    /\ LET hit == s.rib = Legacy \/
                  (s.rib \in Mine /\ (Guard = "owner" \/ s.rib = s.del))
       IN s' = [s EXCEPT !.del = 0, !.rib = IF hit THEN 0 ELSE @,
                !.add = IF hit \/ s.rib = 0 THEN FenceAdd(s.del) ELSE @,
                !.late = IF hit THEN 0 ELSE @,
                !.removed = IF hit /\ s.rib \in Mine /\ s.rib > s.del THEN
                              IF s.repaired THEN "after repair" ELSE "in flight"
                            ELSE @]
Delete ==
    /\ s.job = "delete"
    /\ LET allowed == s.rib \in {0, s.gen, Legacy} \/ (Guard = "owner" /\ s.rib \in Mine)
                      \/ Fault = "ignore owner"
       IN s' = [s EXCEPT !.job = IF allowed THEN "ack" ELSE "idle",
                !.add = IF allowed THEN FenceAdd(s.gen) ELSE @,
                !.rib = IF allowed THEN 0 ELSE @, !.late = 0,
                !.foreignDelete = allowed /\ s.rib = Foreign]
LostReply ==
    /\ ~s.quiet /\ s.job = "ack"
    /\ s' = [s EXCEPT !.job = "idle",
             !.request = IF Fault = "rewrite" THEN Intent(s.gen,"retry") ELSE @]
Finish ==
    /\ s.job = "ack"
    /\ s' = [s EXCEPT !.phase = "closed", !.job = "idle",
             !.walk = IF s.walk = "candidate" THEN "withdrawn" ELSE @]

\* A pass can read an empty ledger, then observe a new route before an
\* operator removes it. Neither snapshot authorizes a delete by itself.
StartWalk ==
    /\ BH /\ Idle /\ Closed /\ s.walk = "none" /\ (~s.quiet \/ s.rib \in Mine)
    /\ s' = [s EXCEPT !.walk = "ledger"]
Inventory ==
    /\ s.holder # 0 /\ s.walk = "ledger"
    /\ s' = [s EXCEPT !.walk = IF s.rib \in Mine THEN "candidate" ELSE "none"]
Orphan ==
    /\ Idle /\ s.walk \in {"candidate", "withdrawn"}
    /\ LET send == Closed /\ (s.rib \in Mine \/ Fault = "no reread")
       IN s' = [s EXCEPT !.walk = "none", !.rib = IF send /\ @ # Foreign THEN 0 ELSE @,
                !.late = IF send THEN 0 ELSE @,
                !.duplicate = send /\ s.walk = "withdrawn" /\ s.rib = 0]

OtherWriter ==
    /\ ~s.quiet /\ s.rib = 0
    /\ s' = [s EXCEPT !.rib = Foreign]
Leave ==
    /\ s.rib \in {Foreign, WrongPayload}
    /\ s' = [s EXCEPT !.rib = 0]
SpeakerLoss ==
    /\ ~s.quiet /\ s.rib \in Mine
    /\ s' = [s EXCEPT !.rib = 0, !.late = 0]
StopInputs == ~s.quiet /\ s' = [s EXCEPT !.quiet = TRUE]

Input == Lose \/ Restart \/ Create \/ Extend \/ Tick \/ Withdraw \/ BadRead
         \/ DelayAdd \/ DelayDelete \/ LostReply \/ OtherWriter \/ SpeakerLoss
Work == Acquire \/ Resume \/ Expire \/ Repair \/ Adopt \/ Refuse \/ CancelExpired \/ Add
        \/ LandAdd \/ WindowEnds \/ SelectDelete \/ LandDelete \/ Delete \/ Finish
        \/ StartWalk \/ Inventory \/ Orphan \/ Leave
Next == Input \/ Work \/ StopInputs
Spec == Init /\ [][Next]_s /\ WF_s(StopInputs) /\ WF_s(Work)

\* Neither exception excuses an old turn starting a new call.
LateAdd == AllowLateAdd /\ s.late = s.rib /\ s.rib \in Mine
LateDelete == AllowLateDelete /\ s.removed \in {"in flight", "after repair"}
\* Negative control: this requires a prior installation, not a repair that
\* first installed a rule after an uncertain admission commit.
AfterRepair == s.removed # "after repair"
NoReturn == (s.rib \in Mine /\ (Closed \/ s.rib < s.gen)) => LateAdd
KeepsReplacement == s.removed = "none" \/ LateDelete
KeepsForeign == ~s.foreignDelete
ExactAdoption == ~s.badAdoption
KeepsRequest == Pending => s.request = Intent(s.gen, s.cause)
FreshAdd == ~s.expiredSend
CompleteRead == ~s.blind
OneCleanup == ~s.duplicate
RetiresRefusal == Active => s.refused # s.gen

\* Blackholes get no permanent exception. Neither does a missing replacement.
Exact == IF Active THEN s.ttl > 0 /\ s.rib = s.gen ELSE Closed /\ s.rib = 0
Settled == s.quiet /\ s.add = 0 /\ s.del = 0 /\ s.job = "idle" /\ s.holder # 0
           /\ (Exact \/ (~BH /\ Closed /\ LateAdd))
Converges == <>[]Settled
StrictConvergence == <>[](Settled /\ Exact)
=============================================================================
