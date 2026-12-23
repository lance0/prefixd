------------------------------ MODULE Numbers ------------------------------
EXTENDS Naturals, TLC
CONSTANT Fault
VARIABLE s

Max(a,b) == IF a > b THEN a ELSE b
None == [n |-> 0, boot |-> 0, op |-> "none", gen |-> 0]
Controllers == {1,2}
High == Max(s.floor, s.row.n)
\* A gap before rollback represents a consumed but unused allocation.
NextNumber == s.seq + (IF Fault = "undrained" /\ ~s.restored THEN 2 ELSE 1)
Free == s.calls[s.holder] = None
Live == s.phase = "live"
Pending == s.phase = "pending"
Call(op,n) == [n |-> n, boot |-> s.boot, op |-> op, gen |-> s.gen]

\* A matching unnumbered row has generation 1 and number zero. Generation
\* is an observer's label, never an input to the RIB ordering comparisons.
Init ==
    \E legacy \in BOOLEAN :
        s = [holder |-> 1, calls |-> [c \in Controllers |-> None],
             boot |-> 1, restored |-> FALSE, seq |-> 0, issued |-> 0,
             gen |-> 1, phase |-> "live", floor |-> 0, reserved |-> 0,
             row |-> IF legacy THEN [None EXCEPT !.gen = 1] ELSE None,
             violation |-> "none"]

Takeover == s' = [s EXCEPT !.holder = 3 - @]
Restart ==
    /\ s.boot = 1
    /\ s' = [s EXCEPT !.boot = 2, !.row = None, !.floor = 0]
Restore ==
    /\ ~s.restored
    /\ Fault = "undrained" \/ \A c \in Controllers : s.calls[c] = None
    /\ s' = [s EXCEPT !.restored = TRUE, !.reserved = 0,
             !.seq = IF Fault = "no reseed" THEN 0 ELSE High]

\* The bad order reserves a delete while the rule is still repairable.
Reserve ==
    /\ Fault = "early delete" /\ Live /\ s.reserved = 0
    /\ s' = [s EXCEPT !.reserved = NextNumber, !.seq = NextNumber]
Withdraw == Live /\ s' = [s EXCEPT !.phase = "pending"]
Reuse ==
    /\ s.phase = "closed" /\ s.gen = 1
    /\ s' = [s EXCEPT !.phase = "live", !.gen = 2, !.reserved = 0]

\* Authorization can leave one delayed call per process. In the correct
\* order a gap before the final check can waste a number, never authorize
\* a stale turn. The bad order leaves an authorized but unnumbered call.
Authorize ==
    /\ Free /\ s.issued < 4 /\ (Live \/ Pending)
    /\ LET late == (Live /\ Fault = "late add") \/ (Pending /\ Fault = "late delete")
           n == IF late THEN 0 ELSE IF Pending /\ s.reserved # 0 THEN s.reserved ELSE NextNumber
       IN s' = [s EXCEPT !.calls[s.holder] = Call(IF Live THEN "add" ELSE "delete", n),
                !.seq = Max(@, n), !.issued = @ + 1,
                !.reserved = IF Pending THEN 0 ELSE @]

\* A delete of a second, absent key shares the floor but not the row.
OtherDelete ==
    /\ Free /\ s.issued < 4
    /\ s' = [s EXCEPT !.calls[s.holder] = Call("other", NextNumber),
             !.seq = NextNumber, !.issued = @ + 1]

Land(c,repeat) ==
    LET q == s.calls[c]
        n == IF q.n = 0 THEN NextNumber ELSE q.n
        valid == q.boot = s.boot \/ Fault = "no incarnation"
        add == valid /\ q.op = "add" /\ n >= s.floor
               /\ (n >= s.row.n \/ Fault = "overwrite")
        del == valid /\ q.op = "delete"
        absent == q.op = "other" \/ s.row = None
        raise == valid /\ q.op # "add" /\ ~(absent /\ Fault = "skip absent")
        floor == IF raise THEN IF Fault = "fall" THEN n ELSE Max(n,s.floor) ELSE s.floor
        remove == del /\ s.row.n < n
        finish == remove /\ Pending /\ q.gen = s.gen
        row == IF remove THEN None ELSE IF add THEN [q EXCEPT !.n = n] ELSE s.row
    IN /\ q # None
       /\ ~repeat \/ finish
       /\ s' = [s EXCEPT !.calls[c] = IF repeat THEN [q EXCEPT !.n = n] ELSE None,
                !.row = row, !.floor = floor,
                !.seq = Max(@,n), !.phase = IF finish THEN "closed" ELSE @,
                !.violation = CASE floor < s.floor -> "floor fell"
                    [] add /\ n < s.row.n -> "row regressed"
                    [] remove /\ s.row.gen > q.gen -> "replacement lost"
                    [] add /\ (q.gen < s.gen \/ s.phase = "closed") -> "returned"
                    [] del /\ q.gen = s.gen /\ Pending /\ ~remove -> "cannot withdraw"
                    [] OTHER -> @]

Next == Takeover \/ Restart \/ Restore \/ Reserve \/ Withdraw \/ Reuse
        \/ Authorize \/ OtherDelete \/ (\E c \in Controllers, r \in BOOLEAN : Land(c,r))
FloorMonotone == s.violation # "floor fell"
RowMonotone == s.violation # "row regressed"
KeepsReplacement == s.violation # "replacement lost"
NoReturn == s.violation # "returned"
CanWithdraw == s.violation # "cannot withdraw"
Reseeded == s.seq >= High
=============================================================================
