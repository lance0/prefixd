---------------------------- MODULE OpenAttacks ----------------------------
EXTENDS Naturals, FiniteSets, TLC
CONSTANTS Shapes,   \* the source layouts to start from, see AllShapes
          Rules,    \* {1} or {1, 2}
          Kind,     \* rule 1: "flowspec", or "blackhole", or "manual"
          Budget,   \* operator changes, restarts and lost or failed commits together
          TTL, MinTTL, Age, Life, LastBan, Horizon,
          Lease,    \* follow the lease bound
          Upgrade,  \* start with the release that records attacks but does not renew
          Witness,  \* record which unban came first, for the See properties
          Fault     \* one guard removed, "none" for the design
VARIABLE s

\* Two attacks on one victim, two rules, two sources. Attack 1 belongs to
\* source 1, attack 2 to s.shape.second. One time unit is half a TTL of 2.
Two == {1, 2}
Shape(second, exact, plain) == [second |-> second, exact |-> exact, plain |-> plain]
AllShapes == {Shape(1, TRUE, FALSE), Shape(1, FALSE, FALSE), Shape(2, TRUE, FALSE),
              Shape(2, FALSE, FALSE), Shape(2, FALSE, TRUE)}
DifferentSources == {x \in AllShapes : x.second = 2}
OneShape == {Shape(1, TRUE, FALSE)}
Src(a) == IF a = 1 THEN 1 ELSE s.shape.second
Exact == s.shape.exact
On(name) == Fault # name           \* this guard is in place
Min(a, b) == IF a < b THEN a ELSE b
Max(S) == CHOOSE x \in S : \A y \in S : y <= x
Least(S) == CHOOSE x \in S : \A y \in S : x <= y

Idle == [k |-> "none", a |-> 0, r |-> 0, want |-> {}, clear |-> FALSE, plan |-> {}]
NoUnban == [done |-> FALSE, kept |-> {}, held |-> {}, out |-> {}]
Unsent == [op |-> "none", x |-> 0, r |-> 0, saw |-> {}, plan |-> NoUnban,
           ans |-> "none", mode |-> FALSE, at |-> 0]
NewAttack == [ans |-> "new", mode |-> FALSE, recv |-> 0, list |-> {},
              ended |-> FALSE, over |-> FALSE]
NoRule == [st |-> "none", by |-> 0, dl |-> 0, made |-> 0, last |-> 0, held |-> FALSE]
Init == s \in {[shape |-> x, now |-> 0, left |-> Budget,
    on |-> [i \in Two |-> i = 1 \/ ~x.plain], paused |-> FALSE, safe |-> FALSE, policy |-> TRUE,
    att |-> [a \in Two |-> NewAttack],
    rule |-> [r \in Two |-> IF r = 1 /\ Kind = "manual"
                THEN [NoRule EXCEPT !.st = "live", !.dl = TTL] ELSE NoRule],
    unb |-> [u \in Two |-> NoUnban],
    job |-> Idle, sent |-> Unsent, stale |-> 0, lease |-> 0, differs |-> FALSE,
    renews |-> ~Upgrade, first |-> 0] : x \in Shapes}

---------------------------------------------------------------------------
\* Stored facts. The ghost `over` says that a decision ended the attack,
\* whatever the row says. Only the properties read it.
Lists(a, r) == r \in s.att[a].list
Young(a) == s.now < s.att[a].recv + Age
Stored(a) == s.att[a].ans # "new"
Unended(a) == s.att[a].mode /\ ~s.att[a].ended /\ (Young(a) \/ ~On("age"))
Open(a) == Unended(a) /\ s.att[a].ans \in {"open", "refused"}
Unknown(a) == Unended(a) /\ s.att[a].ans = "missing"
Holds(a, r) == Lists(a, r) /\ Unended(a) /\ s.att[a].ans = "open"
Live(r) == s.rule[r].st = "live"

\* A COMMIT that outlived its caller keeps its row locks until it resolves.
EndedBy(u, saw) == {a \in saw : Src(a) = Src(u) /\ (Exact => a = u) /\ s.att[a].mode}
Selected(u) == {r \in Two : Live(r) /\ s.rule[r].by = Src(u) /\ (Exact => s.rule[r].last = u)}
Considered(u, saw) == Selected(u) \cup
    IF On("own rules") /\ s.renews THEN {r \in Two : Live(r) /\ s.rule[r].by = Src(u)
                                /\ \E a \in EndedBy(u, saw) : Holds(a, r)} ELSE {}
SentRules == CASE s.sent.op \in {"link", "withdraw"} -> {s.sent.r}
               [] s.sent.op = "unban" -> s.sent.plan.kept \cup s.sent.plan.held \cup s.sent.plan.out
               [] OTHER -> {}
SentAttacks == CASE s.sent.op \in {"link", "answer"} -> {s.sent.x}
                 [] s.sent.op = "unban" -> EndedBy(s.sent.x, s.sent.saw)
                 [] s.sent.op = "withdraw" -> {a \in Two : Lists(a, s.sent.r)}
                 [] OTHER -> {}
Free == s.job.k = "none"          \* the lifecycle lock
Sendable == s.left > 0 /\ s.sent = Unsent
Spend(t) == [t EXCEPT !.left = @ - 1]
Send(t, op, x, r) == [Spend(t) EXCEPT !.sent = [Unsent EXCEPT !.op = op, !.x = x, !.r = r, !.at = t.now]]
Done(t) == [t EXCEPT !.job = Idle]
Raise(t, r) == IF Lease THEN [t EXCEPT !.lease = Max({@, t.rule[r].dl})] ELSE t

\* Store an end for each of these attacks. A row that is not visible yet
\* cannot be ended. `stored` is off where a negative control loses the end.
End(t, A, stored) == [t EXCEPT !.att = [a \in Two |->
    IF a \in A /\ t.att[a].mode /\ t.att[a].ans # "new" THEN
        [t.att[a] EXCEPT !.over = TRUE, !.ended = @ \/ (stored /\
            (On("unknown end") \/ t.att[a].ans # "missing"))]
    ELSE t.att[a]]]

---------------------------------------------------------------------------
\* A ban: check, store the event, link each rule, record the answer. The
\* safelist and the pause are read first; the event, each link and the answer
\* are separate commits, and each can fail, or land after its caller is gone.
Retry(a) == s.att[a].ans = "missing" /\ s.att[a].list = {}
BanCheck ==
    /\ Free
    /\ \E a \in Two, want \in (SUBSET Rules) \ {{}} :
        /\ s.sent.x # a \/ s.sent.op \notin {"store", "link", "answer"}
        /\ a \notin SentAttacks
        /\ s.now <= (IF Stored(a) THEN Horizon ELSE LastBan) /\ (~Stored(a) \/ Retry(a))
        /\ (a = 2 /\ s.shape.second = 1) => Stored(1)              \* symmetry
        /\ 2 \in want => (1 \in want \/ s.rule[1].st # "none")     \* symmetry
        /\ s' = IF s.paused
                THEN [s EXCEPT !.att[a].ans = "paused",
                      !.att[a].recv = IF Stored(a) THEN @ ELSE s.now]
                ELSE [s EXCEPT !.job = [Idle EXCEPT !.k = "ban", !.a = a, !.want = want,
                                        !.clear = ~s.safe]]
Ban == s.job.k = "ban"
Insert(t, a, mode, at) == [t EXCEPT !.att[a].ans = "missing", !.att[a].mode = mode,
    !.att[a].recv = at, !.att[a].ended = mode /\ On("early end") /\ Exact /\ t.unb[a].done]
\* The insert takes the lock of the unban with the same ID, then looks for a
\* stored end. That unban takes the lock too, so one of them sees the other.
IdBusy(op, x) == On("id lock") /\ Exact /\ s.sent.op = op /\ s.sent.x = x
BanStore ==
    /\ Ban /\ ~Stored(s.job.a) /\ ~IdBusy("unban", s.job.a)
    /\ LET a == s.job.a
           mode == s.on[Src(a)]
       IN \/ s' = Insert(s, a, mode, s.now)
          \/ s.left > 0 /\ s' = Spend(Done(s))
          \/ Sendable /\ s' = [Send(Done(s), "store", a, 0) EXCEPT !.sent.mode = mode]
\* The release without renewal does not refuse a late retry, and an attack from
\* a source without the setting has no age.
Late(a) == On("late retry") /\ s.renews /\ s.att[a].mode /\ s.now + TTL > s.att[a].recv + Age
CanLink(a, r) == s.job.clear /\ ~s.paused /\ s.policy /\ s.rule[r].st \in {"none", "live"} /\ ~Late(a)
                 /\ ((Life > 0 /\ Live(r)) => s.now + TTL <= s.rule[r].made + Life)
Link(t, a, r, at) == LET last == IF Exact THEN a ELSE 0 IN    \* only an exact unban reads it
    [t EXCEPT !.att[a].list = @ \cup {r},
    !.att[a].recv = IF t.att[a].mode THEN @ ELSE at,    \* no age: its last admission
    !.rule[r] = IF @.st = "none"
        THEN [NoRule EXCEPT !.st = "live", !.by = Src(a), !.dl = at + TTL,
              !.made = IF Life > 0 THEN at ELSE 0, !.last = last]
        ELSE [@ EXCEPT !.dl = Max({@, at + TTL}), !.last = last, !.held = FALSE]]
BanLink ==
    /\ Ban /\ Stored(s.job.a) /\ s.job.want # {}
    /\ LET a == s.job.a
           r == Least(s.job.want)
           next == [s EXCEPT !.job.want = @ \ {r}]
       IN /\ r \notin SentRules /\ a \notin SentAttacks
          /\ IF CanLink(a, r)
             THEN \/ s' = Raise(Link(next, a, r, s.now), r)
                  \/ s.left > 0 /\ s' = Spend(Link(Done(s), a, r, s.now))       \* reply lost
                  \/ Sendable /\ s' = Send(Done(s), "link", a, r)
             ELSE s' = next                                              \* refused
\* The answer opens the attack. It never clears an end.
Answer(t, a, ans) == [t EXCEPT !.att[a].ans = ans, !.att[a].ended = On("late answer") /\ @]
BanAnswer ==
    /\ Ban /\ Stored(s.job.a) /\ s.job.want = {}
    /\ LET a == s.job.a
       IN /\ a \notin SentAttacks
          /\ \/ \E ans \in IF s.att[a].list = {} THEN {"refused"} ELSE IF Cardinality(s.att[a].list) = 1
                               THEN {"open", "refused"} ELSE {"open"} :
                  \/ s' = Answer(Done(s), a, ans)
                  \/ Sendable /\ s' = [Send(Done(s), "answer", a, 0) EXCEPT !.sent.ans = ans]
             \/ s.left > 0 /\ s' = Spend(Done(s))   \* a failed answer counts as a missing one

---------------------------------------------------------------------------
\* An unban or resolve: read, then end its attacks and decide on each rule in
\* one transaction. `saw` is the set of attacks its statements could see.
Others(r, u, saw) == {b \in Two \ EndedBy(u, saw) : Lists(b, r) /\ (Open(b) \/ (On("unknown keeps") /\ Unknown(b)))}
EndKnown(a, u, saw) == a # 0 /\ (a \in EndedBy(u, saw) \/ (s.att[a].mode /\ s.att[a].ended))
Kept(u, saw) == IF ~s.renews THEN {} ELSE {r \in Considered(u, saw) :
    \/ On("keep") /\ Others(r, u, saw) # {}
    \/ On("last writer") /\ r \notin Selected(u) /\ ~EndKnown(s.rule[r].last, u, saw)}
Decide(u, saw, kept, hold) ==
    LET out == Considered(u, saw) \ kept
        held == {r \in out : s.rule[r].dl > s.now /\ (s.rule[r].held \/ hold)}
    IN [done |-> TRUE, kept |-> kept, held |-> held, out |-> out \ held]
\* Decided at time `at`. A COMMIT that lands later does not decide again.
Unban(t, u, saw, plan, at) ==
    [End(t, EndedBy(u, saw), On("unban end")) EXCEPT !.unb[u] = plan, !.att[u].over = @ \/ Exact,
        !.first = IF Witness /\ @ = 0 /\ Holds(1, 1) /\ Holds(2, 1) THEN u ELSE @,
        !.rule = [r \in Two |->
            IF r \in plan.held /\ ~s.rule[r].held THEN [s.rule[r] EXCEPT !.held = TRUE, !.dl = at + 1]
            ELSE IF r \in plan.out THEN [s.rule[r] EXCEPT !.st = "withdrawing"]
            ELSE s.rule[r]]]
Visible == {a \in Two : Stored(a)}
UnbanRead ==
    /\ Free
    /\ \E u \in Two : /\ ~s.unb[u].done /\ ~(s.sent.op = "unban" /\ s.sent.x = u)
                      /\ s' = [s EXCEPT !.job = [Idle EXCEPT !.k = "unban", !.a = u,
                               !.plan = IF On("decide locked") THEN {} ELSE Kept(u, Visible)]]
UnbanCommit ==
    /\ s.job.k = "unban"
    /\ LET u == s.job.a
           kept == IF On("decide locked") THEN Kept(u, Visible)
                   ELSE s.job.plan \cap Considered(u, Visible)
       IN /\ ~IdBusy("store", u)
          /\ Considered(u, Visible) \cap SentRules = {}
          /\ EndedBy(u, Visible) \cap SentAttacks = {}
          /\ \/ s.left > 0 /\ s' = Spend(Done(s))
             \/ \E hold \in BOOLEAN : LET plan == Decide(u, Visible, kept, hold) IN
                \/ s' = Unban(Done(s), u, Visible, plan, s.now)
                \/ Sendable /\ s' = [Send(Done(s), "unban", u, 0) EXCEPT !.sent.saw = Visible,
                                    !.sent.plan = plan, !.sent.mode = s.renews]
\* The answer comes from the stored sets alone. The controls build it from
\* the present rules or holders, or plan again.
Status(k, h, o) == IF h # {} THEN "deferred" ELSE IF o # {} THEN "withdrawn"
                   ELSE IF k # {} THEN "kept" ELSE "nothing"
Replay ==
    /\ Free
    /\ \E u \in Two :
        /\ s.unb[u].done
        /\ LET b == s.unb[u]
               first == Status(b.kept, b.held, b.out)
               held == IF On("replay sets") THEN b.held ELSE {r \in b.held : Live(r) /\ s.rule[r].held}
               kept == IF On("kept ids") THEN b.kept ELSE {r \in b.kept : Others(r, u, Visible) # {}}
               again == IF On("replay sets") THEN Status(kept, held, b.out)
                        ELSE IF held # {} THEN "deferred"
                        ELSE IF b.held \cup b.out # {} THEN "withdrawn" ELSE Status(kept, {}, {})
           IN s' = IF On("replay plans") THEN [s EXCEPT !.differs = @ \/ again # first]
                   ELSE LET new == Unban(s, u, Visible, Decide(u, Visible, Kept(u, Visible), FALSE), s.now)
                            n == new.unb[u]
                        IN [new EXCEPT !.differs = @ \/ Status(n.kept, n.held, n.out) # first]

---------------------------------------------------------------------------
\* Decisions of people, and changes of configuration. Undoing one is free.
Withdraw(t, r) ==
    LET none(a) == \A q \in t.att[a].list \ {r} : t.rule[q].st # "live" \/ t.rule[q].dl <= t.now
    IN End([t EXCEPT !.rule[r].st = "withdrawing"],
           {a \in Two : Lists(a, r) /\ none(a)}, On("withdraw end"))
PersonWithdraws ==
    /\ Free /\ s.left > 0
    /\ \E r \in Two \ SentRules :
        /\ Live(r) /\ {a \in Two : Lists(a, r)} \cap SentAttacks = {}
        /\ \/ s' = Spend(Withdraw(s, r))
           \/ Sendable /\ s' = Send(s, "withdraw", 0, r)
\* An entry can come from another POP, so it does not wait for this
\* controller's lifecycle lock. It does wait for the rows it ends.
SafelistAdd ==
    /\ s.left > 0 /\ ~s.safe /\ SentAttacks = {}
    /\ s' = Spend(End([s EXCEPT !.safe = TRUE], Two, On("safelist end")))
SafelistRemove == s.safe /\ s' = [s EXCEPT !.safe = FALSE]
\* A pause takes the control row that a link holds shared. No lifecycle lock.
Pause == s.left > 0 /\ ~s.paused /\ s.sent.op # "link" /\ s' = Spend([s EXCEPT !.paused = TRUE])
Resume == s.paused /\ s' = [s EXCEPT !.paused = FALSE]
From(i) == {a \in Two : Src(a) = i}
SettingOff ==
    /\ Free /\ s.left > 0
    /\ \E i \in Two : /\ s.on[i] /\ From(i) \cap SentAttacks = {}
                      /\ s' = Spend(End([s EXCEPT !.on[i] = FALSE], From(i), On("setting end")))
SettingOn ==
    /\ Free
    /\ \E i \in Two : ~s.on[i] /\ ~(i = 2 /\ s.shape.plain) /\ s' = [s EXCEPT !.on[i] = TRUE]
PolicyChange ==
    /\ Free
    /\ s' = IF s.policy THEN Spend([s EXCEPT !.policy = FALSE]) ELSE [s EXCEPT !.policy = TRUE]
    /\ s.policy => s.left > 0

---------------------------------------------------------------------------
\* The process stops at any step and starts again, with its files unchanged or
\* edited. Work in memory is gone, commits already sent are not. A renewal can
\* also be left waiting in a process that lost its turn to the new one.
Restart ==
    /\ s.left > 0
    /\ \E i \in {0, 1, 2}, policy \in BOOLEAN, wait \in BOOLEAN :
        /\ i # 0 => s.on[i] /\ From(i) \cap SentAttacks = {}
        /\ wait => s.job.k = "renew"
        /\ LET new == [s EXCEPT !.job = Idle, !.policy = policy, !.lease = 0,
                       !.stale = IF wait THEN s.job.r ELSE 0,
                       !.on = [j \in Two |-> j # i /\ @[j]]]
           IN s' = Spend(IF i = 0 THEN new ELSE End(new, From(i), On("startup end")))
\* The release with renewal replaces the one without it.
Upgraded == ~s.renews /\ Free /\ s' = [s EXCEPT !.renews = TRUE]
Land ==
    /\ s.sent.op # "none"
    /\ LET t == [s EXCEPT !.sent = Unsent]
           m == s.sent
       IN \/ m.op = "store" /\ s' = Insert(t, m.x, m.mode, m.at)
          \/ m.op = "link" /\ s' = Link(t, m.x, m.r, m.at)
          \/ m.op = "answer" /\ s' = Answer(t, m.x, m.ans)
          \/ m.op = "withdraw" /\ s' = Withdraw(t, m.r)
          \/ m.op = "unban" /\ s' = Unban(t, m.x, m.saw, m.plan, m.at)
Vanish == s.sent.op # "none" /\ s' = [s EXCEPT !.sent = Unsent]

---------------------------------------------------------------------------
\* Renewal. Every guard is a conjunct of May, by the name of its switch.
Holders(r) == {a \in Two :
    /\ IF On("holder") THEN Lists(a, r) /\ Unended(a) /\ s.att[a].ans \in
            {"open"} \cup IF On("unknown holds") THEN {} ELSE {"missing"}
       ELSE Lists(a, r) /\ s.att[a].mode
    /\ On("setting") => s.on[Src(a)]}
Stop(r) == LET last == Max({s.att[a].recv + Age : a \in Holders(r)})
           IN IF Life > 0 /\ On("lifetime") THEN Min(last, s.rule[r].made + Life) ELSE last
NewDeadline(r) == IF On("age") THEN Min(s.now + TTL, Stop(r)) ELSE s.now + TTL
MayStored(r) ==    \* what the database can check
    /\ On("withdrawal") => Live(r)
    /\ s.rule[r].st # "none" /\ Holders(r) # {}
    /\ On("deadline") => s.now < s.rule[r].dl
    /\ On("pause") => ~s.paused
    /\ On("deferral") => ~s.rule[r].held
    /\ On("safelist") => ~s.safe
    /\ On("kind") => ~(r = 1 /\ Kind # "flowspec")
    /\ On("half") => s.now + (TTL \div 2) >= s.rule[r].dl
    /\ On("later") => NewDeadline(r) > s.rule[r].dl
    /\ NewDeadline(r) # s.rule[r].dl
    /\ On("minimum") => NewDeadline(r) >= s.now + MinTTL
May(r) == MayStored(r) /\ (On("policy") => s.policy)
RenewRead ==
    /\ Free /\ s.renews
    /\ \E r \in Two : May(r) /\ s' = [s EXCEPT !.job = [Idle EXCEPT !.k = "renew", !.r = r]]
Write(t, r) == [t EXCEPT !.rule[r].dl = IF Holders(r) = {} THEN s.now + TTL ELSE NewDeadline(r)]
RenewCommit ==
    /\ s.job.k = "renew" /\ s.job.r \notin SentRules
    /\ LET r == s.job.r
           lease(t) == [t EXCEPT !.lease = Max({@, IF Holders(r) = {} THEN 0 ELSE NewDeadline(r)})]
       IN IF May(r) \/ ~On("check again")
          THEN \/ s' = Raise(Write(Done(s), r), r)
               \/ /\ Lease /\ s.left > 0                    \* reply lost, stored or not
                  /\ \E t \in {Write(Done(s), r), Done(s)} :
                        s' = Spend(IF On("unknown lease") THEN t ELSE lease(t))
               \/ s.left > 0 /\ s' = Spend(Done(s))
          ELSE s' = Done(s)
\* The old process still has the old policy, so only its turn stops it.
StaleRenewal ==
    /\ s.stale # 0 /\ s.stale \notin SentRules
    /\ LET t == [s EXCEPT !.stale = 0]
       IN s' = IF ~On("turn") /\ MayStored(s.stale) THEN Write(t, s.stale) ELSE t

Expire ==
    /\ Free /\ On("expiry")
    /\ \E r \in Two \ SentRules : Live(r) /\ s.rule[r].dl <= s.now
                                  /\ s' = [s EXCEPT !.rule[r] = [@ EXCEPT !.st = "withdrawing", !.last = 0, !.held = FALSE]]
LeaseRead ==
    /\ Lease
    /\ s' = [s EXCEPT !.lease = Max({0} \cup {s.rule[r].dl : r \in {q \in Two : Live(q)}})]
\* Reports stop at the horizon. Time goes on until the last deadline.
Tick == (s.now < Horizon \/ \E r \in Two : Live(r) /\ s.rule[r].dl > s.now) /\ s.job.k \notin {"ban", "unban"} /\ s' = [s EXCEPT !.now = @ + 1]

Input == BanCheck \/ UnbanRead \/ Replay \/ PersonWithdraws \/ SafelistAdd \/ SafelistRemove
         \/ Pause \/ Resume \/ SettingOff \/ SettingOn \/ PolicyChange \/ Restart \/ Upgraded
Work == BanStore \/ BanLink \/ BanAnswer \/ UnbanCommit \/ RenewCommit \/ StaleRenewal
        \/ Land \/ Vanish \/ Tick \/ RenewRead \/ LeaseRead
Next == Input \/ Work \/ Expire
\* Reports may stop at any point. Time, the expiry check, a started job and a
\* sent COMMIT may not.
Spec == Init /\ [][Next]_s /\ WF_s(Tick) /\ WF_s(Land \/ Vanish)
        /\ WF_s(BanStore \/ BanLink \/ BanAnswer \/ UnbanCommit \/ RenewCommit) /\ SF_s(Expire)

---------------------------------------------------------------------------
\* Properties. None of them reads the switch, `ended` or a guard above.
TrulyOpen(a) == s.att[a].mode /\ ~s.att[a].over /\ s.now < s.att[a].recv + Age
Holding(r) == {a \in Two : Lists(a, r) /\ TrulyOpen(a) /\ s.att[a].ans = "open"}
Listing(r) == {a \in Two : Lists(a, r) /\ TrulyOpen(a)}
Renewed(r) == /\ s'.rule[r].dl # s.rule[r].dl
              /\ \/ s.job.k = "renew" /\ s'.job.k = "none"
                 \/ s.stale # 0 /\ s'.stale = 0
Renews(P(_)) == \A r \in Two : Renewed(r) => P(r)
NotAfterEnd == [][Renews(LAMBDA r : Holding(r) # {})]_s
NotPastStop == [][Renews(LAMBDA r : \E a \in Holding(r) : s.on[Src(a)] /\ s'.rule[r].dl <= s.att[a].recv + Age)]_s
NotPastDeadline == [][Renews(LAMBDA r : s.now < s.rule[r].dl)]_s
NotPaused == [][Renews(LAMBDA r : ~s.paused)]_s
NotDeferred == [][Renews(LAMBDA r : ~s.rule[r].held)]_s
NotWithdrawing == [][Renews(LAMBDA r : s.rule[r].st = "live")]_s
NotSafelisted == [][Renews(LAMBDA r : ~s.safe)]_s
NotOff == [][Renews(LAMBDA r : \E a \in Holding(r) : s.on[Src(a)])]_s
NotChanged == [][Renews(LAMBDA r : s.policy)]_s
NotManual == [][Renews(LAMBDA r : ~(r = 1 /\ Kind # "flowspec"))]_s
NeverShorter == [][Renews(LAMBDA r : s'.rule[r].dl > s.rule[r].dl)]_s
\* Each write buys half a TTL, or reaches the stop, and is worth having.
Paced == [][Renews(LAMBDA r : /\ s'.rule[r].dl >= s.now + MinTTL
                              /\ \/ s'.rule[r].dl - s.rule[r].dl >= TTL - (TTL \div 2)
                                 \/ \E a \in Holding(r) : s'.rule[r].dl = s.att[a].recv + Age
                                 \/ Life > 0 /\ s'.rule[r].dl = s.rule[r].made + Life)]_s
LeaseStored == [][s'.lease > s.lease => \E r \in Two : s'.rule[r].st = "live" /\ s'.lease <= s'.rule[r].dl]_s

NeverReopens == \A a \in Two : Open(a) => ~s.att[a].over
SameAnswer == ~s.differs
EndsByStop == \A r \in Two : Live(r) /\ ~(r = 1 /\ Kind = "manual")
    => \E a \in Two : Lists(a, r) /\ s.rule[r].dl <= s.att[a].recv + IF s.att[a].mode THEN Age ELSE TTL
WithinLifetime == Life > 0 => \A r \in Two : Live(r) => s.rule[r].dl <= s.rule[r].made + Life
\* Limits of the design, see the README. TLC must find a trace for each.
StopStays == \A r \in Two : Live(r) /\ Holding(r) # {} => \E a \in Holding(r) : s.rule[r].dl <= s.att[a].recv + Age
EntryEndsAll == \A a \in Two : s.safe => ~Open(a)
OffEndsAll == \A a \in Two : Open(a) => s.on[Src(a)]
\* Each order in the result table is reached: TLC must refute that it is not.
\* `first` is the first unban that found both attacks open and holding rule 1.
Order(u, second) == s.first = u /\ s.shape.second = second /\ s.unb[1].done /\ s.unb[2].done /\ s.rule[1].by = 1
SeeSameFirst == ~(Order(1, 1) /\ s.unb[1].kept = {1} /\ s.unb[2].out = {1})
SeeSameLast == ~(Order(2, 1) /\ s.unb[2].kept = {1} /\ s.unb[1].held = {1})
SeeOwnerLast == ~(Order(2, 2) /\ s.unb[2].kept = {} /\ s.unb[1].out = {1})
SeeOwnerFirst == ~(Order(1, 2) /\ s.unb[1].kept = {1} /\ Live(1) /\ s.rule[1].dl > s.now)
SeeMixed == \A u \in Two : Cardinality(s.unb[u].kept) # 1 \/ s.unb[u].held \cup s.unb[u].out = {}
RulesEnd == <>[](\A r \in Two : ~Live(r))

\* What an unban did, from the state before it and the truth about each attack.
\* Unbans looks at the commit, Decides at the decision. The release without
\* renewal is not judged.
Landing(u) == s.sent.op = "unban" /\ s.sent.x = u
Saw(u) == IF Landing(u) THEN s.sent.saw ELSE Visible
Unbans(P(_, _)) == \A u \in Two :
    (s'.unb[u].done /\ ~s.unb[u].done /\ IF Landing(u) THEN s.sent.mode ELSE s.renews)
        => \A r \in Two : Live(r) => P(u, r)
Else(u, r) == Listing(r) \ EndedBy(u, Saw(u))
Same(r) == s'.rule[r] = s.rule[r]
Sends == s'.sent # s.sent /\ s'.sent.op = "unban"
Decides(P(_, _, _)) == (s.job.k = "unban" /\ s'.job.k = "none" /\ s.renews /\ (Sends \/ s'.unb # s.unb)) =>
    LET u == s.job.a
        plan == IF Sends THEN s'.sent.plan ELSE s'.unb[u]
    IN \A r \in Two : Live(r) => P(u, r, r \in plan.held \cup plan.out)
UnbanSpares == [][Unbans(LAMBDA u, r : Else(u, r) # {} => Same(r))]_s
NoneLeft == [][Unbans(LAMBDA u, r : (s.rule[r].by = Src(u) /\ Else(u, r) = {}) =>
    (\A a \in Two : Lists(a, r) => ~(Holds(a, r)' /\ s'.on[Src(a)] /\ Live(r)' /\ ~s'.rule[r].held)))]_s
ResultTable == [][Decides(LAMBDA u, r, ends : EndedBy(u, Visible) \cap Holding(r) # {} =>
    IF s.rule[r].by # Src(u) \/ Else(u, r) # {} THEN ~ends
    ELSE \/ ends
         \/ Exact /\ LET l == s.rule[r].last IN ~(l \in EndedBy(u, Visible) \/ (s.att[l].mode /\ s.att[l].over)))]_s
AsDecided == [][Unbans(LAMBDA u, r : LET plan == IF Landing(u) THEN s.sent.plan ELSE s'.unb[u] IN
    IF r \in plan.out THEN s'.rule[r].st = "withdrawing"
    ELSE IF r \in plan.held THEN s'.rule[r].held /\ s'.rule[r].dl <= s.rule[r].dl ELSE Same(r))]_s
\* Rules that lose their TTL to an unban were asked for by nobody else.
OthersKeepTTL == [][Unbans(LAMBDA u, r : (Exact /\ s.rule[r].last \notin {0, u} /\ ~s.att[s.rule[r].last].over)
    => Same(r))]_s
\* Explains why no trace needs the deferral guard.
HeldHasNoHolder == \A r \in Two : Live(r) /\ s.rule[r].held => Listing(r) = {}
=============================================================================
