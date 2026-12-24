---------------------------- MODULE OpenAttacks ----------------------------
EXTENDS Naturals, FiniteSets, TLC
CONSTANTS Shapes,   \* the source layouts to start from, see AllShapes
          Rules,    \* {1}, {1, 2} or {1, 2, 3}
          Kind,     \* rule 1: "flowspec", or "blackhole", or "manual"
          Budget,   \* operator changes, restarts and lost or failed commits together
          TTL, SecondTTL, MinTTL, Age, Life, LastBan, Horizon,
          Lease,    \* follow the lease bound
          SplitExpiry, \* let expiry read through an outstanding renewal
          Upgrade,  \* start with the release that records attacks but does not renew
          Witness,  \* record the first unban and count renewals, for the See properties
          Fault     \* one guard removed, "none" for the design
VARIABLE s

\* Two attacks on one victim, up to three rules, two sources. Attack 1 belongs to
\* source 1, attack 2 to s.shape.second. One time unit is half a TTL of 2.
\* A source sends its ends in one of three ways:
\*   "script"  an end names the victim and has an ID of its own
\*   "json"    an end names the victim and has the ID of its ban
\*   "alert"   an end names one ban by its ID
Two == {1, 2}
Shape(second, one, two, plain) == [second |-> second, sends |-> <<one, two>>, plain |-> plain]
Ways == {"script", "json", "alert"}
OneSource == {Shape(1, w, w, FALSE) : w \in Ways}
SameWay == {Shape(2, w, w, FALSE) : w \in Ways}
MixedWays == {Shape(2, "script", "json", FALSE), Shape(2, "script", "alert", FALSE), Shape(2, "json", "alert", FALSE)}
PlainSecond == {Shape(2, w, v, TRUE) : w \in Ways, v \in Ways}   \* source 2 lacks the setting
AllShapes == OneSource \cup SameWay \cup MixedWays \cup PlainSecond
SomeShapes == OneSource \cup {Shape(2, "alert", "alert", FALSE), Shape(2, "script", "json", FALSE), Shape(2, "alert", "script", TRUE)}
JsonShape == {Shape(1, "json", "json", FALSE)}
TwoShape == {Shape(2, "script", "json", FALSE)}
OneShape == {Shape(1, "alert", "alert", FALSE)}
Src(a) == IF a = 1 THEN 1 ELSE s.shape.second
Exact(u) == s.shape.sends[Src(u)] = "alert"      \* the end selects one ban
Pairs(u) == s.shape.sends[Src(u)] # "script"     \* the end has the ID of its ban
On(name) == Fault # name           \* this guard is in place
Min(a, b) == IF a < b THEN a ELSE b
Max(S) == CHOOSE x \in S : \A y \in S : y <= x
Least(S) == CHOOSE x \in S : \A y \in S : x <= y
Step(a) == IF a = 2 /\ SecondTTL # 0 THEN SecondTTL ELSE TTL

Idle == [k |-> "none", a |-> 0, r |-> 0, version |-> 0, want |-> {}, clear |-> FALSE, plan |-> {}, kept |-> {}]
NoUnban == [done |-> FALSE, kept |-> {}, held |-> {}, out |-> {}]
Unsent == [op |-> "none", x |-> 0, r |-> 0, saw |-> {}, plan |-> NoUnban,
           ans |-> "none", mode |-> FALSE, at |-> 0, dl |-> 0, step |-> 0]
NewAttack == [ans |-> "new", mode |-> FALSE, recv |-> 0, list |-> {},
              ended |-> FALSE, over |-> FALSE]
NoRule == [st |-> "none", by |-> 0, dl |-> 0, version |-> 0, made |-> 0, last |-> 0, held |-> FALSE]
Init == s \in {[shape |-> x, now |-> 0, left |-> Budget,
    on |-> [i \in Two |-> i = 1 \/ ~x.plain], paused |-> FALSE, safe |-> FALSE, policy |-> TRUE,
    att |-> [a \in Two |-> NewAttack],
    rule |-> [r \in Rules |-> IF r = 1 /\ Kind = "manual"
                THEN [NoRule EXCEPT !.st = "live", !.dl = TTL] ELSE NoRule],
    unb |-> [u \in Two |-> NoUnban], said |-> [u \in Two |-> NoUnban], entry |-> {},
    job |-> Idle, sent |-> Unsent, stale |-> 0, lease |-> 0, differs |-> FALSE,
    renews |-> ~Upgrade, first |-> 0, grown |-> 0, choice |-> 0] : x \in Shapes}

---------------------------------------------------------------------------
\* The ghost `over` records decisions that must leave durable evidence,
\* even if a fault loses the write. Turning a source off alone is not one.
\* An end is a permanent row that the decision adds, with the ID of the event:
\* `ended`. The event does not change. A stored unban with the ID of a ban is an
\* end of that ban too, whichever of the two commits first.
Lists(a, r) == r \in s.att[a].list
Young(a) == s.now < s.att[a].recv + Age
Stored(a) == s.att[a].ans # "new"
HasEnd(a) == (On("added end") /\ s.att[a].ended) \/ (On("paired end") /\ Pairs(a) /\ s.unb[a].done)
Unended(a) == s.att[a].mode /\ ~HasEnd(a) /\ s.on[Src(a)] /\ (Young(a) \/ ~On("old keeps"))
Open(a) == Unended(a) /\ s.att[a].ans \in {"open", "refused"}
Unknown(a) == Unended(a) /\ s.att[a].ans = "missing"
Holds(a, r) == Lists(a, r) /\ Unended(a) /\ s.att[a].ans = "open"
Live(r) == s.rule[r].st = "live"

EndedBy(u, saw) == {a \in saw :
    /\ On("own source") => Src(a) = Src(u)
    /\ On("one ban") => (Exact(u) => a = u)
    /\ s.att[a].mode}
Selected(u) == {r \in Rules : Live(r) /\ s.rule[r].by = Src(u) /\ (Exact(u) => s.rule[r].last = u)}
Considered(u, saw) == Selected(u) \cup
    IF On("own rules") /\ s.renews THEN {r \in Rules : Live(r) /\ s.rule[r].by = Src(u)
                                /\ \E a \in EndedBy(u, saw) : Holds(a, r)} ELSE {}
Listed(r) == {a \in Two : Lists(a, r)}
\* A COMMIT that outlived its caller keeps its rules locked until it resolves.
SentRules == CASE s.sent.op \in {"link", "withdraw"} -> {s.sent.r}
               [] s.sent.op = "renew" -> IF On("rule lock") THEN {s.sent.r} ELSE {}
               [] s.sent.op = "unban" -> s.sent.plan.kept \cup s.sent.plan.held \cup s.sent.plan.out
               [] OTHER -> {}
Free == s.job.k = "none"          \* the lifecycle lock
Sendable == s.left > 0 /\ s.sent = Unsent
Spend(t) == [t EXCEPT !.left = @ - 1]
Send(t, op, x, r) == [Spend(t) EXCEPT !.sent = [Unsent EXCEPT !.op = op, !.x = x, !.r = r, !.at = t.now]]
Done(t) == [t EXCEPT !.job = Idle]
Raise(t, r) == IF Lease THEN [t EXCEPT !.lease = Max({@, t.rule[r].dl})] ELSE t

\* Add an end for each of these attacks. A row that is not visible yet cannot be
\* ended. This waits for no event. `stored` is off where nothing is written.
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
        /\ s.now <= (IF Stored(a) THEN Horizon ELSE LastBan) /\ (~Stored(a) \/ Retry(a))
        /\ (a = 2 /\ s.shape.second = 1) => Stored(1) \/ (s.sent.op = "store" /\ s.sent.x = 1)   \* symmetry
        /\ \A r \in want \ {1} : r - 1 \in want \/ s.rule[r - 1].st # "none"     \* symmetry
                                   \/ (s.sent.op = "link" /\ s.sent.r = r - 1)
        /\ s' = IF s.paused
                THEN [s EXCEPT !.att[a].ans = "paused",
                      !.att[a].recv = IF Stored(a) THEN @ ELSE s.now]
                ELSE [s EXCEPT !.job = [Idle EXCEPT !.k = "ban", !.a = a, !.want = want,
                                        !.clear = ~s.safe]]
Ban == s.job.k = "ban"
Insert(t, a, mode, at) == [t EXCEPT !.att[a].ans = "missing", !.att[a].mode = mode,
    !.att[a].recv = at]
BanStore ==
    /\ Ban /\ ~Stored(s.job.a)
    /\ LET a == s.job.a
           mode == s.on[Src(a)]
       IN \/ s' = Insert(s, a, mode, s.now)
          \/ s.left > 0 /\ s' = Spend(Done(s))
          \/ Sendable /\ s' = [Send(Done(s), "store", a, 0) EXCEPT !.sent.mode = mode]
\* The release without renewal does not refuse a late retry, and an attack from
\* a source without the setting has no age.
Late(a) == On("late retry") /\ s.renews /\ s.att[a].mode /\ s.now + Step(a) > s.att[a].recv + Age
CanLink(a, r) == s.job.clear /\ ~s.paused /\ s.policy /\ s.rule[r].st \in {"none", "live"} /\ ~Late(a)
                 /\ ((Life > 0 /\ Live(r)) => s.now + Step(a) <= s.rule[r].made + Life)
Link(t, a, r, at) ==
    LET by == IF t.rule[r].st = "none" THEN Src(a) ELSE t.rule[r].by
        last == IF by # 0 /\ s.shape.sends[by] = "alert" THEN a ELSE 0 IN   \* only its unban reads it
    [t EXCEPT !.att[a].list = @ \cup {r},
    !.att[a].recv = IF t.att[a].mode THEN @ ELSE at,    \* no age: its last admission
    !.rule[r] = IF @.st = "none"
        THEN [NoRule EXCEPT !.st = "live", !.by = Src(a), !.dl = at + Step(a),
              !.made = IF Life > 0 THEN at ELSE 0, !.last = last]
        ELSE [@ EXCEPT !.dl = Max({@, at + Step(a)}), !.last = last, !.held = FALSE]]
BanLink ==
    /\ Ban /\ Stored(s.job.a) /\ s.job.want # {}
    /\ LET a == s.job.a
           r == Least(s.job.want)
           next == [s EXCEPT !.job.want = @ \ {r}]
       IN /\ r \notin SentRules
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
       IN \/ \E ans \in IF s.att[a].list = {} THEN {"refused"} ELSE IF Cardinality(s.att[a].list) = 1
                               THEN {"open", "refused"} ELSE {"open"} :
               \/ s' = Answer(Done(s), a, ans)
               \/ Sendable /\ s' = [Send(Done(s), "answer", a, 0) EXCEPT !.sent.ans = ans]
          \/ s.left > 0 /\ s' = Spend(Done(s))   \* a failed answer counts as a missing one

---------------------------------------------------------------------------
\* An unban or resolve reads its rules, takes the lock of its ID, then the rules.
\* With all locks held it reads the rules again: a COMMIT that landed meanwhile can
\* have added one. If so it starts over. Then it adds its ends and decides, in that
\* transaction. `saw` is the set of attacks its statements could see.
Others(r, u, saw) == {b \in Two \ EndedBy(u, saw) : Lists(b, r) /\ (Open(b) \/ (On("unknown keeps") /\ Unknown(b)))}
EndKnown(a, u, saw) == a # 0 /\ (a \in EndedBy(u, saw) \/ HasEnd(a)
    \/ (~On("stored end") /\ s.att[a].mode /\ ~s.on[Src(a)]))
Kept(u, saw) == IF ~s.renews THEN {} ELSE {r \in Considered(u, saw) :
    \/ On("keep") /\ Others(r, u, saw) # {}
    \/ On("last writer") /\ r \notin Selected(u) /\ ~EndKnown(s.rule[r].last, u, saw)}
\* `hold` is the set of rules whose hold is still open.
Decide(rules, kept, hold) ==
    LET out == rules \ kept
        held == {r \in out : s.rule[r].dl > s.now /\ (s.rule[r].held \/ r \in hold)}
    IN [done |-> TRUE, kept |-> kept, held |-> held, out |-> out \ held]
\* Decided at time `at`. A COMMIT that lands later does not decide again.
Unban(t, u, saw, plan, at) ==
    [End(t, EndedBy(u, saw), On("unban end")) EXCEPT !.att[u].over = @ \/ Pairs(u),
        !.unb[u] = IF On("kept ids") THEN plan ELSE [plan EXCEPT !.kept = {}],
        !.said[u] = plan,
        !.first = IF Witness /\ @ = 0 /\ Holds(1, 1) /\ Holds(2, 1) THEN u ELSE @,
        !.rule = [r \in Rules |->
            IF r \in plan.held /\ ~s.rule[r].held THEN [s.rule[r] EXCEPT !.held = TRUE, !.dl = at + 1]
            ELSE IF r \in plan.out THEN [s.rule[r] EXCEPT !.st = "withdrawing"]
            ELSE s.rule[r]]]
Visible == {a \in Two : Stored(a)}
UnbanRead ==
    /\ Free
    /\ \E u \in Two : /\ ~s.unb[u].done /\ ~(s.sent.op = "unban" /\ s.sent.x = u)
                      /\ s' = [s EXCEPT !.job = [Idle EXCEPT !.k = "unban", !.a = u,
                               !.plan = Considered(u, Visible),
                               !.kept = IF On("decide locked") THEN {} ELSE Kept(u, Visible)]]
UnbanLocked == s.job.k = "unban" /\ s.job.plan \cap SentRules = {}
Grew == On("read again") /\ ~(Considered(s.job.a, Visible) \subseteq s.job.plan)
UnbanAgain == UnbanLocked /\ Grew /\ s' = [s EXCEPT !.job.plan = Considered(s.job.a, Visible)]
UnbanCommit ==
    /\ UnbanLocked /\ ~Grew
    /\ LET u == s.job.a
           rules == IF On("read again") THEN Considered(u, Visible) ELSE {r \in s.job.plan : Live(r)}
           kept == rules \cap IF On("decide locked") THEN Kept(u, Visible) ELSE s.job.kept
       IN \/ s.left > 0 /\ s' = Spend(Done(s))      \* failed, or no time left to start over
          \/ \E hold \in SUBSET (rules \ kept) : LET plan == Decide(rules, kept, hold) IN
                \/ s' = Unban(Done(s), u, Visible, plan, s.now)
                \/ Sendable /\ s' = [Send(Done(s), "unban", u, 0) EXCEPT !.sent.saw = Visible,
                                    !.sent.plan = plan, !.sent.mode = s.renews]
\* A resend answers from the stored sets alone. `said` is the first decision, kept
\* apart from the row. The controls lose a set, read the present rules, end the
\* attacks of today, or decide again.
Replay ==
    /\ Free
    /\ \E u \in Two :
        /\ s.unb[u].done
        /\ LET now == IF On("replay sets") THEN s.unb[u]
                      ELSE [s.unb[u] EXCEPT !.held = {r \in @ : Live(r) /\ s.rule[r].held}]
               new == Unban(s, u, Visible, Decide(Considered(u, Visible), Kept(u, Visible), {}), s.now)
               same == [s EXCEPT !.differs = @ \/ now # s.said[u]]
           IN s' = IF ~On("replay plans") THEN [new EXCEPT !.said[u] = s.said[u], !.differs = @ \/ new.unb[u] # s.said[u]]
                   ELSE IF ~On("replay ends") THEN End(same, EndedBy(u, Visible), TRUE) ELSE same

---------------------------------------------------------------------------
\* Decisions of people, and changes of configuration. Undoing one is free.
\* A withdrawal ends the attacks that list the rule and, as far as it can see,
\* have no other live rule. Like an unban it decides once.
Without(r) == {a \in Listed(r) : s.att[a].mode /\
    \A q \in s.att[a].list \ {r} : ~Live(q) \/ s.rule[q].dl <= s.now}
Withdraw(t, r, A) == End([t EXCEPT !.rule[r].st = "withdrawing"], A, On("withdraw end"))
PersonWithdraws ==
    /\ Free /\ s.left > 0
    /\ \E r \in Rules \ SentRules :
        /\ Live(r)
        /\ \/ s' = Spend(Withdraw(s, r, Without(r)))
           \/ Sendable /\ s' = [Send(s, "withdraw", 0, r) EXCEPT !.sent.saw = Without(r)]
\* An entry can come from another POP, so it does not wait for this
\* controller's lifecycle lock. Its statement sees the rows of one moment, and it
\* commits later. The 0 marks a started entry.
SafelistRead ==
    /\ s.left > 0 /\ ~s.safe /\ s.entry = {}
    /\ s' = Spend([s EXCEPT !.entry = {0} \cup {a \in Visible : s.att[a].mode /\ ~HasEnd(a)}])
SafelistAdd ==
    /\ s.entry # {}
    /\ s' = End([s EXCEPT !.safe = TRUE, !.entry = {}], s.entry, On("safelist end"))
SafelistRemove == s.safe /\ s' = [s EXCEPT !.safe = FALSE]
\* A pause takes the control row that a link and a renewal hold shared. No lifecycle lock.
Pause == s.left > 0 /\ ~s.paused /\ s.sent.op \notin {"link", "renew"} /\ s' = Spend([s EXCEPT !.paused = TRUE])
Resume == s.paused /\ s' = [s EXCEPT !.paused = FALSE]
From(i) == {a \in Two : Src(a) = i}
\* A source that is off has no open attack, so turning it off writes nothing. To
\* turn it on again first adds the ends. A save does not take the lifecycle lock.
SettingOff ==
    /\ s.left > 0
    /\ \E i \in Two : s.on[i] /\ s' = Spend([s EXCEPT !.on[i] = FALSE])
SettingOn ==
    \E i \in Two : /\ ~s.on[i] /\ ~(i = 2 /\ s.shape.plain)
                  /\ s' = End([s EXCEPT !.on[i] = TRUE], From(i), On("setting end"))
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
        /\ i # 0 => s.on[i]
        /\ wait => s.job.k = "renew"
        /\ LET new == [s EXCEPT !.job = Idle, !.policy = policy, !.lease = 0,
                       !.stale = IF wait THEN s.job.r ELSE 0,
                       !.on = [j \in Two |-> j # i /\ @[j]]]
           IN s' = Spend(new)
\* The release with renewal replaces the one without it.
Upgraded == ~s.renews /\ Free /\ s' = [s EXCEPT !.renews = TRUE]
---------------------------------------------------------------------------
\* Renewal. Every guard is a conjunct of May, by the name of its switch.
Holders(r) == {a \in Listed(r) :
    /\ s.att[a].mode
    /\ On("ended holder") => ~HasEnd(a)
    /\ On("old holder") => Young(a)
    /\ s.att[a].ans \in {"open"} \cup (IF On("unknown holds") THEN {} ELSE {"missing"})
                              \cup (IF On("refused holds") THEN {} ELSE {"refused"})
    /\ On("setting") => s.on[Src(a)]}
\* Attack numbers stand for UUID order. Rank before applying the rule-wide cap.
Pick(H) ==
    LET latest == Max({s.att[a].recv + Age : a \in H})
        tied == {a \in H : ~On("latest stop") \/ s.att[a].recv + Age = latest}
        shortest == Least({Step(a) : a \in tied})
        ids == {a \in tied : ~On("shortest ttl") \/ Step(a) = shortest}
    IN IF On("event order") THEN Least(ids) ELSE Max(ids)
\* With no holder only a faulty post-lock check can write.
RenewStep(r) == IF SecondTTL = 0 \/ Holders(r) = {} THEN TTL ELSE Step(Pick(Holders(r)))
Stop(r) == LET last == Max({s.att[a].recv + Age : a \in Holders(r)})
           IN IF Life > 0 /\ On("lifetime") THEN Min(last, s.rule[r].made + Life) ELSE last
NewDeadline(r) == IF ~On("step") THEN Stop(r)
                  ELSE IF Holders(r) # {} /\ On("age") THEN Min(s.now + RenewStep(r), Stop(r))
                  ELSE s.now + RenewStep(r)
MayStored(r) ==    \* what the database can check
    /\ On("withdrawal") => Live(r)
    /\ s.rule[r].st # "none" /\ Holders(r) # {}
    /\ On("deadline") => s.now < s.rule[r].dl
    /\ On("pause") => ~s.paused
    /\ On("deferral") => ~s.rule[r].held
    /\ On("safelist") => ~s.safe
    /\ On("kind") => ~(r = 1 /\ Kind # "flowspec")
    /\ On("half") => s.now + (RenewStep(r) \div 2) >= s.rule[r].dl
    /\ On("later") => NewDeadline(r) > s.rule[r].dl
    /\ NewDeadline(r) # s.rule[r].dl
    \* The minimum applies to the chosen playbook step, not the clipped deadline.
    /\ On("minimum") => RenewStep(r) >= MinTTL
May(r) == MayStored(r) /\ (On("policy") => s.policy)
RenewRead ==
    /\ Free /\ s.renews
    /\ \E r \in Rules : May(r) /\ s' = [s EXCEPT !.job = [Idle EXCEPT !.k = "renew", !.r = r]]
Write(t, r, dl) == [t EXCEPT !.rule[r].dl = dl,
    !.rule[r].version = IF SplitExpiry /\ On("stamp") THEN @ + 1 ELSE @,
    !.grown = IF Witness /\ r = 1 /\ dl > t.rule[r].dl THEN Min(@ + 1, 2) ELSE @]
\* The caller of a COMMIT that takes too long does not know the result, so it
\* must not raise the lease bound. The rule stays locked until the COMMIT resolves.
\* An end does not wait for it, so the COMMIT can land after an end.
RenewCommit ==
    /\ s.job.k = "renew" /\ s.job.r \notin SentRules
    /\ LET r == s.job.r
           dl == NewDeadline(r)
           decided == IF Witness /\ Holders(r) # {} THEN [Done(s) EXCEPT !.choice = Pick(Holders(r))]
                      ELSE Done(s)
           late == [Send(decided, "renew", 0, r) EXCEPT !.sent.dl = dl, !.sent.step = RenewStep(r)]
       IN IF May(r) \/ ~On("check again")
          THEN \/ s' = Raise(Write(decided, r, dl), r)
               \/ Sendable /\ s' = IF Lease /\ ~On("unknown lease") THEN [late EXCEPT !.lease = Max({@, dl})] ELSE late
               \/ s.left > 0 /\ s' = Spend(Done(s))
          ELSE s' = Done(s)
\* The old process still has the old policy, so only its turn stops it.
StaleRenewal ==
    /\ s.stale # 0 /\ s.stale \notin SentRules
    /\ LET t == [s EXCEPT !.stale = 0]
       IN s' = IF ~On("turn") /\ MayStored(s.stale) THEN Write(t, s.stale, NewDeadline(s.stale)) ELSE t

Land ==
    /\ s.sent.op # "none"
    /\ LET t == [s EXCEPT !.sent = Unsent]
           m == s.sent
       IN \/ m.op = "store" /\ s' = Insert(t, m.x, m.mode, m.at)
          \/ m.op = "link" /\ s' = Link(t, m.x, m.r, m.at)
          \/ m.op = "answer" /\ s' = Answer(t, m.x, m.ans)
          \/ m.op = "withdraw" /\ s' = Withdraw(t, m.r, m.saw)
          \/ m.op = "unban" /\ s' = Unban(t, m.x, m.saw, m.plan, m.at)
          \/ m.op = "renew" /\ s' = Write(t, m.r, m.dl)
Vanish == s.sent.op # "none" /\ s' = [s EXCEPT !.sent = Unsent]

Retire(t,r) == [t EXCEPT !.rule[r] = [@ EXCEPT !.st = "withdrawing", !.last = 0, !.held = FALSE]]
Expire ==
    /\ Free /\ On("expiry")
    /\ \E r \in Rules \ SentRules : Live(r) /\ s.rule[r].dl <= s.now /\ s' = Retire(s,r)
\* The expiry reader holds the lifecycle lock but sees the pre-COMMIT row.
\* Only this renewal can change it before the withdrawal takes the row lock.
ExpireRead ==
    /\ SplitExpiry /\ Free /\ On("expiry") /\ s.sent.op = "renew"
    /\ LET r == s.sent.r IN
       /\ Live(r) /\ s.rule[r].dl <= s.now
       /\ s' = [s EXCEPT !.job = [Idle EXCEPT !.k = "expire", !.r = r, !.version = s.rule[r].version]]
ExpireSave ==
    /\ s.job.k = "expire" /\ s.job.r \notin SentRules
    /\ LET r == s.job.r IN
       s' = IF Live(r) /\ (~On("version") \/ s.rule[r].version = s.job.version)
            THEN Retire(Done(s),r) ELSE Done(s)
LeaseRead ==
    /\ Lease
    /\ s' = [s EXCEPT !.lease = Max({0} \cup {s.rule[r].dl : r \in {q \in Rules : Live(q)}})]
\* Reports stop at the horizon. Time goes on until the last deadline.
Tick == (s.now < Horizon \/ \E r \in Rules : Live(r) /\ s.rule[r].dl > s.now) /\ s.job.k \notin {"ban", "unban"} /\ s' = [s EXCEPT !.now = @ + 1]

Input == BanCheck \/ UnbanRead \/ Replay \/ PersonWithdraws \/ SafelistRead \/ SafelistRemove
         \/ Pause \/ Resume \/ SettingOff \/ SettingOn \/ PolicyChange \/ Restart \/ Upgraded
Work == BanStore \/ BanLink \/ BanAnswer \/ UnbanAgain \/ UnbanCommit \/ SafelistAdd \/ RenewCommit \/ StaleRenewal
        \/ Land \/ Vanish \/ Tick \/ RenewRead \/ LeaseRead
Next == Input \/ Work \/ Expire \/ ExpireRead \/ ExpireSave
\* Reports may stop at any point. Time, the expiry check, a started job and a
\* sent COMMIT may not.
Spec == Init /\ [][Next]_s /\ WF_s(Tick) /\ WF_s(Land \/ Vanish)
        /\ WF_s(BanStore \/ BanLink \/ BanAnswer \/ UnbanAgain \/ UnbanCommit \/ RenewCommit \/ ExpireSave)
        /\ SF_s(Expire)

---------------------------------------------------------------------------
\* Properties. None of them reads the switch, `ended` or a guard above. A renewal
\* is judged when it decides, also if its COMMIT lands later.
Gone(a) == s.att[a].mode /\ (s.att[a].over \/ ~s.on[Src(a)])
TrulyOpen(a) == s.att[a].mode /\ ~Gone(a) /\ s.now < s.att[a].recv + Age
Holding(r) == {a \in Two : Lists(a, r) /\ TrulyOpen(a) /\ s.att[a].ans = "open"}
Listing(r) == {a \in Two : Lists(a, r) /\ TrulyOpen(a)}
Sends(op) == s'.sent # s.sent /\ s'.sent.op = op
Renewed(r) == \/ s.job.k = "renew" /\ s'.job.k = "none" /\ (s'.rule[r].dl # s.rule[r].dl \/ (Sends("renew") /\ s'.sent.r = r))
              \/ s.stale # 0 /\ s'.stale = 0 /\ s'.rule[r].dl # s.rule[r].dl
NewDl(r) == IF Sends("renew") THEN s'.sent.dl ELSE s'.rule[r].dl
Renews(P(_)) == \A r \in Rules : Renewed(r) => P(r)
NotAfterEnd == [][Renews(LAMBDA r : Holding(r) # {})]_s
NotPastStop == [][Renews(LAMBDA r : \E a \in Holding(r) : s.on[Src(a)] /\ NewDl(r) <= s.att[a].recv + Age)]_s
NotPastDeadline == [][Renews(LAMBDA r : s.now < s.rule[r].dl)]_s
NotPaused == [][Renews(LAMBDA r : ~s.paused)]_s
NotDeferred == [][Renews(LAMBDA r : ~s.rule[r].held)]_s
NotWithdrawing == [][Renews(LAMBDA r : s.rule[r].st = "live")]_s
NotSafelisted == [][Renews(LAMBDA r : ~s.safe)]_s
NotOff == [][Renews(LAMBDA r : \E a \in Holding(r) : s.on[Src(a)])]_s
NotChanged == [][Renews(LAMBDA r : s.policy)]_s
NotManual == [][Renews(LAMBDA r : ~(r = 1 /\ Kind # "flowspec"))]_s
NeverShorter == [][Renews(LAMBDA r : NewDl(r) > s.rule[r].dl)]_s
\* The new deadline is one step ahead, or the stop or the lifetime if that is less.
\* Independent two-attack oracle. Equal stops and TTLs favor event 1.
Expected(r) ==
    IF 2 \notin Holding(r) THEN 1 ELSE IF 1 \notin Holding(r) THEN 2
    ELSE IF s.att[1].recv > s.att[2].recv
         \/ (s.att[1].recv = s.att[2].recv /\ Step(1) <= Step(2)) THEN 1 ELSE 2
ExpectedStep(r) == IF SecondTTL = 0 THEN TTL ELSE Step(Expected(r))
RightHolder == [][Witness => Renews(LAMBDA r : s'.choice = Expected(r))]_s
RightDeadline == [][Renews(LAMBDA r : NewDl(r) = Least({s.now + ExpectedStep(r)}
    \cup {Max({0} \cup {s.att[a].recv + Age : a \in Holding(r)})}
    \cup (IF Life > 0 THEN {s.rule[r].made + Life} ELSE {})))]_s
\* The step must meet the minimum even when a stop clips the last renewal.
Paced == [][Renews(LAMBDA r : /\ ExpectedStep(r) >= MinTTL
                              /\ \/ NewDl(r) - s.rule[r].dl >= ExpectedStep(r) - (ExpectedStep(r) \div 2)
                                 \/ \E a \in Holding(r) : NewDl(r) = s.att[a].recv + Age
                                 \/ Life > 0 /\ NewDl(r) = s.rule[r].made + Life)]_s
\* A process that lost its turn writes nothing.
NotWithoutTurn == [][(s.stale # 0 /\ s'.stale = 0) => s'.rule = s.rule]_s
\* A renewal that lands late still finds its rule live, with the deadline it read,
\* and writes the deadline it decided.
LandsAsDecided == [][LET r == s.sent.r IN
    (s.sent.op = "renew" /\ s'.sent = Unsent /\ s'.rule # s.rule) =>
        /\ s.rule[r].st = "live" /\ ~s.rule[r].held /\ s.rule[r].dl < s.sent.dl
        /\ s.sent.dl <= s.sent.at + s.sent.step
        /\ s'.rule[r] = [s.rule[r] EXCEPT !.dl = s.sent.dl, !.version = s'.rule[r].version]]_s
\* Judge by the current deadline, independently of both version guards.
FreshExpiry == [][ExpireSave /\ s'.rule # s.rule => s.rule[s.job.r].dl <= s.now]_s
SeeExpirySkip == [][~(ExpireSave /\ s.rule[s.job.r].dl > s.now /\ s'.rule = s.rule)]_s
SeeExpirySave == [][~(ExpireSave /\ s'.rule # s.rule)]_s
LeaseRaisesStored == [][s'.lease > s.lease => \E r \in Rules : s'.rule[r].st = "live" /\ s'.lease <= s'.rule[r].dl]_s

NeverReopens == \A a \in Two : Open(a) => ~s.att[a].over
SameAnswer == ~s.differs
\* A replay changes no rule, no attack and no record.
ReplayIdle == [][Replay => s'.rule = s.rule /\ s'.att = s.att /\ s'.unb = s.unb]_s
EndsByStop == \A r \in Rules : Live(r) /\ ~(r = 1 /\ Kind = "manual")
    => \E a \in Two : Lists(a, r) /\ s.rule[r].dl <= s.att[a].recv + IF s.att[a].mode THEN Age ELSE Step(a)
WithinLifetime == Life > 0 => \A r \in Rules : Live(r) => s.rule[r].dl <= s.rule[r].made + Life
RulesEnd == <>[](\A r \in Rules : ~Live(r))

\* Limits of the design, see the README. TLC must find a trace for each.
StopStays == \A r \in Rules : Live(r) /\ Holding(r) # {} => \E a \in Holding(r) : s.rule[r].dl <= s.att[a].recv + Age
EntryEndsAll == \A a \in Two : s.safe => ~Open(a)
EntryEndsStored == [][(s.entry # {} /\ s'.entry = {}) => \A a \in Two : Stored(a) /\ s.att[a].mode => s'.att[a].over]_s
\* A ban that is still being stored while its setting goes off and on again.
OffEndsAll == [][\A i \in Two : (~s.on[i] /\ s'.on[i]) => ~(s.sent.op = "store" /\ s.sent.mode /\ Src(s.sent.x) = i)]_s
\* A renewal lands after the end of every attack that held the rule was committed.
EndStopsLate == [][LET r == s.sent.r IN (s.sent.op = "renew" /\ s'.sent = Unsent /\ s'.rule # s.rule)
    => \E a \in Two : Lists(a, r) /\ s.att[a].ans = "open" /\ ~HasEnd(a)]_s
\* A ban of the unban's own attack links a rule after the unban decided.
UnbanFindsAll == [][(s.sent.op = "link" /\ s'.sent = Unsent /\ s'.rule # s.rule) => ~s.att[s.sent.x].over]_s
\* The withdrawal of one rule lands after another decision withdrew the other rule.
WithdrawalsEndAll == [][(s.sent.op = "withdraw" /\ s'.rule # s.rule) => \A a \in Two :
    ~(TrulyOpen(a) /\ ~s'.att[a].over /\ Cardinality(s.att[a].list) = 2 /\ s.sent.r \in s.att[a].list
      /\ \A q \in s.att[a].list \ {s.sent.r} : s.rule[q].st = "withdrawing" /\ s.rule[q].dl > s.now)]_s

\* Witnesses: TLC must refute that these are never reached.
\* `first` is the first unban that found both attacks open and holding rule 1.
Order(u, second) == s.first = u /\ s.shape.second = second /\ s.unb[1].done /\ s.unb[2].done /\ s.rule[1].by = 1
SeeSameFirst == ~(Order(1, 1) /\ s.unb[1].kept = {1} /\ s.unb[2].out = {1})
SeeSameLast == ~(Order(2, 1) /\ s.unb[2].kept = {1} /\ s.unb[1].held = {1})
SeeOwnerLast == ~(Order(2, 2) /\ s.unb[2].kept = {} /\ s.unb[1].out = {1})
SeeOwnerFirst == ~(Order(1, 2) /\ s.unb[1].kept = {1} /\ Live(1) /\ s.rule[1].dl > s.now)
SeeMixed == \A u \in Two : Cardinality(s.unb[u].kept) # 1 \/ s.unb[u].held \cup s.unb[u].out = {}
SeeAllThree == \A u \in Two : s.unb[u].kept = {} \/ s.unb[u].held = {} \/ s.unb[u].out = {}
SeeShortFinal == [][Renews(LAMBDA r : NewDl(r) >= s.now + MinTTL)]_s
SeeLater == s.grown < 1
SeeAgain == s.grown < 2
\* The end of ban 2 arrives first. It ends attack 1, and ban 2 has an end when it is
\* stored: its rule stays, so that end did not find it. Only without lost commits.
SeeEarlyEnd == ~(/\ s.unb[2].done /\ ~s.unb[1].done /\ \A a \in Two : s.att[a].ans = "open" /\ HasEnd(a)
                 /\ \E r \in s.att[2].list : Live(r) /\ ~s.rule[r].held)
\* A ban and its own end overlap: the end lands on an open ban that it did not see,
\* and the ban lands after its end.
SeeEndLast == [][~(s.sent.op = "unban" /\ Pairs(s.sent.x) /\ s.sent.x \notin s.sent.saw /\ s'.unb # s.unb
                   /\ s.att[s.sent.x].ans = "open")]_s
SeeBanLast == [][~(s.sent.op = "store" /\ s.sent.mode /\ Pairs(s.sent.x) /\ s.unb[s.sent.x].done /\ s'.att # s.att
                   /\ s'.sent = Unsent)]_s
Lands(op) == s.sent.op = op /\ s'.sent = Unsent /\ s'.rule # s.rule
SeeRenewalWaits == [][~(Lands("unban") /\ s.job.k = "renew" /\ s.job.r \in SentRules /\ s'.rule[s.job.r] # s.rule[s.job.r])]_s
SeeUnbanWaits == [][~(Lands("renew") /\ s.job.k = "unban" /\ s.sent.r \in s.job.plan)]_s
SeeTwoStores == [][~(s.sent.op = "store" /\ s'.sent = s.sent /\ s.shape.second = 1
                     /\ \E a \in Two \ {s.sent.x} : ~Stored(a) /\ s'.att[a].ans = "missing")]_s
SeeTwoLinks == [][~(s.sent.op = "link" /\ s'.sent = s.sent /\ s.rule[s.sent.r].st = "none"
                    /\ \E r \in Rules \ {s.sent.r} : s.rule[r].st = "none" /\ s'.rule[r].st = "live")]_s
SeeUnbanAgain == [][~(s.job.k = "unban" /\ s'.job.k = "unban" /\ s'.job.plan # s.job.plan)]_s
SeeLateRenewal == [][~(Lands("renew") /\ s.now >= s.rule[s.sent.r].dl /\ s.sent.dl > s.now)]_s

\* What an unban did, from the state before it and the truth about each attack.
\* Unbans looks at the commit, Decides at the decision. The release without
\* renewal is not judged.
Landing(u) == s.sent.op = "unban" /\ s.sent.x = u
Saw(u) == IF Landing(u) THEN s.sent.saw ELSE Visible
Unbans(P(_, _)) == \A u \in Two :
    (s'.unb[u].done /\ ~s.unb[u].done /\ IF Landing(u) THEN s.sent.mode ELSE s.renews)
        => \A r \in Rules : Live(r) => P(u, r)
Else(u, r) == Listing(r) \ EndedBy(u, Saw(u))
Same(r) == s'.rule[r] = s.rule[r]
Decides(P(_, _, _)) == (s.job.k = "unban" /\ s'.job.k = "none" /\ s.renews /\ (Sends("unban") \/ s'.unb # s.unb)) =>
    LET u == s.job.a
        plan == IF Sends("unban") THEN s'.sent.plan ELSE s'.said[u]
    IN \A r \in Rules : Live(r) => P(u, r, r \in plan.held \cup plan.out)
\* Worked out apart from the action: the attacks that an unban ends are its own ban
\* and, unless its source names one ban, the other ban of the same source.
Its(u, a) == a = u \/ (s.shape.second = 1 /\ s.shape.sends[1] # "alert")
UnbanEndsIts == [][\A u \in Two : (s'.unb[u].done /\ ~s.unb[u].done) => \A a \in Two :
    IF Its(u, a) THEN (a \in Saw(u) /\ s.att[a].mode) => HasEnd(a)' ELSE s'.att[a] = s.att[a]]_s
UnbanSpares == [][Unbans(LAMBDA u, r : Else(u, r) # {} => Same(r))]_s
NoneLeft == [][Unbans(LAMBDA u, r : (s.rule[r].by = Src(u) /\ Else(u, r) = {}) =>
    (\A a \in Two : Lists(a, r) => ~(Holds(a, r)' /\ s'.on[Src(a)] /\ Live(r)' /\ ~s'.rule[r].held)))]_s
ResultTable == [][Decides(LAMBDA u, r, ends : (r \in Selected(u) \/ EndedBy(u, Visible) \cap Holding(r) # {}) =>
    IF s.rule[r].by # Src(u) \/ Else(u, r) # {} THEN ~ends
    ELSE \/ ends
         \/ Exact(u) /\ LET l == s.rule[r].last IN ~(l \in EndedBy(u, Visible) \/ l = u \/ s.att[l].over))]_s
AsDecided == [][Unbans(LAMBDA u, r : LET plan == IF Landing(u) THEN s.sent.plan ELSE s'.said[u] IN
    IF r \in plan.out THEN s'.rule[r].st = "withdrawing"
    ELSE IF r \in plan.held THEN s'.rule[r].held /\ s'.rule[r].dl <= s.rule[r].dl ELSE Same(r))]_s
\* The report that wrote the rule last keeps its TTL.
LastKeepsTTL == [][Unbans(LAMBDA u, r : (s.rule[r].by = Src(u) /\ Exact(u) /\ s.rule[r].last \notin {0, u}
    /\ ~s.att[s.rule[r].last].over) => Same(r))]_s
\* Explains why no trace needs the deferral guard.
HeldHasNoHolder == \A r \in Rules : Live(r) /\ s.rule[r].held => Listing(r) = {}
=============================================================================
