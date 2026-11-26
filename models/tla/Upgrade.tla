------------------------------ MODULE Upgrade ------------------------------
(* yugen-spec 0.4.2 SPEC-163 (the release rule) and SPEC-164 (re-arm): canary records cleared  *)
(* only at a network upgrade's activation height (ACTS), with a new identifier; the clear       *)
(* re-arms the canary and the activation funding brings the reserve up to unfired before the    *)
(* release's confirmed bounty claims are paid from the free part; the clear and the re-arm are  *)
(* in the activation block's undo record; reorganisations at most RD below the highest tip.     *)
(* Rules "0.4.2", "nobranch", "undo-without-clear", "pay-before-rearm"; KIND "replaceA"/"none". *)
(* Second encoding of models/upgrade.py class Upgrade, state for state: chain, maxh, st (the    *)
(* St record) and stack (the undo records of the last RD + 1 blocks). UndoExact compares st     *)
(* with Replay of the chain from genesis.                                                        *)
EXTENDS Integers, Sequences, FiniteSets

CONSTANTS H, ACTS, WA, P, ReserveInit, D, RD, KIND, BCLAIM, FMAX, BREAKALL, Rule

VARIABLES chain, maxh, st, stack
vars == <<chain, maxh, st, stack>>

Min(a, b) == IF a < b THEN a ELSE b
Max(a, b) == IF a > b THEN a ELSE b
NS == Cardinality(ACTS) + 1

St0 == [recA |-> FALSE, recB |-> FALSE, staleA |-> FALSE, frozen |-> FALSE, staleFreeze |-> FALSE,
        end |-> 0, Rc |-> ReserveInit, unfired |-> 2, owedA |-> 0, owedB |-> 0, paidNow |-> 0, paidDef |-> 0,
        fees |-> 0, funding |-> 0, fundOk |-> TRUE, stale |-> 0, aps |-> [i \in 1..NS |-> 0]]

Init == chain = <<>> /\ maxh = 0 /\ st = St0 /\ stack = <<>>

Stretch(y) == Cardinality({a \in ACTS : y >= a})

\* the activation block's first step (SPEC-163 item 1, SPEC-164)
Activate(t) ==
    IF KIND # "replaceA" THEN t
    ELSE LET fb == Max(0, t.Rc - t.unfired)
             rearm == IF t.recA THEN 1 ELSE 0
             t1 == IF Rule = "pay-before-rearm"
                   THEN LET pay == Min(t.owedA, fb)
                        IN [t EXCEPT !.Rc = @ - pay, !.owedA = @ - pay, !.paidDef = @ + pay]
                   ELSE t
             t2 == [t1 EXCEPT !.unfired = @ + rearm, !.recA = FALSE, !.staleA = FALSE]
             fund == Max(0, t2.unfired - t2.Rc)
             t3 == [t2 EXCEPT !.Rc = @ + fund, !.funding = @ + fund,
                              !.fundOk = @ /\ fund = Max(0, rearm - fb)]
         IN IF Rule # "pay-before-rearm"
            THEN LET pay == Min(t3.owedA, Max(0, t3.Rc - t3.unfired))
                 IN [t3 EXCEPT !.Rc = @ - pay, !.owedA = @ - pay, !.paidDef = @ + pay]
            ELSE t3

\* a claim: <<system, anchor, stretch computed>>
Valid(t, c, y) ==
    /\ ~t.frozen /\ c[2] < y /\ y - c[2] <= WA
    /\ ~(IF c[1] = "A" THEN t.recA ELSE t.recB)
    /\ Rule = "nobranch" \/ c[3] = Stretch(y)

Accept(t, c, y) ==
    LET stl == c[3] < Stretch(y)
        pay == IF t.unfired > 0 /\ t.Rc >= 1 THEN 1 ELSE 0
        t1 == [t EXCEPT !.Rc = @ - pay, !.unfired = @ - pay, !.paidNow = @ + pay,
                        !.stale = @ + (IF stl THEN 1 ELSE 0)]
        k == Stretch(y)
        t2 == IF c[1] = "A"
              THEN [t1 EXCEPT !.recA = TRUE, !.staleA = stl, !.owedA = @ + D, !.aps[k + 1] = @ + 1]
              ELSE [t1 EXCEPT !.recB = TRUE, !.owedB = @ + D]
        other == IF c[1] = "A" THEN t2.recB ELSE t2.recA
        ostale == IF c[1] = "A" THEN FALSE ELSE t2.staleA
    IN IF other THEN [t2 EXCEPT !.frozen = TRUE, !.staleFreeze = stl \/ ostale]
       ELSE [t2 EXCEPT !.end = Max(@, y + P + 1)]

\* results are <<state>>, or <<>> for an invalid block
RECURSIVE Claims(_, _, _, _)
Claims(t, cl, i, y) ==
    IF i > Len(cl) THEN <<t>>
    ELSE IF ~Valid(t, cl[i], y) THEN <<>>
    ELSE Claims(Accept(t, cl[i], y), cl, i + 1, y)

ApplyBlock(t, y, blk) ==
    LET r == Claims(IF y \in ACTS THEN Activate(t) ELSE t, blk[1], 1, y)
    IN IF r = <<>> THEN <<>> ELSE <<[r[1] EXCEPT !.Rc = @ + blk[2], !.fees = @ + blk[2]]>>

RECURSIVE ReplayFrom(_, _, _)
ReplayFrom(r, ch, y) ==
    IF y >= Len(ch) \/ r = <<>> THEN r ELSE ReplayFrom(ApplyBlock(r[1], y, ch[y + 1]), ch, y + 1)
Replay(ch) == ReplayFrom(<<St0>>, ch, 0)

\* the attacker's claims (a replay of a public claim is one of these)
Cands(y) ==
    {<<"A", a, e>> : a \in Max(0, y - WA)..(y - 1), e \in {e2 \in 0..(NS - 1) : e2 = 0 \/ BREAKALL \/ KIND = "none"}}
    \cup (IF BCLAIM THEN {<<"B", a, e>> : a \in Max(0, y - WA)..(y - 1), e \in 0..(NS - 1)} ELSE {})

Disconnect ==
    LET y == Len(chain)
        prev0 == stack[Len(stack)]
        prev == IF Rule = "undo-without-clear" /\ (y - 1) \in ACTS /\ KIND = "replaceA"
                THEN [prev0 EXCEPT !.recA = st.recA, !.staleA = st.staleA, !.unfired = st.unfired, !.aps = st.aps]
                ELSE prev0
    IN /\ stack # <<>> /\ y >= 1 /\ y - 1 >= maxh - RD + 1
       /\ chain' = SubSeq(chain, 1, y - 1) /\ st' = prev /\ stack' = SubSeq(stack, 1, Len(stack) - 1)
       /\ UNCHANGED maxh

Extend ==
    LET y == Len(chain) IN
    /\ y < H /\ ~st.frozen
    /\ \E ca \in {<<>>} \cup {<<c>> : c \in {c2 \in Cands(y) : c2[1] = "A"}},
          cb \in {<<>>} \cup {<<c>> : c \in {c2 \in Cands(y) : c2[1] = "B"}},
          fee \in (IF st.fees < FMAX THEN {0, 1} ELSE {0}) :
       \E ord \in (IF ca # <<>> /\ cb # <<>> THEN {cb \o ca, ca \o cb} ELSE {ca \o cb}) :
          LET blk == <<ord, fee>>
              r == ApplyBlock(st, y, blk)
              sk == Append(stack, st)
          IN /\ r # <<>>
             /\ chain' = Append(chain, blk) /\ maxh' = Max(maxh, y) /\ st' = r[1]
             /\ stack' = IF Len(sk) > RD + 1 THEN SubSeq(sk, Len(sk) - RD, Len(sk)) ELSE sk

Spec == Init /\ [][Disconnect \/ Extend]_vars

NoStaleClaimAccepted == st.stale = 0
NoFreezeFromStaleClaim == ~st.staleFreeze
OneAPausePerStretch == \A i \in 1..NS : st.aps[i] <= 1
ReserveCoversUnfired == st.Rc >= st.unfired
UnfiredAtMostCanaries == 0 <= st.unfired /\ st.unfired <= 2
Conservation == st.Rc + st.paidNow + st.paidDef = ReserveInit + st.fees + st.funding
FundingOnlyShortfall == st.fundOk
FundingWithinClaimsPaid == st.funding <= st.paidNow
UndoExact == Replay(chain) = <<st>>
=============================================================================
