----------------------------- MODULE Safety -----------------------------
(* Extraction by a forger against the fixed outflow rules: gross cap K per window, an  *)
(* immediate budget Ks (every other withdrawal matures M blocks), pool-paid coinbase   *)
(* fees that mature and are voidable (S-5c), vault funding that matures and is voided  *)
(* with its YED (R-9), irreversible voiding at a freeze (S-2), and the miner-signal     *)
(* pause of R-8 (no voiding; one renewal; cool-down) with the maturity clock stopped   *)
(* while paused (P-1). Second encoding of models/safety.py SafetyExtract (Pause=FALSE   *)
(* reproduces "safety/extract fixed" state for state) and SafetyPauseClock.            *)
EXTENDS Integers, Sequences, FiniteSets, TLC

CONSTANTS Wn, K, Ks, Tau, M, Phi, Horizon, NetCap, Pause, ClockStops, Lp, Lc

VARIABLES h, forgeH, f, win, pend, extracted, pausedUntil, coolUntil, renewed, earlySpend
vars == <<h, forgeH, f, win, pend, extracted, pausedUntil, coolUntil, renewed, earlySpend>>

\* pend: a multiset of maturing outputs, a function [c, amt, kind, age] -> count
Keys == DOMAIN pend
Add(p, r) == IF r \in DOMAIN p THEN [p EXCEPT ![r] = @ + 1] ELSE p @@ (r :> 1)
Restrict(p, S) == [r \in S |-> p[r]]
RECURSIVE SumKeys(_, _)
SumKeys(p, S) == IF S = {} THEN 0 ELSE LET r == CHOOSE r \in S : TRUE IN r.amt * p[r] + SumKeys(p, S \ {r})

SumKeys2(p, S) == LET RECURSIVE F(_) F(X) == IF X = {} THEN 0 ELSE LET r == CHOOSE r \in X : TRUE IN p[r] + F(X \ {r})
                  IN F(S)

NW(a, b) == IF b <= a THEN 0 ELSE (b - 1) \div Wn - a \div Wn + 1
Min(a, b) == IF a < b THEN a ELSE b
Max(a, b) == IF a > b THEN a ELSE b

Paused(t) == Pause /\ pausedUntil > t
Mature(r, t) == IF ClockStops THEN r.age >= M ELSE r.c + M <= t

\* ---- one block ------------------------------------------------------------------------
\* a state record for the fold over the block's transactions
S0 == [forgeH |-> forgeH, win |-> win, pend |-> pend, extracted |-> extracted]

Room(w, amt) == IF NetCap THEN w[2] - w[5] + amt <= K ELSE w[2] + amt <= K

ApplyTx(st, tx, t) ==
    LET w == st.win IN
    CASE tx = "forge" -> IF st.forgeH >= 0 THEN [ok |-> FALSE] ELSE [st EXCEPT !.forgeH = t]
      [] st.forgeH < 0 -> [ok |-> FALSE]
      [] tx = "dep" -> [st EXCEPT !.win = <<w[1], w[2], w[3], w[4], w[5] + 2>>] @@ [ok |-> TRUE]
      [] tx = "fee" -> IF \E r \in DOMAIN st.pend : r.c = t /\ r.kind = "f" THEN [ok |-> FALSE]
                       ELSE [st EXCEPT !.pend = Add(st.pend, [c |-> t, amt |-> Phi, kind |-> "f", age |-> 0])]
                            @@ [ok |-> TRUE]
      [] OTHER ->
         LET amt == IF tx = "small" THEN Tau ELSE 2 * Tau IN
         IF ~Room(w, amt) THEN [ok |-> FALSE]
         ELSE IF amt <= Tau /\ w[3] + amt <= Ks
              THEN [st EXCEPT !.win = <<w[1], w[2] + amt, w[3] + amt, w[4], w[5]>>,
                              !.extracted = @ + amt] @@ [ok |-> TRUE]
              ELSE [st EXCEPT !.win = <<w[1], w[2] + amt, w[3], w[4] + amt, w[5]>>,
                              !.pend = Add(st.pend, [c |-> t, amt |-> amt, kind |-> "x", age |-> 0])]
                   @@ [ok |-> TRUE]

Txs == {"forge", "dep", "small", "large", "vault", "fee"}
Seqs == {<<>>} \cup {<<a>> : a \in Txs} \cup {<<a, b>> : a, b \in Txs}

RECURSIVE Fold(_, _, _, _)
Fold(st, sq, i, t) == IF i > Len(sq) THEN st
                      ELSE LET r == ApplyTx(st, sq[i], t) IN
                           IF r.ok THEN Fold([forgeH |-> r.forgeH, win |-> r.win, pend |-> r.pend,
                                              extracted |-> r.extracted, ok |-> TRUE], sq, i + 1, t)
                           ELSE [ok |-> FALSE]

\* signal options: none, start a pause, renew it (Pause only)
SigOpts == IF Pause THEN {"none", "start", "renew"} ELSE {"none"}

Block ==
  /\ h < Horizon
  /\ \E fz \in (IF f < 0 /\ forgeH >= 0 THEN BOOLEAN ELSE {FALSE}), sg \in SigOpts :
     LET t == h
         pu == CASE sg = "start" -> t + Lp [] sg = "renew" -> t + Lp [] OTHER -> pausedUntil
         cu == IF sg \in {"start", "renew"} THEN t + Lp + Lc ELSE coolUntil
         okSig == CASE sg = "start" -> ~(pausedUntil > t) /\ t >= coolUntil
                    [] sg = "renew" -> pausedUntil > t /\ renewed < 1
                    [] OTHER -> TRUE
         paused == Pause /\ pu > t
         w0 == IF win[1] # t \div Wn THEN <<t \div Wn, 0, 0, 0, 0>> ELSE win
         \* the clock: every pending output ages by one in an unpaused block
         aged == LET ag(r) == IF paused THEN r ELSE [r EXCEPT !.age = @ + 1]
                 IN [r2 \in {ag(r) : r \in DOMAIN pend} |->
                        SumKeys2(pend, {r \in DOMAIN pend : ag(r) = r2})]
         \* a freeze voids every output not yet mature, irreversibly
         p1 == IF fz THEN Restrict(aged, {r \in DOMAIN aged : Mature(r, t)}) ELSE aged
         \* matured outputs are spent at the start of the block, unless paused
         spendable == IF paused THEN {} ELSE {r \in DOMAIN p1 : Mature(r, t)}
         gain == SumKeys(p1, spendable)
         early == \E r \in spendable : r.age < M
         p2 == Restrict(p1, DOMAIN p1 \ spendable)
         st == [forgeH |-> forgeH, win |-> w0, pend |-> p2, extracted |-> extracted + gain, ok |-> TRUE]
     IN /\ okSig
        /\ \E sq \in Seqs :
             LET r == Fold(st, sq, 1, t) IN
             /\ r.ok
             /\ (f >= 0 \/ fz \/ paused) => sq = <<>>
             /\ forgeH' = r.forgeH /\ win' = r.win /\ pend' = r.pend /\ extracted' = r.extracted
             /\ f' = IF fz THEN t ELSE f
             /\ pausedUntil' = pu /\ coolUntil' = cu
             /\ renewed' = renewed + (IF sg = "renew" THEN 1 ELSE 0)
             /\ earlySpend' = (earlySpend \/ early)
             /\ h' = h + 1


Init == /\ h = 0 /\ forgeH = -1 /\ f = -1 /\ win = <<0, 0, 0, 0, 0>> /\ pend = <<>>
        /\ extracted = 0 /\ pausedUntil = 0 /\ coolUntil = 0 /\ renewed = 0 /\ earlySpend = FALSE

Next == Block
Spec == Init /\ [][Next]_vars

\* ---- properties ----------------------------------------------------------------------
End == IF f < 0 THEN h ELSE Min(f, h)
EndMat == LET e == h - M IN Min(IF f >= 0 THEN Min(e, f - M + 1) ELSE e, End)
Bound == IF forgeH < 0 THEN 0
         ELSE Ks * NW(forgeH, End) + (K - Ks) * NW(forgeH, EndMat) + Phi * Max(0, EndMat - forgeH)
ExtractionWithinStatedBound == extracted <= Bound
SpendNeedsMUnpausedBlocks == ~earlySpend
=============================================================================
