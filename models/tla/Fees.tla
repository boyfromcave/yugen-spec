----------------------------- MODULE Fees -----------------------------
(* Spec 0.3.4 §13.3.5's extraction bound with fee income phi > 0 (SPEC-101, SPEC-128).     *)
(* Every forged transfer pays a fee from the pool; the forger, as miner or as host of its   *)
(* own bundles (§13.3.3), receives Take of it as a coinbase output that matures M blocks and *)
(* is voided by a freeze, outside G. FeeCap = 0: spec 0.3.4; FeeCap > 0: the fix of finding  *)
(* O-4 (fee income paid out at most FeeCap per window, the rest to the canary reserve).     *)
(* Second encoding of models/fees.py, state for state.                                     *)
EXTENDS Integers, Sequences, FiniteSets, TLC

CONSTANTS Cap, KFrac, KsFrac, Wn, Tau, M, Horizon, TPB, Take, Moves, FeeCap

VARIABLES h, forgeH, f, win, pend, queue, extracted, rsv
vars == <<h, forgeH, f, win, pend, queue, extracted, rsv>>

K == Cap \div KFrac
Ks == K \div KsFrac
Phi == TPB * Take
Min(a, b) == IF a < b THEN a ELSE b
Max(a, b) == IF a > b THEN a ELSE b

Less(x, y) == x[1] < y[1] \/ (x[1] = y[1] /\ x[2] < y[2])
RECURSIVE Insert(_, _)
Insert(s, x) == IF Len(s) = 0 THEN <<x>>
                ELSE IF Less(x, Head(s)) \/ x = Head(s) THEN <<x>> \o s
                ELSE <<Head(s)>> \o Insert(Tail(s), x)
RECURSIVE SumAmt(_)
SumAmt(s) == IF Len(s) = 0 THEN 0 ELSE Head(s)[2] + SumAmt(Tail(s))

Amount(m) == CASE m = "small" -> Tau [] m = "large" -> 2 * Tau [] m = "feeonly" -> 0

\* ---- the bounds -----------------------------------------------------------------------
Spans == LET a == forgeH
             E == IF f < 0 THEN h ELSE Min(f, h)
             Em0 == IF f >= 0 THEN Min(h - M, f - M + 1) ELSE h - M
             Em == Min(Em0, E)
             nw(b) == IF b > a THEN (b - 1) \div Wn - a \div Wn + 1 ELSE 0
         IN <<nw(E), nw(Em), Max(0, Em - a)>>
StatedBound == IF forgeH < 0 THEN 0
               ELSE IF FeeCap = 0 THEN Ks * Spans[1] + (K - Ks) * Spans[2] + Phi * Spans[3]
               ELSE Ks * Spans[1] + (K - Ks) * Spans[2] + FeeCap * Spans[2]
WindowCaps == IF forgeH < 0 THEN 0 ELSE (K + FeeCap) * Spans[1]

\* ---- one block ------------------------------------------------------------------------
St == [forgeH |-> forgeH, win |-> win, pend |-> pend, queue |-> queue, extracted |-> extracted,
       f |-> f, rsv |-> rsv]

ApplyMove(s, m, t) ==
    IF m = "forge" THEN [s EXCEPT !.forgeH = t]
    ELSE LET a == Amount(m)
             w == s.win
             x == IF FeeCap = 0 THEN Take ELSE Min(Take, FeeCap - w[4])
             fw == w[4] + (IF FeeCap = 0 THEN 0 ELSE x)
             s1 == [s EXCEPT !.pend = IF x > 0 THEN Insert(@, <<t, x>>) ELSE @, !.rsv = @ + (Take - x),
                             !.win = <<w[1], w[2], w[3], fw>>]
         IN IF a = 0 THEN s1
            ELSE IF w[2] + a > K THEN [s1 EXCEPT !.queue = Append(@, a)]
            ELSE IF a <= Tau /\ w[3] + a <= Ks
                 THEN [s1 EXCEPT !.win = <<w[1], w[2] + a, w[3] + a, fw>>, !.extracted = @ + a]
            ELSE [s1 EXCEPT !.win = <<w[1], w[2] + a, w[3], fw>>, !.pend = Insert(@, <<t, a>>)]

RECURSIVE Serve(_, _)
Serve(s, t) == IF Len(s.queue) = 0 \/ s.win[2] + Head(s.queue) > K THEN s
               ELSE Serve([s EXCEPT !.win = <<@[1], @[2] + Head(s.queue), @[3], @[4]>>,
                                    !.queue = Tail(@), !.pend = Insert(@, <<t, Head(s.queue)>>)], t)

Start(fr, t) ==
    LET idx == t \div Wn
        s0 == IF win[1] = idx THEN St ELSE [St EXCEPT !.win = <<idx, 0, 0, 0>>]
        mat(x) == x[1] + M <= t
        s1 == IF fr THEN [s0 EXCEPT !.f = t, !.pend = SelectSeq(@, mat), !.queue = <<>>] ELSE s0
        unm(x) == x[1] + M > t
        s2 == [s1 EXCEPT !.extracted = @ + SumAmt(SelectSeq(s1.pend, mat)), !.pend = SelectSeq(@, unm)]
    IN IF s2.f < 0 THEN Serve(s2, t) ELSE s2

Menu(s) == IF s.forgeH < 0 THEN {"forge"} ELSE IF s.f < 0 THEN Moves ELSE {}

RECURSIVE Reach(_, _, _)
Reach(s, n, t) == {s} \cup (IF n = 0 THEN {} ELSE UNION {Reach(ApplyMove(s, m, t), n - 1, t) : m \in Menu(s)})

Init == h = 0 /\ forgeH = -1 /\ f = -1 /\ win = <<0, 0, 0, 0>> /\ pend = <<>> /\ queue = <<>>
        /\ extracted = 0 /\ rsv = 0

Block == /\ h < Horizon
         /\ \E fr \in (IF f < 0 /\ forgeH >= 0 THEN {FALSE, TRUE} ELSE {FALSE}) :
              \E s \in Reach(Start(fr, h), TPB, h) :
                 /\ forgeH' = s.forgeH /\ f' = s.f /\ win' = s.win /\ pend' = s.pend
                 /\ queue' = s.queue /\ extracted' = s.extracted /\ rsv' = s.rsv /\ h' = h + 1

Spec == Init /\ [][Block]_vars

ExtractionWithinStatedBound == extracted <= StatedBound
ExtractionWithinWindowCaps == extracted <= WindowCaps
=============================================================================
