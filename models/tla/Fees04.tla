----------------------------- MODULE Fees04 -----------------------------
(* yugen-spec 0.4 §13.3.3 and §13.3.5 (SPEC-148): the fee budget Kf = K * Permille / 1000    *)
(* per window, applied per block to the block's fee income x: p = min(x, Kf - F_w) is paid,   *)
(* x - p goes to the canary reserve; the forger is paid as the block's miner (p) or only as   *)
(* the host of its own bundles (floor(P * p / x), P = floor(HostPermille * x / 1000)); F_w is *)
(* in the undo record and a disconnect restores it; reorganisations of depth up to R.         *)
(* KfMode "window": spec 0.4; "block": finding O-5's fix (each block's own budget            *)
(* floor(Kf / Wn), no F_w). UndoFw = FALSE: a node whose undo record leaves F_w out.          *)
(* KfMode "gcap": docs/fee-budget-options.md option (v), the excess over floor(Kf / Wn) paid   *)
(* within AF a block while the window's G has room, and counted to G.                          *)
(* Second encoding of models/fees.py class Fees04, state for state.                           *)
EXTENDS Integers, Sequences, FiniteSets, TLC

CONSTANTS Cap, KFrac, KsFrac, Permille, Wn, Tau, M, Horizon, TPB, Take, HostPermille, R,
          KfMode, UndoFw, Moves, AF

VARIABLES h, forgeH, f, win, pend, queue, extracted, pays, stack
vars == <<h, forgeH, f, win, pend, queue, extracted, pays, stack>>

K == Cap \div KFrac
Ks == K \div KsFrac
Kf == (K * Permille) \div 1000
Kfb == Kf \div Wn
Min(a, b) == IF a < b THEN a ELSE b
Max(a, b) == IF a > b THEN a ELSE b

Less(x, y) == x[1] < y[1] \/ (x[1] = y[1] /\ x[2] < y[2])
RECURSIVE Insert(_, _)
Insert(s, x) == IF Len(s) = 0 THEN <<x>>
                ELSE IF Less(x, Head(s)) \/ x = Head(s) THEN <<x>> \o s
                ELSE <<Head(s)>> \o Insert(Tail(s), x)
RECURSIVE SumAmt(_)
SumAmt(s) == IF Len(s) = 0 THEN 0 ELSE Head(s)[2] + SumAmt(Tail(s))
RECURSIVE SumIdx(_, _)
SumIdx(s, i) == IF Len(s) = 0 THEN 0 ELSE (IF Head(s)[1] = i THEN Head(s)[2] ELSE 0) + SumIdx(Tail(s), i)

Amount(m) == CASE m = "small" -> Tau [] m = "large" -> 2 * Tau [] m = "feeonly" -> 0

\* ---- the bounds -----------------------------------------------------------------------
Spans == LET a == forgeH
             E == IF f < 0 THEN h ELSE Min(f, h)
             Em0 == IF f >= 0 THEN Min(h - M, f - M + 1) ELSE h - M
             Em == Min(Em0, E)
             nw(b) == IF b > a THEN (b - 1) \div Wn - a \div Wn + 1 ELSE 0
         IN <<nw(E), nw(Em), Max(0, Em - a)>>
StatedBound == IF forgeH < 0 THEN 0 ELSE Ks * Spans[1] + (K - Ks) * Spans[2] + Kf * Spans[2]
WindowCaps == IF forgeH < 0 THEN 0 ELSE (K + Kf) * Spans[1]

\* ---- one block ------------------------------------------------------------------------
St == [forgeH |-> forgeH, win |-> win, pend |-> pend, queue |-> queue, extracted |-> extracted,
       f |-> f, pays |-> pays, ntx |-> 0]

ApplyMove(s, m, t) ==
    IF m = "forge" THEN [s EXCEPT !.forgeH = t]
    ELSE LET a == Amount(m)
             w == s.win
             s1 == [s EXCEPT !.ntx = @ + 1]
         IN IF a = 0 THEN s1
            ELSE IF w[2] + a > K THEN [s1 EXCEPT !.queue = Append(@, a)]
            ELSE IF a <= Tau /\ w[3] + a <= Ks
                 THEN [s1 EXCEPT !.win = <<w[1], w[2] + a, w[3] + a, w[4]>>, !.extracted = @ + a]
            ELSE [s1 EXCEPT !.win = <<w[1], w[2] + a, w[3], w[4]>>, !.pend = Insert(@, <<t, a>>)]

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

PayFees(s, role, t) ==
    LET x == s.ntx * Take
        w == s.win
        p0 == CASE KfMode = "window" -> Min(x, Kf - w[4])
                [] KfMode \in {"block", "gcap"} -> Min(x, Kfb)
                [] OTHER -> x
        e == IF KfMode = "gcap" THEN Max(0, Min(Min(x - p0, AF), K - w[2])) ELSE 0
        p == p0 + e
        P == (HostPermille * x) \div 1000
        got == IF role = "miner" THEN p ELSE IF x = 0 THEN 0 ELSE (P * p) \div x
    IN [s EXCEPT !.win = <<w[1], w[2] + e, w[3], w[4] + (IF KfMode = "window" THEN p ELSE 0)>>,
                 !.pend = IF got > 0 THEN Insert(@, <<t, got>>) ELSE @,
                 !.pays = Append(@, <<w[1], p0>>)]

Snap == [h |-> h, forgeH |-> forgeH, f |-> f, win |-> win, pend |-> pend, queue |-> queue,
         extracted |-> extracted, pays |-> pays]
NewStack == LET s == Append(stack, Snap) IN IF Len(s) > R THEN SubSeq(s, Len(s) - R + 1, Len(s)) ELSE s

Init == h = 0 /\ forgeH = -1 /\ f = -1 /\ win = <<0, 0, 0, 0>> /\ pend = <<>> /\ queue = <<>>
        /\ extracted = 0 /\ pays = <<>> /\ stack = <<>>

Block == /\ h < Horizon
         /\ \E fr \in (IF f < 0 /\ forgeH >= 0 THEN {FALSE, TRUE} ELSE {FALSE}) :
              \E s \in Reach(Start(fr, h), TPB, h) :
                \E role \in (IF s.ntx > 0 THEN {"miner", "host"} ELSE {"miner"}) :
                  LET u == PayFees(s, role, h) IN
                  /\ forgeH' = u.forgeH /\ f' = u.f /\ win' = u.win /\ pend' = u.pend
                  /\ queue' = u.queue /\ extracted' = u.extracted /\ pays' = u.pays
                  /\ h' = h + 1 /\ stack' = NewStack

Disconnect == /\ Len(stack) > 0
              /\ LET t == stack[Len(stack)] IN
                 /\ h' = t.h /\ forgeH' = t.forgeH /\ f' = t.f /\ pend' = t.pend /\ queue' = t.queue
                 /\ extracted' = t.extracted /\ pays' = t.pays
                 /\ win' = IF ~UndoFw /\ t.win[1] = win[1] THEN <<t.win[1], t.win[2], t.win[3], win[4]>> ELSE t.win
                 /\ stack' = SubSeq(stack, 1, Len(stack) - 1)

Spec == Init /\ [][Block \/ Disconnect]_vars

ExtractionWithinStatedBound == extracted <= StatedBound
ExtractionWithinWindowCaps == extracted <= WindowCaps
FeePaidWithinBudget == \A i \in {pays[j][1] : j \in 1..Len(pays)} : SumIdx(pays, i) <= Kf
FwMatchesChain == win[4] = SumIdx(pays, win[1])
ExtractionBelowWindowCaps == forgeH < 0 \/ extracted < WindowCaps
=============================================================================
