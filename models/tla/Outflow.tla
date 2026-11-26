----------------------------- MODULE Outflow -----------------------------
(* Spec 0.3 §13.3.5: K and Ks as fractions of cap(h) read at each window's first height    *)
(* (SPEC-83), the over-cap queue served at block start, maturity and voiding at a freeze,   *)
(* and the hash-only exit's released claims (§13.1.3 X8). A forger who has broken both      *)
(* systems withdraws and exits forged notes. Second encoding of models/outflow.py, state   *)
(* for state. ExitAsWithdrawal = FALSE is the spec as written (a released claim counts to G *)
(* and is paid, finding O-1); TRUE is the fix.                                              *)
EXTENDS Integers, Sequences, FiniteSets, TLC

CONSTANTS Cap0, CapStep, Wn, KFrac, KsFrac, Tau, M, Horizon, TPB, ExitAsWithdrawal, Moves,
          XCap   \* spec 0.3.1 X1 (SPEC-99): a reveal above K is invalid (move exit3)

VARIABLES h, forgeH, f, win, pend, queue, extracted
vars == <<h, forgeH, f, win, pend, queue, extracted>>

KW(w) == (Cap0 + CapStep * w) \div KFrac   \* cap at the window start: Cap0, Cap0 + CapStep, ...
KsW(w) == KW(w) \div KsFrac
Min(a, b) == IF a < b THEN a ELSE b

\* pend is a sequence of <<created, amount>> kept in lexicographic order (a multiset)
Less(x, y) == x[1] < y[1] \/ (x[1] = y[1] /\ x[2] < y[2])
RECURSIVE Insert(_, _)
Insert(s, x) == IF Len(s) = 0 THEN <<x>>
                ELSE IF Less(x, Head(s)) \/ x = Head(s) THEN <<x>> \o s
                ELSE <<Head(s)>> \o Insert(Tail(s), x)
RECURSIVE SumAmt(_)
SumAmt(s) == IF Len(s) = 0 THEN 0 ELSE Head(s)[2] + SumAmt(Tail(s))
Keep(s, P(_)) == SelectSeq(s, P)

Amount(m) == CASE m = "small" -> Tau [] m = "large" -> 2 * Tau [] m = "exit1" -> 1 [] m = "exit2" -> 2
               [] m = "exit3" -> 3

\* ---- the bound ------------------------------------------------------------------------
RECURSIVE SumKs(_, _), SumKl(_, _)
SumKs(lo, hi) == IF lo > hi THEN 0 ELSE KsW(lo) + SumKs(lo + 1, hi)
SumKl(lo, hi) == IF lo > hi THEN 0 ELSE (KW(lo) - KsW(lo)) + SumKl(lo + 1, hi)
Bound ==
    IF forgeH < 0 THEN 0
    ELSE LET E == IF f < 0 THEN h ELSE Min(f, h)
             Em0 == IF f >= 0 THEN Min(h - M, f - M + 1) ELSE h - M
             Em == Min(Em0, E)
             wa == forgeH \div Wn
             top(b) == IF b > forgeH THEN (b - 1) \div Wn ELSE wa - 1
         IN SumKs(wa, top(E)) + SumKl(wa, top(Em))

\* ---- one block ------------------------------------------------------------------------
St == [forgeH |-> forgeH, win |-> win, pend |-> pend, queue |-> queue, extracted |-> extracted, f |-> f]

ApplyMove(s, m, t) ==
    IF m = "forge" THEN [s EXCEPT !.forgeH = t]
    ELSE LET a == Amount(m) w == s.win IN
         IF m = "exit3" /\ XCap /\ a > KW(w[1]) THEN s
         ELSE IF (m = "exit1" \/ m = "exit2") /\ ~ExitAsWithdrawal
         THEN [s EXCEPT !.win = <<w[1], w[2] + a, w[3]>>, !.extracted = @ + a]
         ELSE IF w[2] + a > KW(w[1]) THEN [s EXCEPT !.queue = Append(@, a)]
         ELSE IF a <= Tau /\ w[3] + a <= KsW(w[1])
              THEN [s EXCEPT !.win = <<w[1], w[2] + a, w[3] + a>>, !.extracted = @ + a]
         ELSE [s EXCEPT !.win = <<w[1], w[2] + a, w[3]>>, !.pend = Insert(@, <<t, a>>)]

RECURSIVE Serve(_, _)
Serve(s, t) == IF Len(s.queue) = 0 \/ s.win[2] + Head(s.queue) > KW(s.win[1]) THEN s
               ELSE Serve([s EXCEPT !.win = <<@[1], @[2] + Head(s.queue), @[3]>>,
                                    !.queue = Tail(@), !.pend = Insert(@, <<t, Head(s.queue)>>)], t)

Start(fr, t) ==
    LET idx == t \div Wn
        s0 == IF win[1] = idx THEN St ELSE [St EXCEPT !.win = <<idx, 0, 0>>]
        mat(x) == x[1] + M <= t
        s1 == IF fr THEN [s0 EXCEPT !.f = t, !.pend = Keep(@, mat), !.queue = <<>>] ELSE s0
        unm(x) == x[1] + M > t
        s2 == [s1 EXCEPT !.extracted = @ + SumAmt(Keep(s1.pend, mat)), !.pend = Keep(@, unm)]
    IN IF s2.f < 0 THEN Serve(s2, t) ELSE s2

Menu(s) == (IF s.forgeH < 0 THEN {"forge"} ELSE {}) \cup (IF s.f < 0 /\ s.forgeH >= 0 THEN Moves ELSE {})

RECURSIVE Reach(_, _, _)
\* every state reachable from s by at most n moves of the block at height t
Reach(s, n, t) == {s} \cup (IF n = 0 THEN {} ELSE UNION {Reach(ApplyMove(s, m, t), n - 1, t) : m \in Menu(s)})

Init == h = 0 /\ forgeH = -1 /\ f = -1 /\ win = <<0, 0, 0>> /\ pend = <<>> /\ queue = <<>> /\ extracted = 0

Block == /\ h < Horizon
         /\ \E fr \in (IF f < 0 /\ forgeH >= 0 THEN {FALSE, TRUE} ELSE {FALSE}) :
              \E s \in Reach(Start(fr, h), TPB, h) :
                 /\ forgeH' = s.forgeH /\ f' = s.f /\ win' = s.win /\ pend' = s.pend
                 /\ queue' = s.queue /\ extracted' = s.extracted /\ h' = h + 1

Spec == Init /\ [][Block]_vars

ExtractionWithinPerWindowBound == extracted <= Bound
QueueEntryServable == \A i \in 1..Len(queue) : queue[i] <= KW(win[1])
ExtractionWithinBoundAtBreakWindowK ==
    LET E == IF f < 0 THEN h ELSE Min(f, h)
        Em0 == IF f >= 0 THEN Min(h - M, f - M + 1) ELSE h - M
        Em == Min(Em0, E)
        wa == forgeH \div Wn
        n(b) == IF b > forgeH THEN (b - 1) \div Wn - wa + 1 ELSE 0
    IN forgeH < 0 \/ extracted <= KsW(wa) * n(E) + (KW(wa) - KsW(wa)) * n(Em)
=============================================================================
