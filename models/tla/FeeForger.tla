------------------------------ MODULE FeeForger ------------------------------
(* yugen-spec 0.4.2 SPEC-167: the forger who broke both proof systems, as miner. After the     *)
(* break it withdraws forged amounts (1: immediate within Ks, 2: maturing), any sequence of at *)
(* most TPB a block, and adds fee-only transfers whose fee income x in XS it is paid as the    *)
(* miner (base, and excess within K - G); everything paid matures and is voided at the freeze  *)
(* (a block start of its choice); at most PMAX paused blocks. Trigger "0.4.2": the excess      *)
(* counts to the maturity-doubling trigger; "withdrawals": withdrawals only.                   *)
(* Second encoding of models/feeexcess.py class FeeForger, state for state.                    *)
EXTENDS Integers, Sequences, FiniteSets

CONSTANTS H, Wn, K, Ks, Tau, kf, Af, M, DP, B0, XS, TPB, PMAX, Trigger

VARIABLES s

Kf == kf * Wn
Min(a, b) == IF a < b THEN a ELSE b
Max(a, b) == IF a > b THEN a ELSE b
SetMax(S) == CHOOSE x \in S : \A y \in S : y <= x
SumCol(tr, i) == LET F[j \in 0..Len(tr)] == IF j = 0 THEN 0 ELSE F[j - 1] + tr[j][i] IN F[Len(tr)]
Shift(tr, p) == Append(Tail(tr), p)
\* what of the maturing outputs is spendable at unpaused block u
SumDue(pend, u) == LET F[j \in 0..Len(pend)] == IF j = 0 THEN 0
                                                ELSE F[j - 1] + (IF pend[j][2] <= u THEN pend[j][3] ELSE 0)
                   IN F[Len(pend)]

Init == s = [h |-> 0, u |-> 0, forgeH |-> -1, f |-> -1, win |-> 0, G |-> 0, I |-> 0, B |-> B0, pend |-> <<>>,
             trail |-> [j \in 1..Wn |-> <<0, 0>>], paused |-> {}, extracted |-> 0]

Maturity(t) ==
    LET reads == SumCol(t.trail, 1) + (IF Trigger = "0.4.2" THEN SumCol(t.trail, 2) ELSE 0)
    IN IF reads * 1000 > t.B * DP THEN 2 * M ELSE M

\* every sequence of length 0..TPB over {1, 2}
Moves == UNION {[1..n -> {1, 2}] : n \in 0..TPB}

RECURSIVE Run(_, _, _, _, _)
Run(v, wd, seq, i, u) ==
    IF i > Len(seq) THEN [v |-> v, wd |-> wd]
    ELSE LET a == seq[i]
         IN IF v.G + a > K THEN Run(v, wd, seq, i + 1, u)
            ELSE IF a <= Tau /\ v.I + a <= Ks
                 THEN Run([v EXCEPT !.G = @ + a, !.I = @ + a, !.extracted = @ + a], wd + a, seq, i + 1, u)
                 ELSE Run([v EXCEPT !.G = @ + a, !.pend = Append(@, <<v.h, u + Maturity(v), a>>)],
                          wd + a, seq, i + 1, u)

Next ==
    /\ s.h < H /\ s.f < 0
    /\ LET idx == s.h \div Wn
           reset == idx # s.win
           base == [s EXCEPT !.win = idx, !.G = IF reset THEN 0 ELSE @, !.I = IF reset THEN 0 ELSE @]
       IN \/ /\ s.forgeH >= 0
             /\ s' = [base EXCEPT !.f = s.h, !.u = s.u + 1, !.pend = <<>>,
                                  !.extracted = @ + SumDue(s.pend, s.u + 1)]
          \/ /\ Cardinality(s.paused) < PMAX
             /\ s' = [base EXCEPT !.h = @ + 1, !.paused = @ \cup {s.h}, !.trail = Shift(@, <<0, 0>>)]
          \/ LET u == s.u + 1
                 t == [base EXCEPT !.u = u, !.extracted = @ + SumDue(s.pend, u),
                                   !.pend = SelectSeq(@, LAMBDA p : p[3] # 0 /\ p[2] > u)]
             IN IF t.forgeH < 0
                THEN \/ s' = [t EXCEPT !.forgeH = s.h, !.h = @ + 1, !.trail = Shift(@, <<0, 0>>)]
                     \/ s' = [t EXCEPT !.h = @ + 1, !.trail = Shift(@, <<0, 0>>)]
                ELSE \E seq \in Moves, x \in XS :
                       LET r == Run(t, 0, seq, 1, u)
                           v == r.v
                           p0 == Min(x, kf)
                           e == Max(0, Min(Min(x - p0, Af), K - v.G))
                           m == Maturity(v)
                       IN s' = [v EXCEPT !.G = @ + e, !.h = s.h + 1, !.trail = Shift(@, <<r.wd, e>>),
                                         !.pend = IF p0 + e # 0 THEN Append(@, <<s.h, u + m, p0 + e>>) ELSE @]

Spec == Init /\ [][Next]_s

Nw(a, b) == IF b > a THEN (b - 1) \div Wn - a \div Wn + 1 ELSE 0
\* an output created at c with base maturity M is spendable at or before E
MaturesBy(c, E) == Cardinality({y \in (c + 1)..E : y \notin s.paused}) >= M
Spans ==
    LET a == s.forgeH
        E == IF s.f < 0 THEN s.h ELSE Min(s.f, s.h)
        cands == {c \in a..E : MaturesBy(c, E)}
    IN [a |-> a, E |-> E, Em |-> IF cands # {} THEN Min(E + 1, SetMax(cands) + 1) ELSE a]

Bound == IF s.forgeH < 0 THEN 0
         ELSE LET sp == Spans IN Ks * Nw(sp.a, sp.E + 1) + (K - Ks + Kf) * Nw(sp.a, sp.Em)
Caps == IF s.forgeH < 0 THEN 0 ELSE LET sp == Spans IN (K + Kf) * Nw(sp.a, sp.E + 1)

ExtractionWithinStatedBound == s.extracted <= Bound
ExtractionWithinWindowCaps == s.extracted <= Caps
=============================================================================
