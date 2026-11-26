------------------------------ MODULE FeeQueue ------------------------------
(* yugen-spec 0.4.2 SPEC-167 (option (v)): a block's fee income above kf is paid up to Af more *)
(* within K - G and counted to G, and so to the trailing gross outflow the maturity-doubling    *)
(* trigger reads. Honest withdrawal queueing: per unpaused block the window resets, the queue   *)
(* is served in order while the head fits, then at most one stuffer withdrawal (7) and one      *)
(* honest withdrawal (AMTS), then the fee outflow on fee income x in XS; at most PMAX paused    *)
(* blocks. Trigger "0.4.2": the excess counts; "withdrawals": the trigger reads withdrawals only;*)
(* "0.4.3" (SPEC-170, SPEC-171): withdrawals only, against B at the start of the block (Bs).   *)
(* Second encoding of models/feeexcess.py class FeeQueue, state for state (the sorted tuple     *)
(* `bad` holds one entry per honest owner, so it is a set here).                               *)
EXTENDS Integers, Sequences, FiniteSets

CONSTANTS H, Wn, K, Ks, Tau, kf, Af, M, DP, B0, XS, AMTS, NH, NA, PMAX, Trigger

VARIABLES s

Min(a, b) == IF a < b THEN a ELSE b
Max(a, b) == IF a > b THEN a ELSE b
SumCol(tr, i) == LET F[j \in 0..Len(tr)] == IF j = 0 THEN 0 ELSE F[j - 1] + tr[j][i] IN F[Len(tr)]
Shift(tr, p) == Append(Tail(tr), p)

Init == s = [h |-> 0, u |-> 0, win |-> 0, G |-> 0, I |-> 0, B |-> B0, queue |-> <<>>, pend |-> <<>>,
             trail |-> [j \in 1..Wn |-> <<0, 0>>], nh |-> 0, na |-> 0, pauses |-> 0, bad |-> {}]

\* the maturity an output created now is given: [m, doubled, doubled by withdrawals alone]
Maturity(t, Bs) ==
    LET B == IF Trigger = "0.4.3" THEN Bs ELSE t.B
        wd == SumCol(t.trail, 1)
        ex == SumCol(t.trail, 2)
        reads == wd + (IF Trigger = "0.4.2" THEN ex ELSE 0)
        dbl == reads * 1000 > B * DP
    IN [m |-> IF dbl THEN 2 * M ELSE M, d |-> dbl, w |-> wd * 1000 > B * DP]

\* outputs whose maturity ended become spendable at unpaused block u
Mature(t, u) ==
    LET due == SelectSeq(t.pend, LAMBDA p : p[2] <= u)
        nb == {<<due[i][1], u - due[i][4], due[i][3], due[i][5], due[i][6]>> :
                 i \in {j \in 1..Len(due) : due[j][1] # 0}}
    IN [t EXCEPT !.pend = SelectSeq(t.pend, LAMBDA p : p[2] > u), !.bad = @ \cup nb]

\* queue service, in order while the head fits G + a <= K
RECURSIVE Serve(_, _, _, _, _, _)
Serve(q, G, wd, pend, mt, u) ==
    IF q # <<>> /\ G + Head(q)[2] <= K
    THEN LET e == Head(q)
         IN Serve(Tail(q), G + e[2], wd + e[2], Append(pend, <<e[1], u + mt.m, e[3], e[4], mt.d, mt.w>>), mt, u)
    ELSE [q |-> q, G |-> G, wd |-> wd, pend |-> pend]

Withdraw(t, owner, a, u, Bs) ==
    LET c == [t EXCEPT !.nh = @ + (IF owner # 0 THEN 1 ELSE 0), !.na = @ + (IF owner # 0 THEN 0 ELSE 1),
                       !.B = @ - a]
    IN IF t.G + a > K THEN [c EXCEPT !.queue = Append(@, <<owner, a, Len(t.queue), u>>)]
       ELSE IF a <= Tau /\ t.I + a <= Ks
            THEN [c EXCEPT !.G = @ + a, !.I = @ + a,
                           !.bad = IF owner # 0 THEN @ \cup {<<owner, 0, 0, FALSE, FALSE>>} ELSE @]
            ELSE LET mt == Maturity(t, Bs)
                 IN [c EXCEPT !.G = @ + a, !.pend = Append(@, <<owner, u + mt.m, 0, u, mt.d, mt.w>>)]

Next ==
    /\ s.h < H
    /\ LET idx == s.h \div Wn
           G0 == IF idx # s.win THEN 0 ELSE s.G
           I0 == IF idx # s.win THEN 0 ELSE s.I
       IN \/ /\ s.pauses < PMAX
             /\ s' = [s EXCEPT !.h = @ + 1, !.win = idx, !.G = G0, !.I = I0, !.pauses = @ + 1,
                               !.trail = Shift(@, <<0, 0>>)]
          \/ LET u == s.u + 1
                 t1 == Mature([s EXCEPT !.u = u, !.win = idx, !.G = G0, !.I = I0], u)
                 sv == Serve(t1.queue, t1.G, 0, t1.pend, Maturity(t1, s.B), u)
                 t == [t1 EXCEPT !.queue = sv.q, !.pend = sv.pend, !.G = sv.G]
             IN \E ta \in {t} \cup (IF t.na < NA THEN {Withdraw(t, 0, 7, u, s.B)} ELSE {}) :
                \E th \in {ta} \cup (IF ta.nh < NH THEN {Withdraw(ta, ta.nh + 1, a, u, s.B) : a \in AMTS} ELSE {}) :
                \E x \in XS :
                   LET wd == sv.wd + (th.G - t.G)
                       p0 == Min(x, kf)
                       e == Max(0, Min(Min(x - p0, Af), K - th.G))
                   IN s' = [th EXCEPT !.G = @ + e, !.B = @ - x, !.h = s.h + 1, !.trail = Shift(@, <<wd, e>>)]

Spec == Init /\ [][Next]_s

Limit(ahead) == Wn * (ahead + 1) + 2 * M

HonestDelayBounded ==
    /\ \A i \in 1..Len(s.queue) : s.queue[i][1] # 0 => s.u - s.queue[i][4] <= Limit(s.queue[i][3])
    /\ \A i \in 1..Len(s.pend) : s.pend[i][1] # 0 => s.u - s.pend[i][4] <= Limit(s.pend[i][3])
    /\ \A b \in s.bad : b[2] <= Limit(b[3])

MaturityDoubledOnlyByWithdrawals ==
    /\ \A i \in 1..Len(s.pend) : s.pend[i][1] # 0 => (~s.pend[i][5] \/ s.pend[i][6])
    /\ \A b \in s.bad : ~b[4] \/ b[5]
=============================================================================
