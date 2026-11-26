----------------------------- MODULE Ledger -----------------------------
(* Theorem V' of yugen-spec 0.3.4 (statement-theorem.md, SPEC-127) as an invariant:        *)
(* Sigma S = B - X from activation (B = CANARY_VALUE) through deposits, transfers with fees *)
(* (reserve share and maturing fee outputs), exits, normal and frozen releases, the queue,  *)
(* the funded-note spend, frozen-mode entry with voiding, and the settlement. Second        *)
(* encoding of models/ledger.py, state for state. Spec131: O = max(0, V + Vc u - B_f).     *)
EXTENDS Integers, Sequences, FiniteSets, TLC

CONSTANTS Vc, BAC, W0, Cap, K, Ks, Tau, Wn, M, Fees, Rp, H, TPB, Forge, Fund, Spec131, Deps, Wds

VARIABLES st
vars == <<st>>

Max(a, b) == IF a > b THEN a ELSE b
Min(a, b) == IF a < b THEN a ELSE b
RECURSIVE Sum(_)
Sum(s) == IF Len(s) = 0 THEN 0 ELSE Head(s) + Sum(Tail(s))
RECURSIVE SumP(_)
SumP(s) == IF Len(s) = 0 THEN 0 ELSE Head(s)[2] + SumP(Tail(s))
Elems(s) == {s[i] : i \in 1..Len(s)}
\* insert into a sorted sequence of numbers (Ins) or of pairs, ordered lexicographically (InsP)
RECURSIVE Ins(_, _)
Ins(s, x) == IF Len(s) = 0 THEN <<x>>
             ELSE IF x <= Head(s) THEN <<x>> \o s
             ELSE <<Head(s)>> \o Ins(Tail(s), x)
LtP(x, y) == x[1] < y[1] \/ (x[1] = y[1] /\ x[2] <= y[2])
RECURSIVE InsP(_, _)
InsP(s, x) == IF Len(s) = 0 THEN <<x>>
              ELSE IF LtP(x, Head(s)) THEN <<x>> \o s
              ELSE <<Head(s)>> \o InsP(Tail(s), x)
RECURSIVE InsAll(_, _)
InsAll(s, xs) == IF Len(xs) = 0 THEN s ELSE InsAll(Ins(s, Head(xs)), Tail(xs))
RECURSIVE InsAllP(_, _)
InsAllP(s, xs) == IF Len(xs) = 0 THEN s ELSE InsAllP(InsP(s, Head(xs)), Tail(xs))
RECURSIVE Rem(_, _)
Rem(s, x) == IF Head(s) = x THEN Tail(s) ELSE <<Head(s)>> \o Rem(Tail(s), x)

S(s) == Sum(s.notes) + (IF s.cn THEN Vc ELSE 0)
X(s) == Sum(s.held) + (IF s.frozen THEN Sum(s.fcl) ELSE 0)

Withdraw(s, a) ==
    IF a = 0 THEN s
    ELSE IF s.G + a > K THEN [s EXCEPT !.queue = Append(@, a)]
    ELSE IF a <= Tau /\ s.I + a <= Ks THEN [s EXCEPT !.G = @ + a, !.I = @ + a, !.out = @ + a]
    ELSE [s EXCEPT !.G = @ + a, !.pend = InsP(@, <<M, a>>)]

PayFee(s, fee) ==
    LET share == (fee * Rp) \div 1000
        t == [s EXCEPT !.Rc = @ + share]
    IN IF fee - share > 0 THEN [t EXCEPT !.pend = InsP(@, <<M, fee - share>>)] ELSE t

Freeze(s) ==
    LET voided == [i \in 1..Len(s.pend) |-> s.pend[i][2]] \o s.queue IN
    [s EXCEPT !.frozen = TRUE, !.pend = <<>>, !.queue = <<>>, !.B = @ + Sum(voided),
              !.fcl = InsAll(@, voided)]

AddNote(s, w) == IF w > 0 THEN [s EXCEPT !.notes = Ins(@, w)] ELSE s

Txs(s) ==
    {PayFee([s EXCEPT !.out = @ - d, !.B = @ + d - fee, !.notes = Ins(@, d - fee)], fee) :
       <<d, fee>> \in {p \in Deps \X Fees : p[1] <= s.out /\ p[1] > p[2] /\ s.B + p[1] - p[2] <= Cap}}
    \cup
    {PayFee(Withdraw(AddNote([s EXCEPT !.notes = Rem(@, x), !.B = @ - a - fee], x - a - fee), a), fee) :
       <<x, a, fee>> \in {p \in Elems(s.notes) \X Wds \X Fees :
                            p[1] - p[2] - p[3] >= 0 /\ p[2] <= K /\ s.B >= p[2] + p[3]}}
    \cup
    {[s EXCEPT !.notes = Rem(@, x), !.held = Ins(@, x)] : x \in Elems(s.notes)}
    \cup
    {Withdraw([s EXCEPT !.held = Rem(@, x), !.B = @ - x], x) : x \in {y \in Elems(s.held) : y <= K /\ s.B >= y}}
    \cup
    (IF Fund /\ s.cn
     THEN {Freeze(PayFee(AddNote([s EXCEPT !.cn = FALSE, !.B = @ - BAC - fee, !.out = @ + BAC],
                                 Vc - BAC - fee), fee)) :
             fee \in {f \in Fees : Vc - BAC - f >= 0 /\ s.B >= BAC + f}}
     ELSE {})
    \cup
    (IF Forge
     THEN {Withdraw([s EXCEPT !.B = @ - a, !.forged = @ + a], a) : a \in {b \in {1, 2} : b <= K /\ s.B >= b}}
          \cup {[s EXCEPT !.notes = Ins(@, 2), !.forged = @ + 2]}
     ELSE {})
    \cup {Freeze(s)}

RECURSIVE Serve(_, _, _)
\* <<G, queue left, served amounts>>
Serve(g, q, sv) == IF Len(q) > 0 /\ g + Head(q) <= K THEN Serve(g + Head(q), Tail(q), Append(sv, Head(q)))
                   ELSE <<g, q, sv>>

NewBlock(s) ==
    LET h == s.h + 1
        nw == h \div Wn # s.h \div Wn
        g0 == IF nw THEN 0 ELSE s.G
        i0 == IF nw THEN 0 ELSE s.I
        dec == SelectSeq(s.pend, LAMBDA p : p[1] - 1 > 0)
        matured == SumP(SelectSeq(s.pend, LAMBDA p : p[1] - 1 <= 0))
        kept == [i \in 1..Len(dec) |-> <<dec[i][1] - 1, dec[i][2]>>]
        sv == Serve(g0, s.queue, <<>>)
        served == [i \in 1..Len(sv[3]) |-> <<M, sv[3][i]>>]
    IN [s EXCEPT !.h = h, !.n = 0, !.G = sv[1], !.I = i0, !.pend = InsAllP(kept, served),
                 !.queue = sv[2], !.out = @ + matured]

Settle(s) ==
    LET claims == s.notes \o s.held \o s.fcl
        V == Sum(claims)
        Bf == s.B
        u == IF s.cn THEN 1 ELSE 0
        O == Max(0, V + (IF Spec131 THEN Vc * u ELSE 0) - Bf)
        pays == IF V <= Bf THEN claims ELSE [i \in 1..Len(claims) |-> (claims[i] * Bf) \div V]
    IN [s EXCEPT !.paid = TRUE, !.B = Bf - Sum(pays), !.out = @ + Sum(pays), !.notes = <<>>,
                 !.held = <<>>, !.fcl = <<>>, !.over = O - s.forged, !.short = V - Sum(pays),
                 !.above = \E i \in 1..Len(claims) : pays[i] > claims[i]]

FrozenMoves(s) ==
    {[s EXCEPT !.notes = Rem(@, x), !.held = Ins(@, x)] : x \in Elems(s.notes)}
    \cup {[s EXCEPT !.held = Rem(@, x), !.fcl = Ins(@, x)] : x \in Elems(s.held)}
    \cup {Settle(s)}

Init == st = [h |-> 0, n |-> 0, notes |-> <<>>, cn |-> TRUE, B |-> Vc, held |-> <<>>, fcl |-> <<>>,
              pend |-> <<>>, queue |-> <<>>, G |-> 0, I |-> 0, Rc |-> 0, out |-> W0, frozen |-> FALSE,
              forged |-> 0, paid |-> FALSE, over |-> 0, short |-> 0, above |-> FALSE]

Next == /\ ~st.paid
        /\ \/ st.frozen /\ \E t \in FrozenMoves(st) : st' = t
           \/ ~st.frozen /\ st.h + 1 < H /\ st' = NewBlock(st)
           \/ ~st.frozen /\ st.n < TPB /\ \E t \in Txs(st) : st' = [t EXCEPT !.n = st.n + 1]
Spec == Init /\ [][Next]_vars

TheoremVPrime == st.paid \/ st.forged > 0 \/ S(st) = st.B - X(st)
ForgeryIsTheGap == st.paid \/ S(st) + X(st) - st.B = st.forged
OverClaimIsForged == ~st.paid \/ st.over = 0
ClaimsAtMostFace == ~st.above
SolventPaysInFull == ~st.paid \/ st.forged > 0 \/ st.short = 0
Conservation == st.out + st.B + st.Rc + SumP(st.pend) + Sum(st.queue) = W0 + Vc
BalanceNonNegative == st.B >= 0
=============================================================================
