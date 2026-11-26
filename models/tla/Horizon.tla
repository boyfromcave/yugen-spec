----------------------------- MODULE Horizon -----------------------------
(* The bounty incentive over several outflow windows (SQ-47, findings I-1, I-2) under the  *)
(* settlement of spec 0.3.2 §13.3.9 (SPEC-105) and the outflow rules of §13.3.5. Second    *)
(* encoding of models/horizon.py, state for state. NetSpec = TRUE: the 0.3.1 netting       *)
(* min(max(0, Bc - lambda O), A); FALSE: the I-2 fix max(0, min(Bc, A) - lambda O).        *)
(* Spec 0.3.4: Pool includes Vc, the funded note's value (SPEC-127), unclaimed while the    *)
(* note is unspent; UFix: O = max(0, V + Vc u - B_f) (SPEC-131); Fund: the forger may spend *)
(* the funded note (exempt withdrawal Now, output note Vc - Now or 0, frozen at once).      *)
EXTENDS Integers, Sequences, FiniteSets, TLC

CONSTANTS NetSpec, Cap, Pool, Kp, Ip, Sf, Bmin, Now, Ro, Rcf, Lam, W, M, Horizon, L,
          Vc, UFix, Fund

VARIABLES t, acted, T, pend, G, I, B, done, pay
vars == <<t, acted, T, pend, G, I, B, done, pay>>

Max(a, b) == IF a > b THEN a ELSE b
Min(a, b) == IF a < b THEN a ELSE b
B0 == Pool   \* the pool at block 0, all honest; K and Ks follow the value cap
K == (Cap * Kp) \div 1000
Ks == (K * Ip) \div 1000
RECURSIVE SumA(_)
SumA(s) == IF Len(s) = 0 THEN 0 ELSE Head(s)[2] + SumA(Tail(s))
Less(x, y) == x[1] < y[1] \/ (x[1] = y[1] /\ x[2] < y[2])
RECURSIVE Insert(_, _)
Insert(s, x) == IF Len(s) = 0 THEN <<x>>
                ELSE IF Less(x, Head(s)) \/ x = Head(s) THEN <<x>> \o s
                ELSE <<Head(s)>> \o Insert(Tail(s), x)

\* <<paid to the forger's claims, R, O>>; fd: after a funded-note spend with output note o
Settle(tt, p, claim, fd, o) ==
    LET Bf == B0 - tt - (IF fd THEN Now ELSE 0)
        honest == B0 - Vc - L
        hp == Min(honest, Bf)
        fc == IF claim THEN p + o ELSE 0
        fp == Min(fc, Bf - hp)
        V == honest + fc
        u == IF fd THEN 0 ELSE 1
    IN <<fp, Bf - hp - fp, Max(0, V + (IF UFix THEN Vc * u ELSE 0) - Bf)>>

Deferred(bc, a, o) == IF NetSpec THEN Min(Max(0, bc - Lam * o), a) ELSE Max(0, Min(bc, a) - Lam * o)

FirePay(tt, p, b, claim) ==
    LET E == Max(Bmin, (b * Sf) \div 1000)
        nw == Min(Now, E)
        st == Settle(tt, p, claim, FALSE, 0)
    IN tt + nw + st[1] + Deferred(E - nw, (Ro - nw) + Rcf + st[2], st[3])

FundPay(tt, p, b, claim, o) ==
    LET E == Max(Bmin, (b * Sf) \div 1000)
        st == Settle(tt, p, claim, TRUE, o)
    IN tt + Now + st[1] + Deferred(E - Now, Ro + Rcf + st[2], st[3])

Outs == IF Vc >= Now THEN {Vc - Now, 0} ELSE {0}
AtOnce == {FirePay(0, 0, B0, FALSE)} \cup
          (IF Fund /\ B0 >= Now THEN {FundPay(0, 0, B0, c, o) : c \in BOOLEAN, o \in Outs} ELSE {})
P0 == CHOOSE x \in AtOnce : \A y \in AtOnce : y <= x

Init == t = 0 /\ acted = 0 /\ T = 0 /\ pend = <<>> /\ G = 0 /\ I = 0 /\ B = B0 /\ done = FALSE /\ pay = 0

Caught == /\ ~done /\ \E claim \in BOOLEAN :
              /\ done' = TRUE /\ pay' = T + Settle(T, SumA(pend), claim, FALSE, 0)[1]
              /\ UNCHANGED <<t, acted, T, pend, G, I, B>>
Fire == /\ ~done /\ \E claim \in BOOLEAN :
            /\ done' = TRUE /\ pay' = FirePay(T, SumA(pend), B, claim)
            /\ UNCHANGED <<t, acted, T, pend, G, I, B>>
FireFund == /\ ~done /\ Fund /\ B >= Now /\ \E claim \in BOOLEAN, o \in Outs :
                /\ done' = TRUE /\ pay' = FundPay(T, SumA(pend), B, claim, o)
                /\ UNCHANGED <<t, acted, T, pend, G, I, B>>
Bit(x, i) == (x \div i) % 2 = 1
Immediate == /\ ~done /\ ~Bit(acted, 1)
             /\ LET x == Min(Min(Ks - I, K - G), B) IN
                \E a \in {v \in {1, 2, x \div 2, x} : 1 <= v /\ v <= x} :
                   /\ acted' = acted + 1 /\ T' = T + a /\ B' = B - a /\ G' = G + a /\ I' = I + a
                   /\ UNCHANGED <<t, pend, done, pay>>
Maturing == /\ ~done /\ ~Bit(acted, 2)
            /\ LET y == Min(K - G, B) IN
               /\ y > 0
               /\ acted' = acted + 2 /\ B' = B - y /\ G' = G + y /\ pend' = Insert(pend, <<t + M, y>>)
               /\ UNCHANGED <<t, T, I, done, pay>>
NextBlock == /\ ~done /\ t + 1 < Horizon
             /\ LET nt == t + 1
                    nw == nt \div W # t \div W
                IN /\ t' = nt /\ acted' = 0
                   /\ T' = T + SumA(SelectSeq(pend, LAMBDA x : x[1] <= nt))
                   /\ pend' = SelectSeq(pend, LAMBDA x : x[1] > nt)
                   /\ G' = (IF nw THEN 0 ELSE G) /\ I' = (IF nw THEN 0 ELSE I)
                   /\ UNCHANGED <<B, done, pay>>

Next == Caught \/ Fire \/ FireFund \/ Immediate \/ Maturing \/ NextBlock
Spec == Init /\ [][Next]_vars

FiringAtOnceIsBest == ~done \/ pay <= P0
=============================================================================
