----------------------------- MODULE Funded -----------------------------
(* The funded canary note (spec 0.3.2 §13.2, §13.3.4 SPEC-107) with the outflow rules      *)
(* (§13.3.5), the pause (§13.3.7), frozen mode (§13.3.8), the settlement and its bounty    *)
(* netting (§13.3.9, SPEC-105), the canary reserve (SPEC-106) and the single-system        *)
(* canaries (§13.2.1, SPEC-102), against an adversary who broke system A, B, both or none. *)
(* Second encoding of models/funded.py, state for state (fired, brk and stand are sets     *)
(* here, bit masks there). Rule03 = TRUE: the 0.3 rule vb_out >= CANARY_VALUE; FALSE:      *)
(* SPEC-107 (vb_out = BAC). Credit: activation puts CANARY_VALUE into B (finding K-2 fix). *)
(* BoundBlock: the S-5 bound counts the block of the freezing transaction (finding O-3).    *)
(* NetFix: SPEC-129 (cap by the sources, then net); UFix: SPEC-131's over-claim term;        *)
(* CheckO: record whether the settlement's O fell below the accounting over-claim (mask).    *)
EXTENDS Integers, Sequences, FiniteSets, TLC

CONSTANTS Rule03, Credit, BoundBlock, Cap, K, Ks, Tau, Wn, M, H0, D, Vc, BAC, F, WMAX,
          Bmin, ShF, ShS, ShR, Ob, Rc0, Lam, AW, P, C, TPB, Horizon, Caps, NetFix, UFix, CheckO

VARIABLES h, n, brk0, brk, stand, B, G, I, pend, pe, cool, f, fired, bcl, ent, bounty,
          Ro, Rc, unfired, ext, dep, fnote, frest, vcl, hout, forged, fdebit, settled,
          hloss, dafter, paid, rnd, mask
vars == <<h, n, brk0, brk, stand, B, G, I, pend, pe, cool, f, fired, bcl, ent, bounty,
          Ro, Rc, unfired, ext, dep, fnote, frest, vcl, hout, forged, fdebit, settled,
          hloss, dafter, paid, rnd, mask>>

Max(a, b) == IF a > b THEN a ELSE b
Min(a, b) == IF a < b THEN a ELSE b
Ent(share, bal) == Max(Bmin, (bal * share) \div 1000)
Free(rc, uf) == Max(0, rc - uf * BAC)
W0 == H0 + D + (IF Credit THEN Vc ELSE 0) + Ob + Rc0
RECURSIVE SumSeq(_, _)
SumSeq(s, i) == IF Len(s) = 0 THEN 0 ELSE Head(s)[i] + SumSeq(Tail(s), i)
LessT(x, y) == \/ x[1] < y[1]
               \/ x[1] = y[1] /\ x[2] < y[2]
               \/ x[1] = y[1] /\ x[2] = y[2] /\ x[3] < y[3]
RECURSIVE Insert(_, _)
Insert(s, x) == IF Len(s) = 0 THEN <<x>>
                ELSE IF LessT(x, Head(s)) \/ x = Head(s) THEN <<x>> \o s
                ELSE <<Head(s)>> \o Insert(Tail(s), x)

\* the whole state as a record, so that one transaction is a function of it
St == [h |-> h, n |-> n, brk0 |-> brk0, brk |-> brk, stand |-> stand, B |-> B, G |-> G, I |-> I,
       pend |-> pend, pe |-> pe, cool |-> cool, f |-> f, fired |-> fired, bcl |-> bcl, ent |-> ent,
       bounty |-> bounty, Ro |-> Ro, Rc |-> Rc, unfired |-> unfired, ext |-> ext, dep |-> dep,
       fnote |-> fnote, frest |-> frest, vcl |-> vcl, hout |-> hout, forged |-> forged,
       fdebit |-> fdebit, settled |-> settled, hloss |-> hloss, dafter |-> dafter, paid |-> paid,
       rnd |-> rnd, mask |-> mask]

Fire(s, x, now, share) ==
    LET e == Ent(share, s.B) IN
    [s EXCEPT !.fired = @ \cup {x}, !.bcl = Append(@, <<x, Max(0, e - now)>>), !.ent = @ + e]

Freeze(s, t) ==
    [s EXCEPT !.f = t, !.pend = <<>>, !.B = @ + SumSeq(s.pend, 2),
              !.vcl = [i \in 1..Len(s.pend) |-> <<s.pend[i][1], s.pend[i][2]>>]]

\* ---- transactions of block h (each a set of successor records) --------------------------
Withdrawals(s) ==
    {IF a <= Tau /\ s.I + a <= Ks
     THEN [s EXCEPT !.G = @ + a, !.I = @ + a, !.B = @ - a, !.ext = @ + a, !.forged = TRUE]
     ELSE [s EXCEPT !.G = @ + a, !.B = @ - a, !.forged = TRUE, !.pend = Insert(@, <<s.h, a, M>>)]
     : a \in {a2 \in 1..WMAX : s.G + a2 <= K /\ s.B >= a2}}

ForgeNote(s) == IF s.fnote = <<>> THEN {[s EXCEPT !.fnote = <<s.h, F>>, !.forged = TRUE]} ELSE {}

FundSpend(s) ==
    IF "fund" \in s.fired THEN {}
    ELSE LET outs == IF Rule03 THEN Vc..s.B ELSE {BAC} IN
         UNION {
           {LET t == Fire(s, "fund", vb, ShF)
                t2 == [t EXCEPT !.B = @ - vb, !.ext = @ + vb, !.fdebit = Max(@, vb),
                                !.frest = IF o[1] > 0 THEN <<s.h, o[1], o[2] /\ Credit>> ELSE <<>>,
                                !.forged = @ \/ ~o[2]]
            IN Freeze(t2, s.h)
            : o \in {<<Max(0, Vc - vb), TRUE>>, <<F, FALSE>>}}
           : vb \in {v \in outs : v <= s.B}}

RootClaim(s) ==
    IF s.brk = {"A", "B"} /\ "root" \notin s.fired /\ s.Ro >= BAC
    THEN {Freeze([Fire(s, "root", BAC, ShF) EXCEPT !.Ro = @ - BAC, !.bounty = @ + BAC], s.h)}
    ELSE {}

SysClaims(s) ==
    UNION {
      IF x \in s.brk /\ x \notin s.fired
      THEN LET other == IF x = "A" THEN "B" ELSE "A"
               freezes == other \in s.stand
               t == [Fire(s, x, BAC, IF freezes THEN ShF ELSE ShS)
                       EXCEPT !.Rc = @ - BAC, !.unfired = @ - 1, !.bounty = @ + BAC,
                              !.stand = @ \cup {x}]
               npe == Max(s.pe, s.h + P + 1)
           IN IF freezes THEN {Freeze(t, s.h)} ELSE {[t EXCEPT !.pe = npe, !.cool = npe + C]}
      ELSE {}
      : x \in {"A", "B"}}

RecClaims(s) ==
    UNION {
      LET x == IF y = "A" THEN "RA" ELSE "RB" IN
      IF y \in s.brk /\ x \notin s.fired
      THEN {[Fire(s, x, BAC, ShR) EXCEPT !.Rc = @ - BAC, !.unfired = @ - 1, !.bounty = @ + BAC]}
      ELSE {}
      : y \in {"A", "B"}}

Deposit(s) ==
    IF s.h >= s.pe /\ s.dep = <<>> /\ s.B + D <= Cap
    THEN {[s EXCEPT !.B = @ + D, !.hout = @ - D, !.dep = <<s.h, D>>]} ELSE {}

Signal(s) ==
    IF s.h >= s.pe /\ s.h >= s.cool THEN {[s EXCEPT !.pe = s.h + P, !.cool = s.h + P + C]} ELSE {}

\* a release pays the recorded single-system claims' deferred parts from the reserve's free
\* part, in firing order, and replaces the broken systems
RECURSIVE RelPay(_, _, _, _)
RelPay(cl, rc, bo, out) ==
    IF Len(cl) = 0 THEN <<rc, bo, out>>
    ELSE LET c == Head(cl)
             p == IF c[1] \in {"A", "B"} /\ c[2] > 0 THEN Min(c[2], Free(rc, unfired)) ELSE 0
         IN RelPay(Tail(cl), rc - p, bo + p, Append(out, <<c[1], c[2] - p>>))
Release(s) ==
    IF s.stand # {} /\ \E i \in 1..Len(s.bcl) : s.bcl[i][1] \in {"A", "B"} /\ s.bcl[i][2] > 0
    THEN LET r == RelPay(s.bcl, s.Rc, s.bounty, <<>>) IN
         {[s EXCEPT !.Rc = r[1], !.bounty = r[2], !.bcl = r[3], !.brk = @ \ s.stand, !.stand = {}]}
    ELSE {}

Txs(s) ==
    LET run == s.h >= s.pe /\ s.brk = {"A", "B"} IN
    (IF run THEN Withdrawals(s) \cup ForgeNote(s) \cup FundSpend(s) ELSE {})
    \cup RootClaim(s) \cup SysClaims(s) \cup RecClaims(s) \cup Deposit(s) \cup Signal(s)
    \cup Release(s) \cup {Freeze(s, s.h)}

\* ---- the settlement ----------------------------------------------------------------------
Buckets(cl) == {cl[i][1] : i \in 1..Len(cl)}
RECURSIVE PayB(_, _, _, _)
\* bs: the buckets not yet paid; returns <<paid to alice, paid to adv, rnd>>
PayB(cl, bs, r, acc) ==
    IF bs = {} THEN acc
    ELSE LET b == CHOOSE x \in bs : \A y \in bs : x <= y
             idx == {i \in 1..Len(cl) : cl[i][1] = b}
             RECURSIVE SumI(_)
             SumI(S) == IF S = {} THEN 0 ELSE LET i == CHOOSE j \in S : TRUE IN cl[i][2] + SumI(S \ {i})
             RECURSIVE SumOwn(_, _, _)
             SumOwn(S, who, rr) == IF S = {} THEN 0
                                   ELSE LET i == CHOOSE j \in S : TRUE IN
                                        (IF cl[i][3] = who THEN (cl[i][2] * rr) \div SumI(idx) ELSE 0)
                                        + SumOwn(S \ {i}, who, rr)
             RECURSIVE SumFl(_, _)
             SumFl(S, rr) == IF S = {} THEN 0
                             ELSE LET i == CHOOSE j \in S : TRUE IN (cl[i][2] * rr) \div SumI(idx) + SumFl(S \ {i}, rr)
             Vb == SumI(idx)
         IN IF Vb <= r
            THEN PayB(cl, bs \ {b}, r - Vb,
                      <<acc[1] + SumOwn(idx, "alice", Vb), acc[2] + SumOwn(idx, "adv", Vb), acc[3]>>)
            ELSE PayB(cl, bs \ {b}, 0,
                      <<acc[1] + SumOwn(idx, "alice", r), acc[2] + SumOwn(idx, "adv", r), acc[3] + r - SumFl(idx, r)>>)

Claims(s, aliceDep, adv) ==
    LET Z == s.f - AW
        base == <<<<-1, H0, "alice">>>> \o
                (IF s.dep # <<>> /\ aliceDep THEN <<<<Min(s.dep[1], Z), s.dep[2], "alice">>>> ELSE <<>>)
        a1 == IF adv /\ s.fnote # <<>> THEN <<<<Min(s.fnote[1], Z), s.fnote[2], "adv">>>> ELSE <<>>
        a2 == IF adv THEN [i \in 1..Len(s.vcl) |-> <<Min(s.vcl[i][1], Z), s.vcl[i][2], "adv">>] ELSE <<>>
        a3 == IF adv /\ s.frest # <<>> THEN <<<<Min(s.frest[1], Z), s.frest[2], "adv">>>> ELSE <<>>
    IN base \o a1 \o a2 \o a3

Settle(s, cl) ==
    LET pr == PayB(cl, Buckets(cl), s.B, <<0, 0, 0>>)
        V == SumSeq(cl, 2)
        R == s.B - pr[1] - pr[2]
        u == IF "fund" \in s.fired THEN 0 ELSE 1
        O == Max(0, V + (IF UFix THEN Vc * u ELSE 0) - s.B)
        Bc == SumSeq(s.bcl, 2)
        fr == Free(s.Rc, s.unfired)
        amt == IF NetFix THEN Max(0, Min(Bc, s.Ro + fr + R) - Lam * O)
               ELSE Min(Max(0, Bc - Lam * O), s.Ro + fr + R)
        x1 == Min(amt, s.Ro)
        x2 == Min(amt - x1, fr)
        x3 == amt - x1 - x2
        aliceIdx == {i \in 1..Len(cl) : cl[i][3] = "alice"}
        advB == {cl[i][1] : i \in {j \in 1..Len(cl) : cl[j][3] = "adv"}}
        first == IF advB = {} THEN 999 ELSE CHOOSE x \in advB : \A y \in advB : x <= y
        RECURSIVE Face(_, _)
        Face(S, lo) == IF S = {} THEN 0
                       ELSE LET i == CHOOSE j \in S : TRUE IN
                            (IF cl[i][1] >= lo THEN cl[i][2] ELSE 0) + Face(S \ {i}, lo)
        advIdx == {i \in 1..Len(cl) : cl[i][3] = "adv"}
        lh == (IF s.dep # <<>> THEN s.dep[2] ELSE 0) + H0 - Face(aliceIdx, -999)
        acc == Face(advIdx, -999) + s.ext - lh - (IF "fund" \in s.fired THEN Vc ELSE 0)
    IN [s EXCEPT !.settled = TRUE, !.B = R - x3, !.Ro = @ - x1, !.Rc = @ - x2, !.bounty = @ + amt,
                 !.paid = pr[2], !.hout = @ + pr[1], !.hloss = Face(aliceIdx, -999) - pr[1],
                 !.dafter = Face(aliceIdx, first), !.rnd = pr[3], !.mask = CheckO /\ O < acc]

\* ---- the system -------------------------------------------------------------------------
Assign(s) == /\ h' = s.h /\ n' = s.n /\ brk0' = s.brk0 /\ brk' = s.brk /\ stand' = s.stand
             /\ B' = s.B /\ G' = s.G /\ I' = s.I /\ pend' = s.pend /\ pe' = s.pe /\ cool' = s.cool
             /\ f' = s.f /\ fired' = s.fired /\ bcl' = s.bcl /\ ent' = s.ent /\ bounty' = s.bounty
             /\ Ro' = s.Ro /\ Rc' = s.Rc /\ unfired' = s.unfired /\ ext' = s.ext /\ dep' = s.dep
             /\ fnote' = s.fnote /\ frest' = s.frest /\ vcl' = s.vcl /\ hout' = s.hout
             /\ forged' = s.forged /\ fdebit' = s.fdebit /\ settled' = s.settled /\ hloss' = s.hloss
             /\ dafter' = s.dafter /\ paid' = s.paid /\ rnd' = s.rnd /\ mask' = s.mask

Init == /\ brk0 \in Caps /\ brk = brk0 /\ h = 0 /\ n = 0 /\ stand = {}
        /\ B = H0 + (IF Credit THEN Vc ELSE 0) /\ G = 0 /\ I = 0 /\ pend = <<>> /\ pe = 0 /\ cool = 0
        /\ f = -1 /\ fired = {} /\ bcl = <<>> /\ ent = 0 /\ bounty = 0 /\ Ro = Ob /\ Rc = Rc0
        /\ unfired = 4 /\ ext = 0 /\ dep = <<>> /\ fnote = <<>> /\ frest = <<>> /\ vcl = <<>>
        /\ hout = D /\ forged = FALSE /\ fdebit = 0 /\ settled = FALSE /\ hloss = 0 /\ dafter = 0
        /\ paid = 0 /\ rnd = 0 /\ mask = FALSE

NewBlock ==
    /\ ~settled /\ f < 0 /\ h + 1 < Horizon
    /\ LET t == h + 1
           un == t >= pe
           dec == [i \in 1..Len(pend) |-> <<pend[i][1], pend[i][2], IF un THEN pend[i][3] - 1 ELSE pend[i][3]>>]
           RECURSIVE Matured(_)
           Matured(s) == IF Len(s) = 0 THEN 0 ELSE (IF Head(s)[3] <= 0 THEN Head(s)[2] ELSE 0) + Matured(Tail(s))
           keep == SelectSeq(dec, LAMBDA x : x[3] > 0)
           nw == t \div Wn # h \div Wn
       IN Assign([St EXCEPT !.h = t, !.n = 0, !.G = IF nw THEN 0 ELSE @, !.I = IF nw THEN 0 ELSE @,
                            !.pend = keep, !.ext = @ + Matured(dec)])

Tx == /\ ~settled /\ f < 0 /\ n < TPB
      /\ \E s \in Txs(St) : Assign([s EXCEPT !.n = n + 1])

Settlement == /\ ~settled /\ f >= 0
              /\ \E ad \in BOOLEAN, adv \in BOOLEAN : Assign(Settle(St, Claims(St, ad, adv)))

Next == NewBlock \/ Tx \/ Settlement
Spec == Init /\ [][Next]_vars

\* ---- properties --------------------------------------------------------------------------
NW(x) == IF x > 0 THEN (x - 1) \div Wn + 1 ELSE 0
Bound == LET E == IF f >= 0 THEN f + (IF BoundBlock THEN 1 ELSE 0) ELSE h + 1
             Em0 == Min(E, h + 1 - M)
             Em == IF f >= 0 THEN Min(Em0, IF BoundBlock THEN E - M ELSE E - M - 1) ELSE Em0
         IN Ks * NW(E) + (K - Ks) * NW(Em) + (IF "fund" \in fired THEN BAC ELSE 0)

Conservation == hout + ext + bounty + paid + B + Ro + Rc + SumSeq(pend, 2) = W0
BalanceNonNegative == B >= 0
FiringDebitsAtMostBAC == fdebit <= BAC
PreFreezeExtractionWithinBound == ext <= Bound
SingleSystemTakesNothingFromThePool == brk0 = {"A", "B"} \/ (ext = 0 /\ hloss = 0 /\ paid = 0)
BountyWithinEntitlements == bounty <= ent
ReserveKeepsBackUnfiredClaims == Rc >= unfired * BAC
FiringAloneCostsAliceNothing == forged \/ hloss = 0
AliceLossWithinTheftAndSeniority == hloss <= ext + dafter + rnd
OverClaimSeesTheft == ~mask
=============================================================================
