----------------------------- MODULE ExitHold -----------------------------
(* Spec 0.3 §13.1 once an address's tag is public (after its first reveal): the per-tag    *)
(* hold of X8 in frozen mode with the late window, a former payer's exit and recovery-     *)
(* branch (mode 1, C11 with the permanent registry) attempts on a later note n2, and a     *)
(* switch to mode 1 at any height. Second encoding of models/exithold.py, state for state. *)
(* HoldByRegistry = FALSE is spec 0.3 (finding X-4); TRUE is the fix.                      *)
EXTENDS Integers, Sequences, FiniteSets, TLC

CONSTANTS CT1, R, AW, WMAX, L, DL, J, C2s, HMs, Horizon, HoldByRegistry

VARIABLES h, c2, hm, pend, reg, claim, arel, mal, nf2, junk, payer
vars == <<h, c2, hm, pend, reg, claim, arel, mal, nf2, junk, payer>>

Before(a, b) == a[1] < b[1] \/ (a[1] = b[1] /\ a[2] < b[2])
Pos(x) == <<x.ph, x.pi>>
St == [h |-> h, c2 |-> c2, hm |-> hm, pend |-> pend, reg |-> reg, claim |-> claim, arel |-> arel,
       mal |-> mal, nf2 |-> nf2, junk |-> junk, payer |-> payer, ok |-> TRUE]
Commit(g, i, w) == [ph |-> g, pi |-> i, w |-> w, exp |-> g + WMAX, r |-> FALSE]

\* a reveal of n2 against the pending commit named w; ok = FALSE when it is invalid
Reveal(s, w, payout, g) ==
    LET cs == {x \in s.pend : x.w = w} IN
    IF cs = {} THEN [s EXCEPT !.ok = FALSE]
    ELSE LET c == CHOOSE x \in cs : TRUE
             pos == Pos(c)
             x3 == c.ph + R <= g /\ g <= c.exp
             x6 == s.reg = <<>> \/ s.reg[3] = payout \/ Before(pos, <<s.reg[1], s.reg[2]>>)
             x7 == IF s.claim # <<>>
                   THEN s.claim[4] # "rel" /\ (s.claim[4] = "held" => Before(pos, <<s.claim[1], s.claim[2]>>))
                   ELSE ~s.nf2
             nreg == IF s.reg = <<>> \/ s.reg[3] # payout THEN <<c.ph, c.pi, payout>> ELSE s.reg
         IN IF x3 /\ x6 /\ x7
            THEN [s EXCEPT !.pend = @ \ {c}, !.reg = nreg, !.claim = <<c.ph, c.pi, payout, "held">>, !.nf2 = TRUE]
            ELSE [s EXCEPT !.ok = FALSE]

Mallory(s, g) ==
    {s}
    \cup (IF s.junk < J THEN {[s EXCEPT !.pend = @ \cup {Commit(g, 0, <<"MJ", s.junk>>)}, !.junk = @ + 1]} ELSE {})
    \cup {[s EXCEPT !.pend = (@ \ {x}) \cup {[x EXCEPT !.exp = g + WMAX, !.r = TRUE]}] :
            x \in {x \in s.pend : ~x.r /\ x.ph < g /\ g <= x.exp /\ g >= x.exp - L}}
    \cup (IF ~s.payer THEN {[s EXCEPT !.pend = @ \cup {Commit(g, 0, <<"MP", 0>>)}, !.payer = TRUE]} ELSE {})
    \cup (LET t == Reveal(s, <<"MP", 0>>, "pM", g) IN IF t.ok THEN {t} ELSE {})
    \cup (IF g >= s.hm /\ ~s.nf2 /\ \E a \in (IF g - AW > 0 THEN g - AW ELSE 0)..(g - 1) : a < CT1
          THEN {[s EXCEPT !.nf2 = TRUE, !.mal = TRUE]} ELSE {})

Alice(s0, g) ==
    LET s1 == IF g = CT1 THEN [s0 EXCEPT !.pend = @ \cup {Commit(g, 1, <<"A1", 0>>)}] ELSE s0
        s2 == IF g = CT1 + R
              THEN [s1 EXCEPT !.pend = {x \in @ : x.w # <<"A1", 0>>},
                              !.reg = IF @ # <<>> /\ Before(<<@[1], @[2]>>, <<CT1, 1>>) THEN @ ELSE <<CT1, 1, "pA">>]
              ELSE s1
        s3 == IF g = s2.c2 THEN [s2 EXCEPT !.pend = @ \cup {Commit(g, 1, <<"A2", 0>>)}] ELSE s2
        s4 == IF g = s3.c2 + R THEN (LET t == Reveal(s3, <<"A2", 0>>, "pA", g) IN IF t.ok THEN t ELSE s3) ELSE s3
    IN s4

End(s, g) ==
    IF s.claim = <<>> \/ s.claim[4] # "held" THEN s
    ELSE LET own == <<s.claim[1], s.claim[2]>>
             lim == IF HoldByRegistry /\ s.reg # <<>> /\ Before(<<s.reg[1], s.reg[2]>>, own)
                    THEN <<s.reg[1], s.reg[2]>> ELSE own
         IN IF \E x \in s.pend : Before(Pos(x), lim) THEN s
            ELSE IF s.claim[3] = "pA" THEN [s EXCEPT !.claim = <<@[1], @[2], @[3], "rel">>, !.arel = g]
            ELSE [s EXCEPT !.claim = <<@[1], @[2], @[3], "rel">>, !.mal = TRUE]

Init == /\ h = 0 /\ c2 \in C2s /\ hm \in HMs /\ pend = {} /\ reg = <<>> /\ claim = <<>>
        /\ arel = -1 /\ mal = FALSE /\ nf2 = FALSE /\ junk = 0 /\ payer = FALSE

Block == /\ h < Horizon
         /\ LET b == [St EXCEPT !.pend = {x \in @ : x.exp >= h}] IN
            \E m \in (IF h >= CT1 + R THEN Mallory(b, h) ELSE {b}) :
              LET e == End(Alice(m, h), h) IN
              /\ pend' = e.pend /\ reg' = e.reg /\ claim' = e.claim /\ arel' = e.arel
              /\ mal' = e.mal /\ nf2' = e.nf2 /\ junk' = e.junk /\ payer' = e.payer
              /\ h' = h + 1 /\ UNCHANGED <<c2, hm>>

Spec == Init /\ [][Block]_vars

FormerPayerCannotTakeN2 == ~mal
HonestN2PaidBeforeLateWindowEnds == h <= DL + 1 \/ (0 <= arel /\ arel <= DL)
=============================================================================
