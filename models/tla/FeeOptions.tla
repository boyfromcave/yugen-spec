----------------------------- MODULE FeeOptions -----------------------------
(* docs/fee-budget-options.md: alternatives to yugen-spec 0.4.1's fee budget per block, the    *)
(* honest side (miners, honest fee income, a fee-recycling miner, honest withdrawals). Modes    *)
(* "block" (0.4.1), "smooth" (i), "smoothprop" (i'), "gcap" (v), "rebalance" (vi), "scaled"     *)
(* (iii). A counterfactual run with no recycling is carried in the state. Second encoding of    *)
(* models/feeoptions.py class FeeOptions, state for state.                                      *)
EXTENDS Integers

CONSTANTS Mode, Wn, WN, Kfb0, K, AF, KFMAX, GUP, HMAX, SMAX, WDS

VARIABLES s
Min(a, b) == IF a < b THEN a ELSE b
Max(a, b) == IF a > b THEN a ELSE b
CeilDiv(a, b) == (a + b - 1) \div b

\* one block from st = <<D, G, kfb, X>>: <<pay, served, new st>>
Step(st, hh, w, sf) ==
    LET D == st[1]  G == st[2]  kfb == st[3]  X == st[4]
        x == hh + sf
    IN CASE Mode \in {"block", "scaled"} ->
              LET p == Min(x, kfb) IN
              IF G + w <= K THEN <<p, w, <<D, G + w, kfb, X + x>>>> ELSE <<p, 0, <<D, G, kfb, X + x>>>>
         [] Mode = "smooth" ->
              LET p == Min(x + D, kfb) IN
              IF G + w <= K THEN <<p, w, <<D + x - p, G + w, kfb, X + x>>>> ELSE <<p, 0, <<D + x - p, G, kfb, X + x>>>>
         [] Mode = "smoothprop" ->
              LET p == Min(x + Min(D, x), kfb) IN
              IF G + w <= K THEN <<p, w, <<D + x - p, G + w, kfb, X + x>>>> ELSE <<p, 0, <<D + x - p, G, kfb, X + x>>>>
         [] Mode = "gcap" ->
              LET sv == IF G + w <= K THEN w ELSE 0
                  G1 == G + sv
                  p0 == Min(x, kfb)
                  e == Max(0, Min(Min(x - p0, AF), K - G1))
              IN <<p0 + e, sv, <<D, G1 + e, kfb, X + x>>>>
         [] Mode = "rebalance" ->
              LET sv == IF G + w <= K - Wn * AF THEN w ELSE 0 IN
              <<Min(x, kfb + AF), sv, <<D, G + sv, kfb, X + x>>>>

Roll(st, j) ==
    IF (j + 1) % Wn # 0 THEN st
    ELSE <<st[1], 0, IF Mode = "scaled" THEN Min(Min(KFMAX, GUP * st[3]), Max(Kfb0, CeilDiv(st[4], Wn))) ELSE st[3], 0>>

Init == s = [j |-> 0, D |-> 0, G |-> 0, Gq |-> 0, kfb |-> Kfb0, X |-> 0, cf |-> <<0, 0, Kfb0, 0>>, flags |-> {}]

Next == /\ s.j < Wn * WN
        /\ \E hh \in 0..HMAX, w \in WDS, sf \in 0..SMAX :
             LET cur == <<s.D, s.G, s.kfb, s.X>>
                 r == Step(cur, hh, w, sf)
                 pOwn0 == Step(cur, hh, w, 0)[1]
                 pExcl == Step(cur, 0, w, 0)[1]
                 rc == Step(s.cf, hh, w, 0)
                 sqServed == IF s.Gq + w <= K THEN w ELSE 0
                 fl == s.flags \cup (IF r[1] - pOwn0 > sf THEN {"RecyclerNeverGains"} ELSE {})
                               \cup (IF pExcl > 0 THEN {"PayRequiresInclusion"} ELSE {})
                               \cup (IF r[1] < Min(hh + sf, Kfb0) THEN {"BaseGuaranteed"} ELSE {})
                               \cup (IF sf = 0 /\ r[1] < rc[1] THEN {"OthersNeverLose"} ELSE {})
                               \cup (IF r[2] < sqServed THEN {"WithdrawalsAsInStatusQuo"} ELSE {})
                 st == Roll(r[3], s.j)
             IN s' = [j |-> s.j + 1, D |-> st[1], G |-> st[2],
                      Gq |-> IF (s.j + 1) % Wn = 0 THEN 0 ELSE s.Gq + sqServed,
                      kfb |-> st[3], X |-> st[4], cf |-> Roll(rc[3], s.j), flags |-> fl]

Spec == Init /\ [][Next]_s

RecyclerNeverGains == "RecyclerNeverGains" \notin s.flags
PayRequiresInclusion == "PayRequiresInclusion" \notin s.flags
BaseGuaranteed == "BaseGuaranteed" \notin s.flags
OthersNeverLose == "OthersNeverLose" \notin s.flags
WithdrawalsAsInStatusQuo == "WithdrawalsAsInStatusQuo" \notin s.flags
=============================================================================
