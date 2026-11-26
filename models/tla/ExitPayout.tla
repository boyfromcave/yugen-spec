---------------------------- MODULE ExitPayout ----------------------------
(* The frozen-mode distribution, second encoding of models/exit.py ExitFrozen.        *)
(* Rule "fixed" (E-6): buckets by creation height, all post-cut-off notes one junior   *)
(* bucket, no roll-back, voided withdrawals claim in their creation bucket, claims      *)
(* capped at face value, late claims paid from what remains. Rule "review": R-4 + R-13  *)
(* as proposed (roll-back to the cut-off state, voided withdrawals also claim).         *)
EXTENDS Integers, FiniteSets, TLC

CONSTANTS Rule, Z, Fs, Bc

VARIABLES phase, h, notes, B, outA, outAdv, voided, aUsed, forgeH, stolen, cut, late
vars == <<phase, h, notes, B, outA, outAdv, voided, aUsed, forgeH, stolen, cut, late>>

Holders == {"Alice", "Bob"}
Init == /\ phase = "build" /\ h = 0
        /\ notes = [n \in {"a0", "b0"} |-> IF n = "a0" THEN [o |-> "Alice", v |-> 2, c |-> 0, sp |-> -1]
                                                        ELSE [o |-> "Bob", v |-> 2, c |-> 0, sp |-> -1]]
        /\ B = 4 /\ outA = 0 /\ outAdv = 0 /\ voided = {} /\ aUsed = FALSE
        /\ forgeH = -1 /\ stolen = FALSE /\ cut = 0 /\ late = {}

Set(ns, id, r) == [x \in DOMAIN ns \cup {id} |-> IF x = id THEN r ELSE ns[x]]
SpendA0(t) == [notes EXCEPT !["a0"].sp = t]

Unch == UNCHANGED <<cut, late, phase>>
Event(t) ==
  \/ /\ ~aUsed /\ aUsed' = TRUE /\ UNCHANGED <<B, outAdv, forgeH, stolen>>
     /\ \/ /\ notes' = Set(SpendA0(t), "a1", [o |-> "Alice", v |-> 2, c |-> t, sp |-> -1]) /\ UNCHANGED <<outA, voided>>
        \/ /\ notes' = Set(SpendA0(t), "a1", [o |-> "Bob", v |-> 2, c |-> t, sp |-> -1]) /\ UNCHANGED <<outA, voided>>
        \/ /\ notes' = SpendA0(t) /\ voided' = {[o |-> "Alice", v |-> 2, c |-> t]} /\ UNCHANGED outA
  \/ /\ ~aUsed /\ aUsed' = TRUE /\ notes' = SpendA0(t) /\ outA' = 2 /\ B' = B - 2
     /\ UNCHANGED <<outAdv, voided, forgeH, stolen>>
  \/ /\ forgeH < 0 /\ \E F \in Fs : notes' = Set(notes, "f", [o |-> "Adv", v |-> F, c |-> t, sp |-> -1])
     /\ forgeH' = t /\ UNCHANGED <<B, outA, outAdv, voided, aUsed, stolen>>
  \/ /\ forgeH >= 0 /\ ~stolen /\ stolen' = TRUE
     /\ notes' = [notes EXCEPT !["f"].v = @ - 1] /\ outAdv' = 1 /\ B' = B - 1
     /\ UNCHANGED <<outA, voided, aUsed, forgeH>>
  \/ UNCHANGED <<notes, B, outA, outAdv, voided, aUsed, forgeH, stolen>>

Build == /\ phase = "build" /\ h < Z - 1 /\ h' = h + 1 /\ Event(h + 1) /\ Unch
Freeze == /\ phase = "build" /\ h = Z - 1 /\ phase' = "settled"
          /\ cut' \in 1..Z /\ late' \in {{}, {"Alice"}, {"Bob"}}
          /\ UNCHANGED <<h, notes, B, outA, outAdv, voided, aUsed, forgeH, stolen>>
Next == Build \/ Freeze
Spec == Init /\ [][Next]_vars

\* ---- settlement -------------------------------------------------------------------------
Claims ==
  IF Rule = "review"
  THEN {[id |-> n, o |-> notes[n].o, v |-> notes[n].v, b |-> notes[n].c, lt |-> notes[n].o \in late]
          : n \in {x \in DOMAIN notes : notes[x].c <= cut - 1 /\ (notes[x].sp = -1 \/ notes[x].sp >= cut)}}
       \cup {[id |-> "w", o |-> w.o, v |-> w.v, b |-> w.c, lt |-> w.o \in late] : w \in voided}
  ELSE {[id |-> n, o |-> notes[n].o, v |-> notes[n].v, b |-> IF notes[n].c < cut THEN notes[n].c ELSE cut,
         lt |-> notes[n].o \in late] : n \in {x \in DOMAIN notes : notes[x].sp = -1}}
       \cup {[id |-> "w", o |-> w.o, v |-> w.v, b |-> IF w.c < cut THEN w.c ELSE cut, lt |-> w.o \in late]
              : w \in voided}

RECURSIVE SumV(_)
SumV(S) == IF S = {} THEN 0 ELSE LET x == CHOOSE x \in S : TRUE IN x.v + SumV(S \ {x})

\* pay one round of claims, buckets oldest first; returns [pay |-> function id -> amount, bal]
RECURSIVE PayBuckets(_, _, _)
PayBuckets(cs, bal, pay) ==
  IF cs = {} THEN [pay |-> pay, bal |-> bal]
  ELSE LET b == CHOOSE b \in {c.b : c \in cs} : \A c \in cs : b <= c.b
           g == {c \in cs : c.b = b}
           V == SumV(g)
           full == V <= bal
           amt(c) == IF full THEN c.v ELSE (c.v * bal) \div V
           paid == SumV({[id |-> c.id, v |-> amt(c)] : c \in g})
           pay2 == [x \in DOMAIN pay \cup {c.id : c \in g} |->
                      (IF x \in DOMAIN pay THEN pay[x] ELSE 0)
                      + (IF \E c \in g : c.id = x THEN amt(CHOOSE c \in g : c.id = x) ELSE 0)]
       IN PayBuckets(cs \ g, bal - paid, pay2)

Window == {c \in Claims : ~c.lt}
Late == {c \in Claims : c.lt}
R1 == PayBuckets(Window, B, <<>>)
R2 == IF Rule = "fixed" THEN PayBuckets(Late, R1.bal, R1.pay) ELSE R1
PaidTo(o) == LET ids == {c.id : c \in {x \in Claims : x.o = o}} IN
             SumV({[id |-> i, v |-> IF i \in DOMAIN R2.pay THEN R2.pay[i] ELSE 0] : i \in ids})
BountyRaw == LET over == SumV(Claims) - B IN IF Bc - (IF over > 0 THEN over ELSE 0) > 0 THEN Bc - (IF over > 0 THEN over ELSE 0) ELSE 0
TotalPaid == PaidTo("Alice") + PaidTo("Bob") + PaidTo("Adv")
Bounty == IF BountyRaw < B - TotalPaid THEN BountyRaw ELSE IF B - TotalPaid > 0 THEN B - TotalPaid ELSE 0

Held(o) == SumV({[id |-> n, v |-> notes[n].v] : n \in {x \in DOMAIN notes : notes[x].o = o /\ notes[x].sp = -1}})
           + SumV({w \in voided : w.o = o})
Ever(o) == IF o = "Alice" THEN 2 ELSE 2 + (IF "a1" \in DOMAIN notes /\ notes["a1"].o = "Bob" THEN 2 ELSE 0)
Out(o) == IF o = "Alice" THEN outA ELSE 0

ProRataNeverExceedsBalance == phase = "settled" => TotalPaid + Bounty <= B
NoHolderPaidMoreThanItHeld == phase = "settled" => \A o \in Holders : PaidTo(o) <= Held(o)
NoValueUnitPaidTwice == phase = "settled" => \A o \in Holders : PaidTo(o) + Out(o) <= Ever(o)
SolventPoolPaysEveryHonestClaimInFull ==
  phase = "settled" =>
    ((forgeH < 0 /\ Held("Alice") + Held("Bob") <= B) => \A o \in Holders : PaidTo(o) >= Held(o))
=============================================================================
