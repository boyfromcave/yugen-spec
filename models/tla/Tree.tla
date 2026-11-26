------------------------------- MODULE Tree -------------------------------
(* The bundle tree's proof count (spec 0.3.2 §15.2, §15.3, SPEC-109). Every tree the      *)
(* shape limits allow is an initial state; there are no transitions. Second encoding of   *)
(* models/tree.py, state for state. Rule032 = FALSE is 0.3.1 (no bound on the root's      *)
(* proof count); TRUE adds MAX_TREE_PROOFS (MaxP).                                        *)
EXTENDS Integers, Sequences, FiniteSets, TLC

CONSTANTS Rule032, LMax, AMax, DMax, TMax, MaxP, Cert, S, Range

VARIABLES t
vars == <<t>>

Max(a, b) == IF a > b THEN a ELSE b
RECURSIVE Depth(_), Proofs(_), Leaves(_), Nodes(_), MinSb(_), MaxCount(_)
SumF(cs, Fn(_)) == LET RECURSIVE Go(_) Go(i) == IF i > Len(cs) THEN 0 ELSE Fn(cs[i]) + Go(i + 1) IN Go(1)
MaxF(cs, Fn(_)) == LET RECURSIVE Go(_) Go(i) == IF i > Len(cs) THEN 0 ELSE Max(Fn(cs[i]), Go(i + 1)) IN Go(1)
MinF(cs, Fn(_)) == LET RECURSIVE Go(_) Go(i) == IF i = Len(cs) THEN Fn(cs[i])
                                                ELSE LET a == Fn(cs[i]) b == Go(i + 1) IN IF a < b THEN a ELSE b
                   IN Go(1)
Depth(x) == IF x[1] = "s" THEN 0 ELSE 1 + MaxF(x[2], Depth)
Proofs(x) == IF x[1] = "s" THEN 1 + x[2] ELSE 1 + SumF(x[2], Proofs)
Leaves(x) == IF x[1] = "s" THEN x[2] ELSE SumF(x[2], Leaves)
Nodes(x) == IF x[1] = "s" THEN 1 ELSE 1 + SumF(x[2], Nodes)
MinSb(x) == IF x[1] = "s" THEN x[2] ELSE MinF(x[2], MinSb)
MaxCount(x) == IF x[1] = "s" THEN Proofs(x) ELSE Max(Proofs(x), MaxF(x[2], MaxCount))

RECURSIVE UpTo(_)
\* every tree of depth at most d
UpTo(d) == IF d = 0 THEN {<<"s", n>> : n \in 1..LMax}
           ELSE LET below == UpTo(d - 1)
                IN below \cup {<<"m", cs>> : cs \in UNION {[1..k -> below] : k \in 1..AMax}}
Trees == UpTo(DMax)

Accepts(x) == Leaves(x) <= TMax /\ (~Rule032 \/ Proofs(x) <= MaxP)

Init == t \in Trees
Next == FALSE
Spec == Init /\ [][Next]_vars

ProofCountIsLeavesPlusNodes == Proofs(t) = Leaves(t) + Nodes(t)
CertifiedRowsCoverEveryAcceptedTree == ~Accepts(t) \/ Proofs(t) <= Cert
BoundAdmitsSubBundlesOfS == ~(Leaves(t) <= TMax /\ MinSb(t) >= S) \/ Accepts(t)
EveryTreeWithinTransfersAccepted == Leaves(t) > TMax \/ Accepts(t)
ChildCountBelowRange == MaxCount(t) < Range
=============================================================================
