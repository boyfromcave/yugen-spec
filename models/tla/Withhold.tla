----------------------------- MODULE Withhold -----------------------------
(* The forging miner's window (yugen-spec 0.4 §7.3, SPEC-155), measured in honest blocks.  *)
(* Second encoding of models/anchor.py class Withhold, state for state. pub: the public chain *)
(* above h_a - 1 (pub[1] is height h_a), owners "A", "H", "F" (the forgery's block); fork: the *)
(* private branch forks after pub[1..fork] (-1: none); priv: the private blocks.              *)
EXTENDS Integers, Sequences

CONSTANTS Wa, R, NMAX, BoundHn

VARIABLES pub, fork, priv, n, hn, at
vars == <<pub, fork, priv, n, hn, at>>

Anchored(b) == Len(b) > 0 /\ b[1] = "A"
HasF(b) == \E j \in 1..Len(b) : b[j] = "F"
Won == at # <<>> /\ HasF(pub)

Init == pub = <<>> /\ fork = 0 /\ priv = <<"A">> /\ n = 0 /\ hn = 0 /\ at = <<>>

Live == n < NMAX /\ ~Won

Honest == /\ Live
          /\ LET p == Append(pub, "H")
                 dead == fork >= 0 /\ Len(p) - fork > R
                 f2 == IF dead THEN -1 ELSE fork
                 v2 == IF dead THEN <<>> ELSE priv
             IN /\ Anchored(p) \/ (f2 = 0 /\ v2 # <<>>)
                /\ pub' = p /\ fork' = f2 /\ priv' = v2 /\ n' = n + 1 /\ hn' = hn + 1
                /\ UNCHANGED at

Attacker == /\ Live
            /\ \E forge \in (IF at = <<>> THEN {FALSE, TRUE} ELSE {FALSE}) :
                 LET blk == IF forge THEN "F" ELSE "A"
                     at2 == IF forge THEN <<n + 1, hn>> ELSE at
                 IN IF fork >= 0
                    THEN LET br == SubSeq(pub, 1, fork) \o priv IN
                         /\ (~forge \/ (Anchored(br) /\ 1 <= Len(br) /\ Len(br) <= Wa))
                         /\ priv' = Append(priv, blk) /\ n' = n + 1 /\ at' = at2
                         /\ UNCHANGED <<pub, fork, hn>>
                    ELSE /\ (~forge \/ (Anchored(pub) /\ 1 <= Len(pub) /\ Len(pub) <= Wa))
                         /\ pub' = Append(pub, blk) /\ n' = n + 1 /\ at' = at2
                         /\ UNCHANGED <<fork, priv, hn>>

Release == /\ Live /\ fork >= 0 /\ fork + Len(priv) > Len(pub) /\ Len(pub) - fork <= R
           /\ pub' = SubSeq(pub, 1, fork) \o priv /\ fork' = -1 /\ priv' = <<>>
           /\ UNCHANGED <<n, hn, at>>

Rewithhold == /\ Live /\ fork < 0 /\ Anchored(pub)
              /\ fork' = Len(pub) /\ priv' = <<>> /\ UNCHANGED <<pub, n, hn, at>>

Spec == Init /\ [][Honest \/ Attacker \/ Release \/ Rewithhold]_vars

ForgerWindowHonestBlocks == ~Won \/ at[2] <= BoundHn
=============================================================================
