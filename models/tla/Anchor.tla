----------------------------- MODULE Anchor -----------------------------
(* yugen-spec 0.4 §7.2, §7.3, §8.1, §8.4 (SPEC-135, SPEC-154): fresh statements and          *)
(* reorganisations. Second encoding of models/anchor.py class Reorg, state for state.        *)
(* chain[y + 1] is the block at height y: <<hash variant, set of transfer ids>>; a block's    *)
(* hash is the chain prefix up to it; the root at y is the number of transfers applied up to y *)
(* (a quiet stretch keeps it). Transfer 0 is the replayer's, anchored below activation (E_20); *)
(* transfers 1..n are the honest wallet's versions <<h_a, anchor hash, anchor root>>, one note. *)
(* Rule "0.4": block hash and h_a >= ACT checked; "0.3.4": root only. Wallet "0.4": dropped   *)
(* read from the mempool; "0.4.1" (SPEC-159): dropped by the anchor block hash or expiry, wait  *)
(* below the anchor height, make again when every version is dropped; Resubmit: the wallet     *)
(* submits again a waiting version that is valid and not in the mempool (finding A-3's fix).  *)
EXTENDS Integers, Sequences, FiniteSets, TLC

CONSTANTS H, Wa, AMD, ACT, D, RMAX, VMAX, Rule, MempoolRule, Remake, Replay, Wallet, Resubmit

VARIABLES chain, maxh, reorgs, mempool, versions, seen
vars == <<chain, maxh, reorgs, mempool, versions, seen>>

Max(a, b) == IF a > b THEN a ELSE b
Tip == Len(chain) - 1
BHash(c, y) == SubSeq(c, 1, y + 1)
RECURSIVE RootR(_, _)
RootR(c, j) == IF j = 0 THEN 0 ELSE Cardinality(c[j][2]) + RootR(c, j - 1)
Root(c, y) == RootR(c, y + 1)
Tx(i) == IF i = 0 THEN <<0, <<>>, 0>> ELSE versions[i]
SpentIn(c) == \E y \in 1..Len(c) : c[y][2] \ {0} # {}
Valid(c, i, y, spent) ==
    LET t == Tx(i) IN
    /\ (i = 0 \/ ~spent)
    /\ 1 <= y - t[1] /\ y - t[1] <= Wa /\ t[1] <= Len(c) - 1
    /\ IF Rule = "0.4" THEN t[1] >= ACT /\ BHash(c, t[1]) = t[2] /\ Root(c, t[1]) = t[3]
       ELSE Root(c, t[1]) = t[3]
Evict(c, mp) == {i \in mp : Valid(c, i, Len(c), SpentIn(c))}

Init == chain = << <<0, {}>> >> /\ maxh = 0 /\ reorgs = 0 /\ mempool = {} /\ versions = <<>>
        /\ seen = IF Replay THEN {0} ELSE {}

Mine == /\ Tip < H
        /\ LET spent == SpentIn(chain)
               cand == {i \in mempool : Valid(chain, i, Tip + 1, spent)}
           IN \E v \in {0, 1} : \E sub \in SUBSET cand :
                /\ Cardinality(sub \ {0}) <= 1
                /\ LET c == Append(chain, <<v, sub>>)
                       mp == mempool \ sub
                   IN /\ chain' = c
                      /\ maxh' = Max(maxh, Tip + 1)
                      /\ mempool' = IF MempoolRule THEN Evict(c, mp) ELSE mp
                      /\ seen' = IF Replay THEN seen \cup sub ELSE seen
                      /\ UNCHANGED <<reorgs, versions>>

Disconnect == /\ Tip >= 1 /\ Tip - 1 >= maxh - D /\ reorgs < RMAX
              /\ LET c == SubSeq(chain, 1, Len(chain) - 1)
                     mp == mempool \cup chain[Len(chain)][2]
                     mp1 == {i \in mp : Tx(i)[1] < Tip}
                 IN /\ chain' = c /\ reorgs' = reorgs + 1
                    /\ mempool' = IF MempoolRule THEN Evict(c, mp1) ELSE mp
                    /\ UNCHANGED <<maxh, versions, seen>>

Dropped(v) == Tip >= v[1] /\ (BHash(chain, v[1]) # v[2] \/ Tip + 1 > v[1] + Wa)
AllDropped == \A j \in 1..Len(versions) : Dropped(versions[j])
Resubmittable == {j \in 1..Len(versions) : j \notin mempool /\ ~Dropped(versions[j])
                                           /\ Valid(chain, j, Tip + 1, FALSE)}

WalletMake == LET ha == Tip - AMD
              live == IF Wallet = "0.4" THEN SpentIn(chain) \/ \E i \in mempool : i # 0
                      ELSE SpentIn(chain) \/ ~AllDropped
              i == Len(versions) + 1
          IN /\ ~live /\ ha >= ACT /\ Len(versions) < VMAX /\ (Remake \/ versions = <<>>)
             /\ versions' = Append(versions, <<ha, BHash(chain, ha), Root(chain, ha)>>)
             /\ mempool' = mempool \cup {i}
             /\ seen' = IF Replay THEN seen \cup {i} ELSE seen
             /\ UNCHANGED <<chain, maxh, reorgs>>

WalletResubmit == /\ Wallet = "0.4.1" /\ Resubmit /\ ~SpentIn(chain)
                  /\ \E j \in Resubmittable : mempool' = mempool \cup {j}
                  /\ UNCHANGED <<chain, maxh, reorgs, versions, seen>>

Replayer == /\ Replay
            /\ \E i \in seen \ mempool :
                 /\ (~MempoolRule \/ Valid(chain, i, Tip + 1, SpentIn(chain)))
                 /\ mempool' = mempool \cup {i}
                 /\ UNCHANGED <<chain, maxh, reorgs, versions, seen>>

Spec == Init /\ [][Mine \/ Disconnect \/ WalletMake \/ WalletResubmit \/ Replayer]_vars

OnChain == {<<y, i>> : y \in 1..Len(chain), i \in {}} \cup UNION {{<<y, i>> : i \in chain[y][2]} : y \in 1..Len(chain)}
AcceptedOnlyWithAnchorBlock == \A p \in OnChain : p[2] = 0 \/ BHash(chain, Tx(p[2])[1]) = Tx(p[2])[2]
NoAnchorBelowActivation == \A p \in OnChain : Tx(p[2])[1] >= ACT
NoDoubleSpend == Cardinality({p \in OnChain : p[2] # 0}) <= 1
MempoolValid == \A i \in mempool : Valid(chain, i, Tip + 1, SpentIn(chain))
PaymentRecoverable ==
    \/ SpentIn(chain)
    \/ \E i \in mempool : i # 0 /\ Valid(chain, i, Tip + 1, FALSE)
    \/ (~(\E i \in mempool : i # 0) /\ (Remake \/ versions = <<>>))
WalletCanAct ==
    \/ SpentIn(chain)
    \/ \E i \in mempool : i # 0 /\ Valid(chain, i, Tip + 1, FALSE)
    \/ \E j \in 1..Len(versions) : Tip < versions[j][1]
    \/ (AllDropped /\ (Remake \/ versions = <<>>))
    \/ (Resubmit /\ Resubmittable # {})
=============================================================================
