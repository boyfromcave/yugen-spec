----------------------------- MODULE ExitSpec -----------------------------
(* The hash-only exit as yugen-spec version 0 defines it (§13.1, rules X2-X8, SPEC-28   *)
(* to SPEC-30), with the fixes of findings X-1 to X-3 and E-3 selectable by constants.  *)
(* Second encoding of models/exit.py ExitSpec, transition for transition: the same      *)
(* eager wallet, the same adversary moves and the same block orderings, so the two      *)
(* checkers must agree on the verdict and on the number of distinct states.             *)
(* Everything is an integer so that TLC can order transactions as Python sorts tuples. *)
EXTENDS Integers, Sequences, FiniteSets, TLC

CONSTANTS R, Wmax, D, Hadv, Hmax, KeyXcOnly, HoldGlobal, HoldByRegistry, Lead, SenderKnowsN2, Censor,
          Reorg, Twin, Junk, AdvRefresh

\* encodings (orders follow Python's string order)
N1 == 1  N2 == 2  JNK == 0                \* notes
PA == 1  PA2 == 2  PE == 3                 \* payouts A, A2, E
TBAD == 1  TJUNK == 2  TT == 3             \* tags
ADV == 1  ALICE == 2                       \* who
KC == 1  KF == 2  KR == 3  KR2 == 4  KC2 == 5
NoLead == 999   \* no lead restriction (the specification as written)

VARIABLES chain, alice, reorged, cens, junk
vars == <<chain, alice, reorged, cens, junk>>

Range(s) == {s[i] : i \in 1..Len(s)}
Tx(k, x, p, t, w) == <<k, x, p, t, w>>
Norm(tx) == CASE tx[1] = KR2 -> Tx(KR, tx[2], tx[3], 0, 0)
              [] tx[1] = KC2 -> Tx(KC, tx[2], tx[3], tx[4], tx[5])
              [] OTHER -> tx

RECURSIVE LexLt(_, _, _)
LexLt(a, b, i) == IF i > Len(a) THEN FALSE
                  ELSE IF a[i] < b[i] THEN TRUE ELSE IF a[i] > b[i] THEN FALSE ELSE LexLt(a, b, i + 1)
Lt(a, b) == LexLt(a, b, 1)
PosLt(a, b) == a[1] < b[1] \/ (a[1] = b[1] /\ a[2] < b[2])

RECURSIVE SortSet(_)
SortSet(S) == IF S = {} THEN <<>>
              ELSE LET m == CHOOSE m \in S : \A o \in S : o = m \/ Lt(m, o)
                   IN <<m>> \o SortSet(S \ {m})

Key(x, p, t) == IF KeyXcOnly THEN <<x, p>> ELSE <<x, p, t>>
XcOf(k) == <<k[1], k[2]>>

\* ---- node state ---------------------------------------------------------------------------
Empty == [pend |-> <<>>, reg |-> <<>>, claims |-> <<>>, nfs |-> {}, paid |-> {},
          theft |-> FALSE, double |-> FALSE, blocked |-> FALSE, hbo |-> FALSE, pre |-> FALSE]

Drop(f, S) == [k \in DOMAIN f \ S |-> f[k]]
Put(f, k, v) == [j \in DOMAIN f \cup {k} |-> IF j = k THEN v ELSE f[j]]

Expire(st, g) == [st EXCEPT !.pend = Drop(st.pend, {k \in DOMAIN st.pend : st.pend[k].exp < g})]

Release(st) ==
  LET P == st.pend
      lim(c) == IF HoldByRegistry /\ st.reg # <<>> /\ PosLt(st.reg[2], c.pos) THEN st.reg[2] ELSE c.pos   \* X-4 fix
      blockers(c) == {k \in DOMAIN P : PosLt(P[k].pos, lim(c)) /\ (HoldGlobal \/ P[k].tag = TT)}
      rel == {x \in DOMAIN st.claims : st.claims[x].st = "held" /\ blockers(st.claims[x]) = {}}
      hbo == \E x \in DOMAIN st.claims :
               LET c == st.claims[x] IN
               c.st = "held" /\ blockers(c) # {} /\ c.pay \in {PA, PA2}
               /\ \A k \in blockers(c) : P[k].tag # TT
  IN [st EXCEPT !.claims = [x \in DOMAIN st.claims |->
                              IF x \in rel THEN [st.claims[x] EXCEPT !.st = "released"] ELSE st.claims[x]],
                !.paid = @ \cup {<<x, st.claims[x].pay>> : x \in rel},
                !.double = @ \/ \E x \in rel : \E q \in st.paid : q[1] = x,
                !.hbo = @ \/ hbo]

\* Apply returns [ok, st]
Apply(st, tx, g, i) ==
  LET k == tx[1]  x == tx[2]  p == tx[3]  t == tx[4]  w == tx[5]
      P == st.pend
  IN
  CASE k = KC ->
        LET key == Key(x, p, t) IN
        IF key \in DOMAIN P
        THEN [ok |-> FALSE, st |-> [st EXCEPT !.blocked = @ \/ (w = ALICE /\ P[key].tag # TT)]]
        ELSE [ok |-> TRUE, st |-> [st EXCEPT !.pend = Put(P, key, [pos |-> <<g, i>>, tag |-> t,
                                         exp |-> g + Wmax, ref |-> FALSE, who |-> w])]]
    [] k = KF ->
        LET ks == {kk \in DOMAIN P : XcOf(kk) = <<x, p>>
                     /\ ~P[kk].ref /\ P[kk].pos[1] < g /\ g <= P[kk].exp
                     /\ (Lead = NoLead \/ g >= P[kk].exp - Lead)}
            lim == IF Lead = NoLead THEN 1 ELSE Lead
            pre == \E kk \in ks : w = ADV /\ P[kk].who = ALICE /\ P[kk].exp - g > lim
        IN IF ks = {} THEN [ok |-> FALSE, st |-> st]
           ELSE [ok |-> TRUE, st |-> [st EXCEPT !.pend = [kk \in DOMAIN P |->
                                         IF kk \in ks THEN [P[kk] EXCEPT !.exp = g + Wmax, !.ref = TRUE]
                                         ELSE P[kk]],
                                       !.pre = @ \/ pre]]
    [] k = KR ->
        LET key == Key(x, p, TT)
            v == P[key]
            reg == st.reg
            c == IF x \in DOMAIN st.claims THEN st.claims[x] ELSE [st |-> "none"]
            okX2 == key \in DOMAIN P /\ P[key].tag = TT
            okX3 == okX2 /\ v.pos[1] + R <= g /\ g <= v.exp
            okX6 == reg = <<>> \/ reg[1] = p \/ PosLt(v.pos, reg[2])
            okX7 == CASE c.st = "none" -> x \notin st.nfs
                      [] c.st = "held" -> PosLt(v.pos, c.pos)
                      [] c.st = "released" -> FALSE
                      [] OTHER -> TRUE
        IN IF ~(okX2 /\ okX3 /\ okX6 /\ okX7) THEN [ok |-> FALSE, st |-> st]
           ELSE LET replace == reg # <<>> /\ reg[1] # p
                    cl1 == IF replace
                           THEN [y \in DOMAIN st.claims |->
                                   IF st.claims[y].st = "held" /\ st.claims[y].pay # p
                                   THEN [st.claims[y] EXCEPT !.st = "voided"] ELSE st.claims[y]]
                           ELSE st.claims
                IN [ok |-> TRUE,
                    st |-> [st EXCEPT !.pend = Drop(P, {key}),
                                      !.reg = IF reg = <<>> \/ replace THEN <<p, v.pos>> ELSE reg,
                                      !.nfs = @ \cup {x},
                                      !.claims = Put(cl1, x, [st |-> "held", pos |-> v.pos, pay |-> p])]]
    [] OTHER -> [ok |-> FALSE, st |-> st]

RECURSIVE ApplyBlock(_, _, _, _)
ApplyBlock(st, b, g, i) == IF i > Len(b) THEN st ELSE ApplyBlock(Apply(st, b[i], g, i - 1).st, b, g, i + 1)

RECURSIVE ReplayFrom(_, _, _)
ReplayFrom(st, c, g) ==
  IF g >= Len(c) THEN st
  ELSE LET s1 == Expire(st, g)
           s2 == ApplyBlock(s1, c[g + 1], g, 1)
           s3 == Release(Expire(s2, g + 1))
       IN ReplayFrom(s3, c, g + 1)
Replay(c) == ReplayFrom(Empty, c, 0)

\* the transactions of a candidate block that are included (valid in sequence), as Python's valid_seq
RECURSIVE VS(_, _, _, _)
VS(st, txs, g, acc) ==
  IF txs = <<>> THEN acc
  ELSE LET tx == Head(txs)
           r == Apply(st, tx, g, Len(acc))
           keep == r.ok \/ (tx[1] = KC /\ tx[5] = ALICE)
       IN VS(IF r.ok THEN r.st ELSE st, Tail(txs), g, IF keep THEN Append(acc, tx) ELSE acc)
ValidSeq(c, txs) == VS(Expire(Replay(c), Len(c)), txs, Len(c), <<>>)

OnChainSet(c) == UNION {{c[i][j] : j \in 1..Len(c[i])} : i \in 1..Len(c)}

\* ---- the wallet ----------------------------------------------------------------------------
Pend(st, x, p) == LET k == Key(x, p, TT) IN IF k \in DOMAIN st.pend THEN st.pend[k] ELSE [none |-> TRUE]
IsT(v) == "tag" \in DOMAIN v /\ v.tag = TT
Order == <<<<N1, PA>>, <<N1, PA2>>, <<N2, PA>>, <<N2, PA2>>>>

CommitCands(st, al, on) ==
  {i \in 1..4 :
     LET x == Order[i][1]  p == Order[i][2]
         first == Tx(KC, x, PA, TT, ALICE)
         tw == Pend(st, x, PA)
     IN /\ Tx(KC, x, p, TT, ALICE) \notin al
        /\ (p = PA2 => ~(first \notin on \/ IsT(tw) \/ st.reg # <<>>))}
CommitMove(st, al, on) ==
  LET cs == CommitCands(st, al, on) IN
  IF cs = {} THEN {}
  ELSE LET i == CHOOSE i \in cs : \A j \in cs : i <= j IN {Tx(KC, Order[i][1], Order[i][2], TT, ALICE)}

RevealMoves(st, al, on, g) ==
  UNION {UNION {
     LET v == Pend(st, x, p)
         r == Tx(KR, x, p, 0, 0)
         f == Tx(KF, x, p, 0, ALICE)
         skipX == x \in DOMAIN st.claims /\ st.claims[x].st # "voided"
         due == IsT(v) /\ g >= v.pos[1] + R
     IN IF skipX \/ ~IsT(v) THEN {}
        ELSE IF due /\ r \in on THEN {}
        ELSE (IF due /\ r \notin al THEN {r} ELSE {})
             \cup (IF ~v.ref /\ g >= v.exp - 1 /\ f \notin al THEN {f} ELSE {})
     : p \in {PA, PA2}} : x \in {N1, N2}}

VoidMoves(st, al) ==
  UNION {UNION {
     LET v == Pend(st, x, p)
         rr == Tx(KR2, x, p, 0, 0)
         cc == Tx(KC2, x, p, TT, ALICE)
         regp == IF st.reg = <<>> THEN PA ELSE st.reg[1]
     IN (IF IsT(v) /\ rr \notin al THEN {rr} ELSE {})
        \cup (IF ~("tag" \in DOMAIN v) /\ cc \notin al /\ p = regp THEN {cc} ELSE {})
     : p \in {PA, PA2}} : x \in {x2 \in DOMAIN st.claims : st.claims[x2].st = "voided" /\ x2 \in {N1, N2}}}

Moves(st, al, on, g) ==
  LET cm == CommitMove(st, al, on) IN
  IF cm # {} THEN cm ELSE RevealMoves(st, al, on, g) \cup VoidMoves(st, al)

RECURSIVE Close(_, _, _, _, _)
Close(st, al, on, g, n) == LET m == Moves(st, al, on, g) IN
                           IF m = {} \/ n = 0 THEN al ELSE Close(st, al \cup m, on, g, n - 1)

\* ---- the adversary -------------------------------------------------------------------------
Knows(al) == [rk |-> \E tx \in al : tx[1] = KR,
              op1 |-> \E tx \in al : tx[1] = KR /\ tx[2] = N1,
              op2 |-> SenderKnowsN2 \/ \E tx \in al : tx[1] = KR /\ tx[2] = N2]
AdvMenu(st, al, mem, jk) ==
  LET kn == Knows(al) IN
  (IF kn.rk THEN {Tx(KC, x, PE, TT, ADV) : x \in {N1, N2}} ELSE {})
  \cup (IF kn.rk /\ kn.op1 THEN {Tx(KR, N1, PE, 0, 0)} ELSE {})
  \cup (IF kn.rk /\ kn.op2 THEN {Tx(KR, N2, PE, 0, 0)} ELSE {})
  \cup (IF Twin THEN {Tx(KC, tx[2], tx[3], TBAD, ADV) : tx \in {t2 \in Range(mem) : t2[1] = KC /\ t2[5] = ALICE}} ELSE {})
  \cup (IF jk < Junk THEN {Tx(KC, JNK, jk, TJUNK, ADV)} ELSE {})
  \cup (IF AdvRefresh THEN {Tx(KF, kk[1], kk[2], 0, ADV) : kk \in {k2 \in DOMAIN st.pend :
                                st.pend[k2].who = ALICE /\ ~st.pend[k2].ref}} ELSE {})

\* ---- the specification ---------------------------------------------------------------------
Init == chain = <<>> /\ alice = {} /\ reorged = FALSE /\ cens = 0 /\ junk = 0

Step ==
  LET st == Replay(chain)
      g == Len(chain)
      on == OnChainSet(chain)
      al == Close(st, alice, on, g, 6)
      mem == SortSet({Norm(t) : t \in al} \ on)
  IN
  \/ /\ g < Hmax
     /\ chain' = Append(chain, ValidSeq(chain, mem))
     /\ alice' = al /\ UNCHANGED <<reorged, cens, junk>>
  \/ /\ g < Hmax /\ g < Hadv
     /\ \E own \in {<<>>} \cup {<<o>> : o \in AdvMenu(st, al, mem, junk) \ on},
           inc \in BOOLEAN, first \in BOOLEAN :
          /\ (~inc => (mem # <<>> /\ cens < Censor))
          /\ (~first => (own # <<>> /\ inc))
          /\ LET txs == (IF own # <<>> /\ first THEN own ELSE <<>>) \o (IF inc THEN mem ELSE <<>>)
                        \o (IF own # <<>> /\ ~first THEN own ELSE <<>>)
                 b == ValidSeq(chain, txs)
             IN /\ (own # <<>> => own[1] \in Range(b))
                /\ chain' = Append(chain, b)
                /\ alice' = al
                /\ cens' = cens + (IF inc THEN 0 ELSE 1)
                /\ junk' = junk + (IF own # <<>> /\ own[1][4] = TJUNK THEN 1 ELSE 0)
                /\ UNCHANGED reorged
  \/ /\ Reorg /\ ~reorged /\ g < Hadv      \* the adversary acts only in its first Hadv blocks
     /\ \E d \in 1..D : d <= g /\ chain' = SubSeq(chain, 1, g - d)
     /\ alice' = al /\ reorged' = TRUE /\ UNCHANGED <<cens, junk>>

Next == Step
Spec == Init /\ [][Next]_vars

\* ---- properties (on the replayed chain) --------------------------------------------------------
St == Replay(chain)
FormerPayerCannotTakePayout == ~\E q \in St.paid : q[2] = PE
NoNotePaidTwice == ~St.double
HonestCommitIsRecorded == ~St.blocked
HonestClaimNotHeldByOthersCommits == ~St.hbo
HonestRefreshNotPreempted == ~St.pre
=============================================================================
