---------------------------- MODULE Turnstile ----------------------------
(* The Yugen pool turnstile at block connect and disconnect, with forgery and reorgs.  *)
(* Second, independent encoding of models/turnstile.py, written for TLC. The fixed     *)
(* rules are T-1 (two nullifiers of a transfer differ), T-2 (disconnect replays the     *)
(* undo record of the applied set) and T-3 (host entries disjoint and ascending).       *)
(* Constants switch each rule back to the plan as written, to cross-check findings.     *)
EXTENDS Integers, Sequences, FiniteSets, TLC

CONSTANTS Issued, Horizon, ReorgDepth, DepValues, ForgeValues, Fee,
          AllowDup,        \* T-1: TRUE = plan (a transfer may spend one note twice)
          UndoByRecord,    \* T-2: FALSE = plan (unset every nullifier of the block's txs)
          HostsOn, HostDisjoint, ShareCap, ShareDen, MaxHostEntries,
          Kinds            \* subset of {"dep","wd","xf","xf1","forge","bundle"}

VARIABLES T, B, notes, nfs, forged, chain, maxh
vars == <<T, B, notes, nfs, forged, chain, maxh>>

SumVal(S) == LET RECURSIVE F(_) F(X) == IF X = {} THEN 0
                                          ELSE LET n == CHOOSE n \in X : TRUE IN n.v + F(X \ {n})
             IN F(S)
Cur == [T |-> T, B |-> B, notes |-> notes, nfs |-> nfs, forged |-> forged]
Fail == [ok |-> FALSE]
Range(s) == {s[i] : i \in 1..Len(s)}
Ids(ns) == {n.id : n \in ns}
IsDummy(nf) == Len(nf) = 3
SumSeq(s) == LET RECURSIVE F(_) F(i) == IF i = 0 THEN 0 ELSE s[i] + F(i - 1) IN F(Len(s))

WellFormed(S, nfl) ==
    /\ \A i \in 1..Len(nfl) : IsDummy(nfl[i]) \/ nfl[i] \in Ids(S.notes)
    /\ AllowDup \/ Cardinality(Range(nfl)) = Len(nfl)
Fresh(S, nfl, extra) == \A i \in 1..Len(nfl) : nfl[i] \notin (S.nfs \cup extra)
NonNeg(tx) == tx.kind = "forge" \/ \A i \in 1..Len(tx.outs) : tx.outs[i] >= 0

OutNotes(tx, h, base) ==
    {[id |-> <<h, base + i - 1>>, v |-> tx.outs[i], f |-> tx.kind = "forge"] : i \in 1..Len(tx.outs)}

ApplyLeaf(S, tx, h) ==
    IF ~WellFormed(S, tx.nf) \/ ~Fresh(S, tx.nf, {}) \/ ~NonNeg(tx) THEN Fail
    ELSE LET nn == OutNotes(tx, h, 0)
             nT == S.T + tx.fee + tx.w
             nB == S.B - tx.fee - tx.w
         IN [ok |-> TRUE, T |-> nT, B |-> nB, notes |-> S.notes \cup nn,
             nfs |-> S.nfs \cup Range(tx.nf),
             forged |-> S.forged + (IF tx.kind = "forge" THEN tx.outs[1] ELSE 0),
             undo |-> [nfs |-> Range(tx.nf), notes |-> nn, dT |-> nT - S.T, dB |-> nB - S.B]]

ApplyDep(S, tx, h) ==
    IF S.T < tx.v THEN Fail
    ELSE LET nn == {[id |-> <<h, 0>>, v |-> tx.v, f |-> FALSE]}
         IN [ok |-> TRUE, T |-> S.T - tx.v, B |-> S.B + tx.v, notes |-> S.notes \cup nn,
             nfs |-> S.nfs, forged |-> S.forged,
             undo |-> [nfs |-> {}, notes |-> nn, dT |-> -tx.v, dB |-> tx.v]]

ApplyBundle(S, tx, h) ==
    LET s1 == tx.subs[1]
        s2 == tx.subs[2]
        a1 == Fresh(S, s1.nf, {})
        a2 == Fresh(S, s2.nf, IF a1 THEN Range(s1.nf) ELSE {})
        app == (IF a1 THEN {1} ELSE {}) \cup (IF a2 THEN {2} ELSE {})
        nn == (IF a1 THEN OutNotes(s1, h, 0) ELSE {}) \cup (IF a2 THEN OutNotes(s2, h, 2) ELSE {})
        spent == (IF a1 THEN Range(s1.nf) ELSE {}) \cup (IF a2 THEN Range(s2.nf) ELSE {})
        wout == (IF a1 THEN s1.w ELSE 0) + (IF a2 THEN s2.w ELSE 0)
        fees == Fee * Cardinality(app)
        hl == tx.hosts
        disjoint == \A i \in 1..Len(hl) : /\ hl[i].lo <= hl[i].hi
                                         /\ i > 1 => hl[i].lo > hl[i - 1].hi
        pay(e) == (Fee * Cardinality({k \in app : e.lo <= k - 1 /\ k - 1 <= e.hi}) * e.share) \div ShareDen
        hostTotal == SumSeq([i \in 1..Len(hl) |-> pay(hl[i])])
        nT == S.T + wout + hostTotal + (IF fees > hostTotal THEN fees - hostTotal ELSE 0)
        nB == S.B - fees - wout
    IN IF ~WellFormed(S, s1.nf) \/ ~WellFormed(S, s2.nf) \/ ~NonNeg(s1) \/ ~NonNeg(s2)
          \/ app = {} \/ (HostDisjoint /\ ~disjoint) \/ \E i \in 1..Len(hl) : hl[i].share > ShareCap
       THEN Fail
       ELSE [ok |-> TRUE, T |-> nT, B |-> nB, notes |-> S.notes \cup nn,
             nfs |-> S.nfs \cup spent, forged |-> S.forged,
             undo |-> [nfs |-> spent, notes |-> nn, dT |-> nT - S.T, dB |-> nB - S.B]]

Apply(S, tx, h) ==
    LET r == CASE tx.kind = "dep" -> ApplyDep(S, tx, h)
               [] tx.kind = "bundle" -> ApplyBundle(S, tx, h)
               [] OTHER -> ApplyLeaf(S, tx, h)
    IN IF r.ok /\ r.B < 0 THEN Fail ELSE r          \* the turnstile

AllSpends(tx) == CASE tx.kind = "dep" -> {}
                   [] tx.kind = "bundle" -> Range(tx.subs[1].nf) \cup Range(tx.subs[2].nf)
                   [] OTHER -> Range(tx.nf)

RECURSIVE Rep(_, _)
Rep(S, i) == IF i > Len(chain) THEN [S EXCEPT !.ok = TRUE]
             ELSE LET r == Apply(S, chain[i].tx, i - 1)
                  IN IF r.ok THEN Rep([T |-> r.T, B |-> r.B, notes |-> r.notes, nfs |-> r.nfs,
                                       forged |-> r.forged, ok |-> TRUE], i + 1)
                     ELSE [ok |-> FALSE]
Genesis == [T |-> Issued, B |-> 0, notes |-> {}, nfs |-> {}, forged |-> 0, ok |-> TRUE]

\* ---- candidate transactions --------------------------------------------------------
IdLeq(a, b) == a[1] < b[1] \/ (a[1] = b[1] /\ a[2] <= b[2])   \* the order models/turnstile.py enumerates pairs in
D0(h) == <<"d", h, 0>>
D1(h) == <<"d", h, 1>>
Xf1(n, d) == [kind |-> "xf1", nf |-> <<n.id, d>>, outs |-> <<n.v - Fee>>, fee |-> Fee, w |-> 0]
Wd(n, w, d) == [kind |-> "wd", nf |-> <<n.id, d>>, outs |-> <<n.v - w - Fee>>, fee |-> Fee, w |-> w]
Xf(n, m) == [kind |-> "xf", nf |-> <<n.id, m.id>>, outs |-> <<n.v + m.v - Fee>>, fee |-> Fee, w |-> 0]
Subs(d) == {Xf1(n, d) : n \in notes} \cup
           UNION {{Wd(n, w, d) : w \in 0..(IF "wd" \in Kinds THEN n.v - Fee ELSE -1)} : n \in notes}
Entries == {[lo |-> r[1], hi |-> r[2], share |-> ShareCap] : r \in {<<0, 0>>, <<1, 1>>, <<0, 1>>}}
HostLists == IF ~HostsOn THEN {<<>>}
             ELSE {<<>>} \cup {<<a>> : a \in Entries} \cup {<<a, b>> : a, b \in Entries}
                  \cup (IF MaxHostEntries >= 3 THEN {<<a, b, c>> : a, b, c \in Entries} ELSE {})

Candidates(h) ==
    (IF "dep" \in Kinds THEN {[kind |-> "dep", v |-> v] : v \in DepValues} ELSE {})
    \cup (IF "forge" \in Kinds THEN {[kind |-> "forge", nf |-> <<D0(h)>>, outs |-> <<v>>, fee |-> Fee, w |-> 0]
                                    : v \in ForgeValues} ELSE {})
    \cup (IF "xf1" \in Kinds THEN {Xf1(n, D0(h)) : n \in notes} ELSE {})
    \cup (IF "wd" \in Kinds THEN UNION {{Wd(n, w, D0(h)) : w \in 0..(n.v - Fee)} : n \in notes} ELSE {})
    \cup (IF "xf" \in Kinds THEN {Xf(p[1], p[2]) : p \in {q \in notes \X notes : IdLeq(q[1].id, q[2].id)}} ELSE {})
    \cup (IF "bundle" \in Kinds
          THEN {[kind |-> "bundle", subs |-> <<s1, s2>>, hosts |-> hl] :
                 s1 \in Subs(D0(h)), s2 \in Subs(D1(h)), hl \in HostLists}
          ELSE {})

\* ---- the specification ----------------------------------------------------------------
Init == /\ T = Issued /\ B = 0 /\ notes = {} /\ nfs = {} /\ forged = 0
        /\ chain = <<>> /\ maxh = 0

Connect == /\ Len(chain) < Horizon
           /\ \E tx \in Candidates(Len(chain)) :
                LET r == Apply(Cur, tx, Len(chain)) IN
                /\ r.ok
                /\ T' = r.T /\ B' = r.B /\ notes' = r.notes /\ nfs' = r.nfs /\ forged' = r.forged
                /\ chain' = Append(chain, [tx |-> tx, undo |-> r.undo])
                /\ maxh' = IF Len(chain) + 1 > maxh THEN Len(chain) + 1 ELSE maxh

Disconnect == /\ Len(chain) > 0
              /\ maxh - (Len(chain) - 1) <= ReorgDepth
              /\ LET top == chain[Len(chain)]
                     u == top.undo
                 IN /\ nfs' = IF UndoByRecord THEN nfs \ u.nfs ELSE nfs \ AllSpends(top.tx)
                    /\ notes' = notes \ u.notes
                    /\ T' = T - u.dT /\ B' = B - u.dB
                    /\ forged' = forged - SumVal({n \in u.notes : n.f})
              /\ chain' = SubSeq(chain, 1, Len(chain) - 1)
              /\ UNCHANGED maxh

Next == Connect \/ Disconnect
Spec == Init /\ [][Next]_vars

\* ---- properties ---------------------------------------------------------------------
Unspent == {n \in notes : n.id \notin nfs}

BalanceNonNegative == B >= 0
OutsideNeverExceedsIssued == T <= Issued
Conservation == T + B = Issued
PoolSolventWithoutForgery == forged = 0 => SumVal(Unspent) = B
ReorgRestoresExactState ==
    LET r == Rep(Genesis, 1) IN
    r.ok /\ r.T = T /\ r.B = B /\ r.notes = notes /\ r.nfs = nfs /\ r.forged = forged
=============================================================================
