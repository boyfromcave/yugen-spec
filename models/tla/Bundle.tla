------------------------------ MODULE Bundle ------------------------------
(* Spec 0.3 §15.6 bundle evaluation: skip rules S1 (nullifier spent), S2 (deposit input  *)
(* missing or not yet spendable), S3 (value cap); B7 (nothing applied: invalid); the B6   *)
(* classification of each applied withdrawal (queued, immediate, maturing) with queue     *)
(* service at the start of each block; voiding at a freeze (§13.3.8); host fees by        *)
(* record (§13.3.3); the undo record (§13.3.2, B9) and reorgs. Second, independent        *)
(* encoding of models/bundle.py, state for state. Constants switch each rule between      *)
(* spec 0.3 as written and the fix (findings B-1 to B-4).                                 *)
EXTENDS Integers, Sequences, FiniteSets, TLC

CONSTANTS Fee, Cap, K, Ks, Tau, Wn, M, Horizon, ReorgDepth, Note0, Coin0, Share, Den,
          Kinds,            \* subset of {"bundle", "leaf", "move", "freeze"}
          MaxTransfers,
          QueueDebitTwice,  \* B-1: TRUE = spec (applied queued withdrawal debited, served again)
          VoidCredit,       \* B-2: FALSE = spec (voiding moves no value)
          UndoGIBlock,      \* B-3: FALSE = spec (G, I in the undo record of a bundle only)
          WdMaxK,           \* B-4: FALSE = spec (a withdrawal above K is valid and queued)
          WdMaxFirst,       \* spec 0.3.1 SPEC-99: a bundle with a withdrawal above K fails before S1
          ResNum            \* spec 0.3.1 SPEC-106: floor(ResNum * fees / Den) to the canary reserve

VARIABLES utxos, queue, notes, nfs, B, G, I, win, frozen, vclaims, seen, ok, chain, h, maxh
vars == <<utxos, queue, notes, nfs, B, G, I, win, frozen, vclaims, seen, ok, chain, h, maxh>>

Issued == Note0 + Coin0
FREE == -1
QUEUED == -2
NOID == <<"x", -1, 0>>
Spendable(st, t) == st = FREE \/ (st >= 0 /\ st + M <= t)
RECURSIVE SumV(_)
SumV(S) == IF S = {} THEN 0 ELSE LET x == CHOOSE x \in S : TRUE IN x.v + SumV(S \ {x})
Find(S, id) == CHOOSE u \in S : u.id = id
Has(S, id) == \E u \in S : u.id = id

Nullifiers(t) == IF t.k = "dep" THEN {<<"d", t.u, 0>>, <<"d", t.u, 1>>}
                 ELSE {<<"r", t.n, 0>>, <<"w", t.n, t.w>>}
Unspent(ns, fs) == {n \in ns : <<"r", n.id, 0>> \notin fs}

\* ---- one block ------------------------------------------------------------------------
\* the fold state: the pool and outputs as the transactions of the block leave them
Pre(t) ==
    LET reset == (t \div Wn) # win IN
    [utxos |-> utxos, queue |-> queue, notes |-> notes, nfs |-> nfs, B |-> B,
     G |-> IF reset THEN 0 ELSE G, I |-> IF reset THEN 0 ELSE I, win |-> t \div Wn,
     frozen |-> frozen, vclaims |-> vclaims, seen |-> seen, fail |-> FALSE,
     applied |-> {}, served |-> {}, voided |-> {}, created |-> {}, spent |-> {},
     nadd |-> {}, noteadd |-> {}, seenadd |-> {}, bgi |-> <<>>, hostok |-> TRUE, skipok |-> TRUE]

RECURSIVE Serve(_, _)
Serve(st, t) ==
    IF st.frozen \/ Len(st.queue) = 0 THEN st
    ELSE LET u == Find(st.utxos, Head(st.queue)) IN
         IF st.G + u.v > K THEN st
         ELSE Serve([st EXCEPT !.queue = Tail(@), !.G = @ + u.v,
                     !.utxos = (@ \ {u}) \cup {[u EXCEPT !.st = t]},
                     !.served = @ \cup {u.id},
                     !.B = IF QueueDebitTwice THEN @ - u.v ELSE @], t)

Step(st, tr, k, t, isLeaf) ==
    LET nfl == Nullifiers(tr) IN
    IF st.fail THEN st
    ELSE IF nfl \cap st.nfs # {} THEN (IF isLeaf THEN [st EXCEPT !.fail = TRUE] ELSE st)   \* S1
    ELSE IF tr.k = "dep" THEN
        IF ~Has(st.utxos, tr.u) THEN st                                                 \* S2
        ELSE LET u == Find(st.utxos, tr.u) IN
             IF u.o # "A" \/ ~Spendable(u.st, t) THEN st                                \* S2
             ELSE IF st.B + u.v - Fee > Cap THEN st                                     \* S3
             ELSE LET nn == IF u.v - Fee > 0 THEN {[id |-> <<"n", t, k>>, v |-> u.v - Fee]} ELSE {}
                  IN [st EXCEPT !.utxos = @ \ {u}, !.spent = @ \cup {u}, !.B = @ + u.v - Fee,
                                !.notes = @ \cup nn, !.noteadd = @ \cup nn,
                                !.nfs = @ \cup nfl, !.nadd = @ \cup nfl, !.applied = @ \cup {k}]
    ELSE IF (WdMaxK \/ WdMaxFirst) /\ tr.w > K THEN [st EXCEPT !.fail = TRUE]
    ELSE IF st.B < tr.w + Fee THEN [st EXCEPT !.fail = TRUE]
    ELSE LET cv == tr.v - tr.w - Fee
             nn == IF cv > 0 THEN {[id |-> <<"n", t, k>>, v |-> cv]} ELSE {}
             oid == <<"o", t, k>>
             queued == st.G + tr.w > K
             imm == ~queued /\ tr.w <= Tau /\ st.I + tr.w <= Ks
             ost == IF queued THEN QUEUED ELSE IF imm THEN FREE ELSE t
             sv == [id |-> oid, v |-> tr.w]
         IN [st EXCEPT !.B = @ - tr.w - Fee, !.notes = @ \cup nn, !.noteadd = @ \cup nn,
                       !.utxos = @ \cup {[id |-> oid, v |-> tr.w, o |-> "A", st |-> ost]},
                       !.queue = IF queued THEN Append(@, oid) ELSE @,
                       !.G = IF queued THEN @ ELSE @ + tr.w,
                       !.I = IF imm THEN @ + tr.w ELSE @,
                       !.created = @ \cup {oid}, !.seen = @ \cup {sv}, !.seenadd = @ \cup {sv},
                       !.nfs = @ \cup nfl, !.nadd = @ \cup nfl, !.applied = @ \cup {k}]

HostIdx(x) == CASE x = "H1" -> 1 [] x = "H2" -> 2 [] OTHER -> 0

\* the coinbase: record r (count c, share s, host) is owed floor(s * F_r / Den)
Coinbase(st, tx, t) ==
    LET n == Len(tx.recs)
        lo(r) == IF r = 1 THEN 0 ELSE tx.recs[1].c
        fr(r) == Fee * Cardinality({k \in st.applied : lo(r) <= k /\ k < lo(r) + tx.recs[r].c})
        pay(r) == (tx.recs[r].s * fr(r)) \div Den
        fees == Fee * Cardinality(st.applied)
        hostsum == IF n = 0 THEN 0 ELSE IF n = 1 THEN pay(1) ELSE pay(1) + pay(2)
        hosts == {[id |-> <<"cb", t, HostIdx(tx.recs[r].host)>>, v |-> pay(r), o |-> tx.recs[r].host, st |-> t]
                  : r \in {r \in 1..n : pay(r) > 0}}
        reserve == (ResNum * fees) \div Den
        res == IF reserve > 0 THEN {[id |-> <<"rc", t, 0>>, v |-> reserve, o |-> "R", st |-> FREE]} ELSE {}
        miner == IF fees - hostsum - reserve > 0
                 THEN {[id |-> <<"cb", t, 0>>, v |-> fees - hostsum - reserve, o |-> "M", st |-> t]} ELSE {}
        depIn == {tx.ts[k + 1].u : k \in {k \in st.applied : tx.ts[k + 1].k = "dep"}}
        appOut == {<<"o", t, k>> : k \in st.applied}
    IN [st EXCEPT !.utxos = @ \cup hosts \cup miner \cup res,
                  !.created = @ \cup {x.id : x \in hosts \cup miner \cup res},
                  !.hostok = hostsum + reserve <= fees /\ \A r \in 1..n : pay(r) <= fees,
                  !.skipok = /\ \A u \in st.spent : u.id \in depIn
                             /\ \A c \in st.created : c \in appOut]

ApplyTx(st0, tx, t) ==
    LET st == Serve(st0, t) IN
    CASE tx.kind = "freeze" ->
           IF st.frozen THEN [st EXCEPT !.fail = TRUE]
           ELSE LET vd == {u \in st.utxos : u.st = QUEUED \/ (u.st >= 0 /\ u.st + M > t)}
                IN [st EXCEPT !.utxos = @ \ vd, !.voided = vd, !.vclaims = @ + SumV(vd),
                              !.B = IF VoidCredit THEN @ + SumV(vd) ELSE @,
                              !.queue = <<>>, !.frozen = TRUE]
      [] tx.kind = "move" ->
           IF st.frozen \/ ~Has(st.utxos, tx.u) THEN [st EXCEPT !.fail = TRUE]
           ELSE LET u == Find(st.utxos, tx.u)
                    nu == [id |-> <<"mv", t, 0>>, v |-> u.v, o |-> "A", st |-> FREE]
                IN IF u.o # "A" \/ ~Spendable(u.st, t) THEN [st EXCEPT !.fail = TRUE]
                   ELSE [st EXCEPT !.utxos = (@ \ {u}) \cup {nu}, !.spent = {u}, !.created = {nu.id},
                                   !.seen = @ \cup {[id |-> nu.id, v |-> u.v]},
                                   !.seenadd = {[id |-> nu.id, v |-> u.v]}]
      [] OTHER ->
           IF st.frozen THEN [st EXCEPT !.fail = TRUE]
           ELSE LET isLeaf == tx.kind = "leaf"
                    s0 == [st EXCEPT !.bgi = IF isLeaf THEN <<>> ELSE <<st.G, st.I, st.win>>]
                    over == WdMaxFirst /\ \E i \in 1..Len(tx.ts) : tx.ts[i].k = "wd" /\ tx.ts[i].w > K
                    s1 == IF over THEN [s0 EXCEPT !.fail = TRUE] ELSE Step(s0, tx.ts[1], 0, t, isLeaf)
                    s2 == IF Len(tx.ts) = 2 THEN Step(s1, tx.ts[2], 1, t, isLeaf) ELSE s1
                IN IF s2.fail \/ s2.applied = {} THEN [s2 EXCEPT !.fail = TRUE]
                   ELSE Coinbase(s2, tx, t)

Apply(tx, t) == LET r == ApplyTx(Pre(t), tx, t) IN IF r.B < 0 THEN [r EXCEPT !.fail = TRUE] ELSE r

Undo(r) == [B |-> B, G |-> G, I |-> I, win |-> win, queue |-> queue, frozen |-> frozen,
            vclaims |-> vclaims, served |-> r.served, voided |-> r.voided, created |-> r.created,
            spent |-> r.spent, nadd |-> r.nadd, noteadd |-> r.noteadd, seenadd |-> r.seenadd,
            bgi |-> r.bgi]

\* ---- candidate transactions ------------------------------------------------------------
Transfers == {[k |-> "dep", u |-> x.id, n |-> NOID, v |-> x.v, w |-> 0] : x \in {x \in seen : x.v >= Fee}}
             \cup UNION {{[k |-> "wd", u |-> NOID, n |-> n.id, v |-> n.v, w |-> w] : w \in 1..(n.v - Fee)} : n \in notes}
R1 == [c |-> 1, s |-> Share, host |-> "H1"]
Tx(kd, ts, recs, u) == [kind |-> kd, ts |-> ts, recs |-> recs, u |-> u]
Candidates ==
    (IF "freeze" \in Kinds THEN {Tx("freeze", <<>>, <<>>, NOID)} ELSE {})
    \cup (IF "move" \in Kinds THEN {Tx("move", <<>>, <<>>, u.id) : u \in {u \in utxos : u.o = "A"}} ELSE {})
    \cup (IF "leaf" \in Kinds THEN {Tx("leaf", <<tr>>, <<>>, NOID) : tr \in {x \in Transfers : x.k = "wd"}} ELSE {})
    \cup (IF "bundle" \in Kinds THEN {Tx("bundle", <<tr>>, <<R1>>, NOID) : tr \in Transfers} ELSE {})
    \cup (IF "bundle" \in Kinds /\ MaxTransfers >= 2
          THEN {Tx("bundle", <<p[1], p[2]>>, recs, NOID) :
                  p \in {p \in Transfers \X Transfers : ~(p[1] = p[2] /\ p[1].k = "dep")},
                  recs \in {<<[c |-> 2, s |-> Share, host |-> "H1"]>>,
                            <<R1, [c |-> 1, s |-> Share, host |-> "H2"]>>}}
          ELSE {})

\* ---- the specification --------------------------------------------------------------
Init == /\ utxos = {[id |-> <<"c", -1, 0>>, v |-> Coin0, o |-> "A", st |-> FREE]}
        /\ queue = <<>>
        /\ notes = {[id |-> <<"n", -1, 0>>, v |-> Note0]}
        /\ nfs = {} /\ B = Note0 /\ G = 0 /\ I = 0 /\ win = 0 /\ frozen = FALSE /\ vclaims = 0
        /\ seen = {[id |-> <<"c", -1, 0>>, v |-> Coin0]}
        /\ ok = <<TRUE, TRUE>> /\ chain = <<>> /\ h = 0 /\ maxh = 0

Connect == /\ h < Horizon
           /\ \E tx \in Candidates :
                LET r == Apply(tx, h) IN
                /\ ~r.fail
                /\ utxos' = r.utxos /\ queue' = r.queue /\ notes' = r.notes /\ nfs' = r.nfs
                /\ B' = r.B /\ G' = r.G /\ I' = r.I /\ win' = r.win /\ frozen' = r.frozen
                /\ vclaims' = r.vclaims /\ seen' = r.seen
                /\ ok' = <<ok[1] /\ r.hostok, ok[2] /\ r.skipok>>
                /\ chain' = IF ReorgDepth > 0 THEN Append(chain, [tx |-> tx, undo |-> Undo(r)]) ELSE chain
                /\ h' = h + 1
                /\ maxh' = IF h + 1 > maxh THEN h + 1 ELSE maxh

Disconnect ==
    /\ ReorgDepth > 0 /\ h > 0 /\ maxh - (h - 1) <= ReorgDepth
    /\ LET r == chain[Len(chain)].undo
           back == ((utxos \ {u \in utxos : u.id \in r.created}) \cup r.spent \cup r.voided)
       IN /\ utxos' = {IF u.id \in r.served THEN [u EXCEPT !.st = QUEUED] ELSE u : u \in back}
          /\ queue' = r.queue /\ B' = r.B /\ frozen' = r.frozen /\ vclaims' = r.vclaims
          /\ nfs' = nfs \ r.nadd /\ notes' = notes \ r.noteadd /\ seen' = seen \ r.seenadd
          /\ IF UndoGIBlock THEN G' = r.G /\ I' = r.I /\ win' = r.win
             ELSE IF r.bgi # <<>> THEN G' = r.bgi[1] /\ I' = r.bgi[2] /\ win' = r.bgi[3]
             ELSE UNCHANGED <<G, I, win>>
    /\ chain' = SubSeq(chain, 1, Len(chain) - 1)
    /\ h' = h - 1
    /\ UNCHANGED <<ok, maxh>>

Next == Connect \/ Disconnect
Spec == Init /\ [][Next]_vars

\* ---- properties -----------------------------------------------------------------------
BalanceNonNegative == B >= 0
Conservation == SumV(utxos) + B = Issued
PoolBacksNotesAndClaims == B >= SumV(Unspent(notes, nfs)) + vclaims
QueueEntryServable == \A i \in 1..Len(queue) : Find(utxos, queue[i]).v <= K
HostPaidOnlyForAppliedFees == ok[1]
SkippedTransferMovesNoValue == ok[2]

\* the state equals a replay of its chain; window totals of a past window count as reset
Norm(s, t) == IF s.win = t \div Wn THEN <<s.G, s.I, s.win>> ELSE <<0, 0, t \div Wn>>
RECURSIVE Rep(_, _)
Rep(S, i) ==
    IF i > Len(chain) THEN S
    ELSE LET r == ApplyTx([S EXCEPT !.G = IF (i - 1) \div Wn # S.win THEN 0 ELSE @,
                                    !.I = IF (i - 1) \div Wn # S.win THEN 0 ELSE @,
                                    !.win = (i - 1) \div Wn, !.fail = FALSE, !.applied = {},
                                    !.served = {}, !.voided = {}, !.created = {}, !.spent = {},
                                    !.nadd = {}, !.noteadd = {}, !.seenadd = {}, !.bgi = <<>>],
                                 chain[i].tx, i - 1)
         IN IF r.fail \/ r.B < 0 THEN [S EXCEPT !.fail = TRUE] ELSE Rep(r, i + 1)
Genesis == [utxos |-> {[id |-> <<"c", -1, 0>>, v |-> Coin0, o |-> "A", st |-> FREE]}, queue |-> <<>>,
            notes |-> {[id |-> <<"n", -1, 0>>, v |-> Note0]}, nfs |-> {}, B |-> Note0, G |-> 0,
            I |-> 0, win |-> 0, frozen |-> FALSE, vclaims |-> 0,
            seen |-> {[id |-> <<"c", -1, 0>>, v |-> Coin0]}, fail |-> FALSE, applied |-> {},
            served |-> {}, voided |-> {}, created |-> {}, spent |-> {}, nadd |-> {},
            noteadd |-> {}, seenadd |-> {}, bgi |-> <<>>, hostok |-> TRUE, skipok |-> TRUE]
ReorgRestoresExactState ==
    ReorgDepth = 0 \/
    LET r == Rep(Genesis, 1) IN
    /\ ~r.fail
    /\ r.utxos = utxos /\ r.queue = queue /\ r.notes = notes /\ r.nfs = nfs /\ r.B = B
    /\ r.frozen = frozen /\ r.vclaims = vclaims /\ r.seen = seen
    /\ Norm(r, h) = Norm([G |-> G, I |-> I, win |-> win], h)
=============================================================================
