---------------------------- MODULE Separation ----------------------------
(* Every Keccak-based call of spec 0.3.2 §3 against every other (SPEC-61, SPEC-110).       *)
(* Second encoding of models/separation.py, state for state. Padding: unordered pairs of    *)
(* calls (domain, length) of equal padded length and the raw transcript-start block; the    *)
(* check compares every overlapping padding position. Content: unordered pairs of calls of  *)
(* the same domain and length, built from Registry (the §3.2 table, as the Python checker   *)
(* parses it from the specification at 01058da, passed in the configuration).               *)
EXTENDS Integers, Sequences, FiniteSets, TLC, SeparationRegistry

CONSTANTS Part, NPad, NMax, Extra304

Registry == RegWritten \cup (IF Extra304 THEN {<<145, "fixed", 304>>} ELSE {})

VARIABLES s
vars == <<s>>

Dom == [shake |-> 31, sha3 |-> 6, kec |-> 1]
PLen(n) == 136 * (n \div 136 + 1)

\* ---- padding ------------------------------------------------------------------------------
Calls == {<<"raw", 0>>} \cup {<<d, n>> : d \in {"shake", "sha3", "kec"}, n \in 0..NPad}
CLen(c) == IF c[1] = "raw" THEN 136 ELSE PLen(c[2])
Lo(c) == IF c[1] = "raw" THEN 64 ELSE c[2]
\* the fixed byte of a call at position p >= Lo(c)
PByte(c, p) == IF c[1] = "raw" THEN (IF p < 136 THEN 0 ELSE -1)
               ELSE (IF p = c[2] THEN Dom[c[1]] ELSE 0) + (IF p = CLen(c) - 1 THEN 128 ELSE 0)
PadPairs == {{x, y} : x \in Calls, y \in Calls}
PaddingSeparates(pr) ==
    LET x == CHOOSE c \in pr : TRUE
        y == CHOOSE c \in pr : c # x
        lo == IF Lo(x) > Lo(y) THEN Lo(x) ELSE Lo(y)
    IN \E p \in lo..(CLen(x) - 1) : PByte(x, p) # PByte(y, p)

\* ---- content ------------------------------------------------------------------------------
Lab(seq, off) == [p \in {off + i - 1 : i \in 1..Len(seq)} |-> seq[p - off + 1]]
Merge(f, g) == [p \in DOMAIN f \cup DOMAIN g |-> IF p \in DOMAIN f THEN f[p] ELSE g[p]]
Prefix(i) == (0 :> 89) @@ (1 :> 103) @@ (2 :> 0) @@ (3 :> i)
LE64(v) == [p \in 4..11 |-> IF p >= 6 THEN 0 ELSE (v \div (256 ^ (p - 4))) % 256]   \* v < 2^16 here
FalconKey == Lab(<<89, 117, 103, 101, 110, 70, 97, 108, 99, 111, 110, 75, 101, 121, 86, 49>>, 0)
FalconSig == Merge(Lab(<<89, 117, 103, 101, 110, 70, 97, 108, 99, 111, 110, 83, 105, 103, 86, 49>>, 0), Merge(16 :> 15, Lab(<<89, 117, 103, 101, 110, 84, 114, 97, 110, 115, 102, 101, 114, 86, 49>>, 17)))
C(name, dom, n, fix, unc) == [name |-> name, dom |-> dom, n |-> n, fix |-> fix, unc |-> unc]
ClassesAt(d, n) ==
    (IF d = "shake" THEN
       {C(<<"framed", r[1]>>, "shake", n, Prefix(r[1]), IF r[2] = "keyed" THEN 4..35 ELSE {})
          : r \in {r \in Registry : r[2] \in {"fixed", "keyed"} /\ 4 + r[3] = n}}
       \cup (IF n >= 12 THEN {C(<<"variable", r[1]>>, "shake", n, Prefix(r[1]) @@ LE64(n - 12), {})
                              : r \in {r \in Registry : r[2] = "variable"}} ELSE {})
       \cup (IF n = 48 THEN {C(<<"falcon key">>, "shake", 48, FalconKey, 16..47)} ELSE {})
       \cup (IF n = 64 THEN {C(<<"falcon sig">>, "shake", 64, FalconSig, {})} ELSE {})
       \cup (IF n = 104 THEN {C(<<"h2p">>, "shake", 104, <<>>, {})} ELSE {})
       \cup (IF n = 33 THEN {C(<<"prf">>, "shake", 33, <<>>, 0..31)} ELSE {})
       \cup (IF n = 1120 THEN {C(<<"J">>, "shake", 1120, <<>>, 0..31)} ELSE {})
       \cup (IF n = 308 THEN {C(<<"leaf", 0>>, "shake", 308, Lab(<<89, 117, 103, 101, 110, 80, 114, 111, 111, 102, 65, 45, 119, 97, 108, 108, 101, 116, 45, 109, 111, 100, 101, 48, 45, 118, 48>>, 281), 0..31),
                              C(<<"leaf", 1>>, "shake", 308, Lab(<<89, 117, 103, 101, 110, 80, 114, 111, 111, 102, 65, 45, 119, 97, 108, 108, 101, 116, 45, 109, 111, 100, 101, 49, 45, 118, 48>>, 281), 0..31)} ELSE {})
     ELSE {})
    \cup (IF d = "sha3" THEN
            {C(<<"tree", r[1]>>, "sha3", r[3] + 4,
               (32 * ((r[3] - 1) \div 32)) :> 89 @@ (32 * ((r[3] - 1) \div 32) + 1) :> 103
               @@ (32 * ((r[3] - 1) \div 32) + 2) :> 0 @@ (32 * ((r[3] - 1) \div 32) + 3) :> r[1], {})
               : r \in {r \in Registry : r[2] = "tree" /\ r[3] + 4 = n}}
            \cup (IF n = 1184 THEN {C(<<"H(ek)">>, "sha3", 1184, <<>>, {})} ELSE {})
          ELSE {})
    \cup (IF d = "kec" THEN {C(<<"keccak">>, "kec", n, <<>>, {})} ELSE {})

ContentPairs == UNION {{{x, y} : x \in ClassesAt(b[1], b[2]), y \in ClassesAt(b[1], b[2])}
                       : b \in {"shake", "sha3", "kec"} \X (0..NMax)}

Sep(x, y) == \E p \in DOMAIN x.fix \cap DOMAIN y.fix : x.fix[p] # y.fix[p]
Luck(x, y) == Cardinality({p \in DOMAIN x.fix : p \in y.unc /\ p \notin DOMAIN y.fix})
              + Cardinality({p \in DOMAIN y.fix : p \in x.unc /\ p \notin DOMAIN x.fix})
Documented(x, y) == {x.name[1], y.name[1]} = {"h2p", "variable"}
NoCoincidence(pr) ==
    LET x == CHOOSE c \in pr : TRUE
        y == CHOOSE c \in pr : c # x
    IN Sep(x, y) \/ Luck(x, y) >= 12 \/ Documented(x, y)

Init == s \in (IF Part = "padding"
               THEN {pr \in PadPairs : Cardinality(pr) = 2 /\ \A a, b \in pr : CLen(a) = CLen(b)}
               ELSE {pr \in ContentPairs : Cardinality(pr) = 2})
Next == FALSE
Spec == Init /\ [][Next]_vars

PaddingSeparatesDistinctCalls == Part # "padding" \/ PaddingSeparates(s)
NoCoincidenceThroughChosenBytes == Part # "content" \/ NoCoincidence(s)
=============================================================================
