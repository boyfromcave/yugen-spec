#!/usr/bin/env python3
"""Recomputes vectors/bundle.json and vectors/bundle_rules.json from sections 15,
16 and 13.2.2 of spec/yugen-protocol.md version 0.4, the transfer decoder's
rejections of vectors/transfer.json (§7.1) and the host indexes of
vectors/host_index.json (§17), with the Python standard library only.
Written from the specification text, not from the Rust crate.

Run: python3 -I spec/check_bundle.py   (from the repository root)
"""
import hashlib, json, os, sys

V = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "vectors")
def load(n): return json.load(open(os.path.join(V, n)))["vectors"]
def hx(s): return bytes.fromhex(s)
def le(n, k): return n.to_bytes(k, "little")
# §3.2 since 0.4 (SPEC-133): 48-byte outputs for the binding set, 32 for the identifiers of §15
BINDING = {0x10, 0x14, 0x16, 0x20, 0x21, 0x22, 0x23, 0x26, 0x28, 0x29, 0x2a, 0x2c, 0x40, 0x73, 0x74, 0x75}
def H(i, body): return hashlib.shake_256(b"Yg\x00" + bytes([i]) + body).digest(48 if i in BINDING else 32)
def PRF(i, k, m): assert len(k) == 32; return H(i, k + m)
def HV(i, x): return H(i, le(len(x), 8) + x)
def NJ(nf1, j): return H(0x36, nf1 + j)[:8]   # 7.6 since 0.4.5 (SPEC-184): n_j = trunc_8(H_nonce(nf_1 || j))
def ACCEPT(x, e, pos): return len(x) == 60 and x[:6] + NJ(x[13:45], x[12:13]) == e and x[6] == 1 and x[7:12] == le(pos, 5) and x[53:] == bytes(7)   # m-2 (SPEC-187)
def REACT(ok): return {"fault_report": not ok, "switch_host": not ok, "when": "none" if ok else "after-session"}   # S-1 (SPEC-192): one reaction, whichever answer failed
# 17.5 since 0.4.7 (SPEC-196): the address-record tree; an unused index has the leaf of 32 zero bytes
AD, AMAX = 24, 2468
def ALEAF(loc, rec): return bytes(32) if loc == bytes(32) and not rec else HV(0x95, loc + rec)
def ANODE(l, a, b): return H(0x96, bytes([l]) + a + b)
def ALOCS(prev, app): return HV(0x97, prev + b"".join(app))
def ATOP(leaves):
    lv, e = list(leaves), bytes(32)
    for d in range(AD):
        lv = [ANODE(d + 1, lv[k], lv[k + 1] if k + 1 < len(lv) else e) for k in range(0, len(lv), 2)] or [ANODE(d + 1, e, e)]; e = ANODE(d + 1, e, e)
    return lv[0]
def ACHECK(x, i, h, n, locs, root):
    if len(x) != 34 + AMAX + 32 * AD or not 0 <= i < n: return None
    loc, ln = x[:32], int.from_bytes(x[32:34], "little")
    if (loc != bytes(32) and not 1700 <= ln <= AMAX) or (loc == bytes(32) and ln != 0) or x[34 + ln:34 + AMAX] != bytes(AMAX - ln): return None
    t = ALEAF(loc, x[34:34 + ln])
    for d in range(AD):
        s = x[34 + AMAX + 32 * d:34 + AMAX + 32 * d + 32]; t = ANODE(d + 1, t, s) if not (i >> d) & 1 else ANODE(d + 1, s, t)
    return (loc, x[34:34 + ln]) if H(0x98, le(h, 4) + le(n, 4) + t + locs) == root else None
checks = 0
def eq(a, b, what):
    global checks
    checks += 1
    if a != b: sys.exit(f"MISMATCH: {what}: {a!r} != {b!r}")

# 16.2 since 0.3.4 (SPEC-132): W4's limits derived from the leaf rows (provisional values of §2);
# since 0.4 (SPEC-140) profile Y's leaf rows and the ML-KEM-1024 leaf transaction's bytes
def reserve(a, b, by): return -(-(a + b + by) // 1000) * 1000
LEAF_PROOF_MAX_A, LEAF_PROOF_MAX_B, LEAF_BYTES_RESERVE = 719_116, 817_736, 18_480
LEAF_RESERVE = reserve(LEAF_PROOF_MAX_A, LEAF_PROOF_MAX_B, LEAF_BYTES_RESERVE)
L034 = (692_504, 642_560, 17_456)                # the 0.3.4 limits, for the vectors that compare
BASE_FEE, LEAF_PROOF_FEE, MAX_MONEY = 100_000, 100 * LEAF_RESERVE // 1000, 2_100_000_000_000_000
PKG, PKG_MEMO = 1674, 2186                       # §7.1 since 0.4: LE16(bucket) || ML-KEM-1024 package (1672 or 2184)
FIXED = 232                                      # §7.1 since 0.4: cm_1, cm_2 at 48 bytes
ACTIVATION_HEIGHT = 4096                         # §8.1 since 0.4 (SPEC-135), provisional
ANCHOR_WINDOW = 96                               # §2, §8.1
NF_STAR = hx(load("canary.json")[0]["nf"])

class Reject(Exception): pass
class R:
    def __init__(s, b): s.b, s.p = b, 0
    def take(s, n):
        if len(s.b) - s.p < n: raise Reject("Truncated")
        x = s.b[s.p:s.p + n]; s.p += n; return x
    def u8(s): return s.take(1)[0]
    def compact(s, bad):                         # canonical compact size
        x = s.u8()
        n, lo = (int.from_bytes(s.take(2), "little"), 253) if x == 0xfd else (int.from_bytes(s.take(4), "little"), 1 << 16) if x == 0xfe \
            else (int.from_bytes(s.take(8), "little"), 1 << 32) if x == 0xff else (x, 0)
        if n < lo: raise Reject(bad)
        return n

def dec_transfer(r):                             # 7.1, as a prefix of the reader
    if len(r.b) - r.p < FIXED: raise Reject("Truncated")
    flags = int.from_bytes(r.b[r.p + 2:r.p + 4], "little")
    ln = FIXED + (8 if flags & 0x10 else 0) + sum((PKG_MEMO if flags & (4 << j) else PKG) for j in range(2) if flags & (1 << j))
    b = r.take(ln)
    if b[0] > 3: raise Reject("Transfer(FeeClass)")
    if flags & ~0x1ff or (flags & 4 and not flags & 1) or (flags & 8 and not flags & 2) or bin(flags & 0x1a0).count("1") > 1: raise Reject("Transfer(Flags)")
    if b[4:36] == b[36:68]: raise Reject("Transfer(EqualNullifiers)")
    vb = 0
    if flags & 0x10:
        vb = int.from_bytes(b[FIXED:FIXED + 8], "little", signed=True)
        if vb == 0: raise Reject("Transfer(ZeroValueBalance)")
        if vb < -MAX_MONEY or vb > MAX_MONEY: raise Reject("Transfer(ValueBalanceRange)")
    p = FIXED + 8 if flags & 0x10 else FIXED; pk = []
    for j in range(2):
        if flags & (1 << j):
            n = PKG_MEMO if flags & (4 << j) else PKG; pk.append(b[p:p + n]); p += n
            if int.from_bytes(pk[-1][:2], "little") >> 8: raise Reject("Transfer(PkgBucket)")
        else: pk.append(None)
    fee = (BASE_FEE << b[0]) + (LEAF_PROOF_FEE if flags & 0x40 else 0)
    return dict(raw=b, fee_class=b[0], slot=b[1], flags=flags, nf=(b[4:36], b[36:68]), body=b[4:FIXED], vb=vb, pkg=pk, fee=fee)

def dec_vout(r):
    start, n, tot = r.p, r.compact("Vout"), 0
    for _ in range(n):
        v = int.from_bytes(r.take(8), "little"); tot += v
        if v > MAX_MONEY or tot > MAX_MONEY: raise Reject("Vout")
        l = r.compact("Vout")
        if l > len(r.b): raise Reject("Truncated")
        r.take(l)
    return r.b[start:r.p], tot

def template_ok(s):                              # 15.2 since 0.5.0 (SPEC-203): empty, P2SH, P2PKH or TX_PQPKH, byte for byte
    return (len(s) == 0 or (len(s) == 23 and s[:2] == b"\xa9\x14" and s[22] == 0x87)
            or (len(s) == 25 and s[:3] == b"\x76\xa9\x14" and s[23:] == b"\x88\xac")
            or (len(s) == 35 and s[0] == 0x20 and s[33] in (0x51, 0x52) and s[34] == 0xc2))
def deposit_ok(s): return len(s) in (25, 35) and template_ok(s)   # 15.5 since 0.5.4: the coin of a deposit in a bundle
RECORD_RUN_MAX = 5460                            # 0.5.1 (SPEC-211): the records of one full tree, 1,365 nodes of 4
def dec_payees(r):                               # 15.2 since 0.5.1 (SPEC-213): LE16(count), then script_len || script, each a template, none twice
    n = int.from_bytes(r.take(2), "little")
    if n > RECORD_RUN_MAX: raise Reject("PayeeCount")
    table = []
    for _ in range(n):
        l = r.u8()
        if l not in (23, 25, 35): raise Reject("HostScript")
        sc = r.take(l)
        if not template_ok(sc): raise Reject("HostScript")
        if sc in table: raise Reject("PayeeDuplicate")
        table.append(sc)
    return table
def dec_record(r):                               # LE16(index): 0 unclaimed, else the 1-based table index, in first-use order
    i = int.from_bytes(r.take(2), "little")
    if i == 0: return b""
    if i > len(r.table): raise Reject("PayeeIndex")
    if i > r.seen + 1: raise Reject("PayeeOrder")
    r.seen = max(r.seen, i)
    return r.table[i - 1]
def dec_tree_field(r):                           # the payee table, then the nodes; every entry used
    r.table = dec_payees(r); r.seen = 0
    tree = dec_node(r, BUNDLE_DEPTH_MAX)
    if r.seen != len(r.table): raise Reject("PayeeOrder")
    return tree
def dec_node(r, budget):                         # 15.2
    k = r.u8()
    if k == 0:
        count = r.u8()
        if not 1 <= count <= 4: raise Reject("Count")      # BUNDLE_LEAVES_MAX 4 (0.4.9, SPEC-201)
        return ("sub", count, [dec_record(r) for _ in range(3 if count <= 2 else 4)])   # 0.5.1: a record per proof: A, I1, (I2), T
    if k == 1:
        if budget == 0: raise Reject("Depth")
        n = r.u8()
        if not 1 <= n <= 4: raise Reject("Arity")          # BUNDLE_ARITY_MAX 4 (0.4.9, SPEC-201)
        recs = [dec_record(r) for _ in range(0 if n == 1 else 3 if n == 2 else 4)]   # a merge of one child carries no record list
        return ("merge", [dec_node(r, budget - 1) for _ in range(n)], recs)
    raise Reject("TreeKind")
def leaves(n): return n[1] if n[0] == "sub" else sum(leaves(c) for c in n[1])
def depth(n): return 0 if n[0] == "sub" else 1 + max(depth(c) for c in n[1])
def proofs(n): return 1 + (n[1] if n[0] == "sub" else sum(proofs(c) for c in n[1]))   # 15.3: a leaf 1, a node 1 plus its children
MAX_TREE_PROOFS = 20_000                         # kept, unreachable since 0.4.9 (at most 5,461 proofs; SPEC-201)
BUNDLE_DEPTH_MAX = 5                             # 0.4.9 (SPEC-201): leaf, sub-bundle, merge 1..5
def check_tree(tree):                            # 15.2: the total, then (0.3.2, SPEC-109) the root's proof count
    if leaves(tree) > 16384: raise Reject("Transfers")
    if proofs(tree) > MAX_TREE_PROOFS: raise Reject("Proofs")

def dec_bundle(b):                               # 15.1, rule B1
    r = R(b)
    if r.u8() != 0x80: raise Reject("Version")   # bundle_version 0x80 since 0.5.3 (marks the kind)
    na = r.u8()
    if not 1 <= na <= 6: raise Reject("AnchorCount")
    anchors = [(r.u8(), r.take(48), r.take(48), r.take(32)) for _ in range(na)]   # since 0.4: slot, anchor_root, reg_root, block_hash (129 bytes)
    st = lambda a, c: (c - a) % 256
    if any(not 1 <= st(anchors[i][0], anchors[i + 1][0]) <= 5 for i in range(na - 1)) or st(anchors[0][0], anchors[-1][0]) > 5: raise Reject("AnchorOrder")
    tree = dec_tree_field(r); used = set(); recs = []
    check_tree(tree)
    for _ in range(leaves(tree)):
        t = dec_transfer(r)
        if t["flags"] & 0x1a0: raise Reject("CanaryFlag")
        if NF_STAR in t["nf"]: raise Reject("FundedCanary")
        ai = [i for i, a in enumerate(anchors) if a[0] == t["slot"]]
        if not ai: raise Reject("AnchorMissing")
        used.add(ai[0]); t["anchor"] = ai[0]; t["vout"] = None; t["vin"] = []
        if t["vb"] != 0:
            t["vout"], tot = dec_vout(r)
            if t["vb"] > 0 and tot != t["vb"]: raise Reject("WithdrawalSum")
        if t["vb"] < 0:
            n = r.compact("Vin")
            if n == 0: raise Reject("Vin")
            for _ in range(n):
                po = r.take(36)
                if po in [x[0] for x in t["vin"]]: raise Reject("Vin")
                l = r.compact("Vin")
                if l > len(r.b): raise Reject("Truncated")
                t["vin"].append((po, r.take(l)))
        recs.append(t)
    if len(used) != na: raise Reject("AnchorUnused")
    if len({t["flags"] & 0x200 for t in recs}) > 1: raise Reject("SchemeMixed")   # since 0.4 (SPEC-139); unreachable while bit 9 is refused
    ph = (r.take(32), r.take(32))
    if r.p != len(b): raise Reject("TrailingBytes")
    return anchors, tree, recs, ph

def resolve(slot, h):                            # 8.2
    ha = (h - 1) // 16 * 16
    while ha >= ACTIVATION_HEIGHT and 1 <= h - ha <= 96:
        if (ha // 16) % 256 == slot: return ha
        ha -= 16
    return None

def transfer_hash(t, branch, net, ha, root, bh):  # 7.3 with the bundle context of 15.3; since 0.4 the entry's block hash (SPEC-135)
    z = bytes(32)
    tout = HV(0x41, t["vout"]) if t["flags"] & 0x10 else z
    ph = [HV(0x42, p) if p is not None else z for p in t["pkg"]]
    body = (le(branch, 4) + bytes([net, t["fee_class"]]) + le(t["flags"], 2) + le(ha, 4) + root + (z if t["flags"] & 0x1a0 else bh)
            + t["body"] + t["vb"].to_bytes(8, "little", signed=True) + tout + ph[0] + ph[1])
    return H(0x40, body)                         # 424 bytes; the stored transfer hashes pin the layout

def pi_bytes(root, t, m, mode, reg):             # 15.3: P1 to P9; 345 bytes since 0.4
    b = t["body"]
    return root + b[0:160] + le(t["fee"], 8) + le(max(-t["vb"], 0), 8) + le(max(t["vb"], 0), 8) + m + bytes([mode]) + reg

def rec_cell(script):                            # 15.3 since 0.5.1 (SPEC-208): zero when unclaimed, else H_host-rec(Hvar_host-script(script) || LE16(0))
    return H(0x83, HV(0x82, script) + le(0, 2)) if script else bytes(32)
def node_cells(recs):                            # slots A, I1, I2, T; I2 absent in a list of three; a merge of one has none
    c = [bytes(32)] * 4
    for slot, s in zip([0, 1, 3] if len(recs) == 3 else range(len(recs)), recs): c[slot] = rec_cell(s)
    return c
def node_attr(recs): return H(0x8a, b"".join(node_cells(recs)))   # H_node-recs, 128 bytes
def node_digests(n, lpis, mode, out):            # 15.3, preorder; returns (digest, leaves used, proof count)
    i = len(out); out.append(None)
    if n[0] == "sub":
        _, count, recs = n
        p = 1 + count
        d = H(0x85, bytes([0, mode]) + le(count, 2) + HV(0x81, b"".join(lpis[:count])) + node_attr(recs) + le(p, 4))
        out[i] = d; return d, count, p
    at, ds, p = 0, b"", 1
    for c in n[1]:
        d, used, pc = node_digests(c, lpis[at:], mode, out); ds += d; at += used; p += pc
    d = H(0x85, bytes([depth(n), mode]) + le(len(n[1]), 2) + HV(0x84, ds) + node_attr(n[2]) + le(p, 4))
    out[i] = d; return d, at, p

def tree_from_json(j):
    if "sub" in j: return ("sub", j["sub"]["count"], [hx(s) for s in j["sub"]["records"]])
    return ("merge", [tree_from_json(c) for c in j["merge"]], [hx(s) for s in j["records"]])

def dec_transfer_alone(b):                       # 7.1: one transfer, nothing after it
    r = R(b); t = dec_transfer(r)
    if r.p != len(b): raise Reject("TrailingBytes")
    return t
nb = nrej = ntl = ntr = nenv = 0
for v in load("transfer.json"):                 # the decoder's rejections, and every stored transfer decodes
    if v["kind"] == "transfer-hash-binds-48": continue   # digests only (check_vectors.py)
    if v["kind"] == "decode-reject":
        try: dec_transfer_alone(hx(v["encoding"])); got = "accepted"
        except Reject as e: got = str(e)
        eq(got.removeprefix("Transfer(").removesuffix(")"), v["error"], "transfer decode-reject " + v["name"]); ntr += 1
    else:
        t = dec_transfer_alone(hx(v["encoding"])); eq([t["flags"], len(t["raw"])], [v["fields"]["flags"], v["length"]], "transfer decodes"); ntr += 1
for v in load("bundle.json"):
    k = v["kind"]
    if k == "decode-reject":
        try: dec_bundle(hx(v["encoding"])); got = "accepted"
        except Reject as e: got = str(e)
        eq(got, v["error"], "decode-reject " + v["name"]); nrej += 1
    elif k == "bundle":
        anchors, tree, recs, ph = dec_bundle(hx(v["encoding"]))
        eq(tree, tree_from_json(v["tree"]), "tree " + v["name"]); eq(depth(tree), v["depth"], "depth")
        hs = [resolve(a[0], v["height"]) for a in anchors]
        eq(all(x is not None for x in hs) and hs == sorted(hs), True, "anchors resolve ascending")
        lpis = []
        for t, tv in zip(recs, v["transfers"]):
            a = anchors[t["anchor"]]; ha = hs[t["anchor"]]; eq(ha, tv["anchor_height"], "anchor height")
            th = transfer_hash(t, v["branch_id"], v["network"], ha, a[1], a[3]); eq(th, hx(tv["transfer_hash"]), "transfer hash")
            m = hashlib.shake_256(b"YugenFalconSigV1" + b"\x0f" + b"YugenTransferV1" + th).digest(64)
            pb = pi_bytes(a[1], t, m, v["auth_mode"], a[2]); eq(len(pb), 345, "pi length"); eq(pb, hx(tv["pi_bytes"]), "pi bytes")
            lpi = H(0x80, pb); eq(lpi, hx(tv["lpi"]), "lpi"); lpis.append(lpi)
            eq(str(t["fee"]), tv["fee"], "fee")
            if t["vin"]:
                pos = b"".join(x[0] for x in t["vin"]); ph_ = HV(0x87, pos); eq(ph_, hx(tv["prevouts_hash"]), "prevouts hash")
                for kk, (inp, iv) in enumerate(zip(t["vin"], tv["inputs"])):
                    d = H(0x89, le(v["branch_id"], 4) + bytes([v["network"]]) + th + ph_ + le(kk, 4) + inp[0] + le(int(iv["amount"]), 8) + HV(0x88, hx(iv["script_code"])))
                    eq(d, hx(iv["sighash"]), "deposit sighash")
        out = []; root, used, pc = node_digests(tree, lpis, v["auth_mode"], out)
        eq(used, len(lpis), "leaves"); eq([d.hex() for d in out], [n["digest"] for n in v["nodes_preorder"]], "node digests " + v["name"])
        eq(pc, v["proofs"], "proof count " + v["name"]); eq(pc, proofs(tree), "proof count recurrence")
        def pre(n): return [proofs(n)] + ([] if n[0] == "sub" else [x for c in n[1] for x in pre(c)])
        eq(pre(tree), [n["proofs"] for n in v["nodes_preorder"]], "node proof counts " + v["name"])
        prl = lambda n: [n[2]] + ([] if n[0] == "sub" else [x for c in n[1] for x in prl(c)])   # 0.5.1: every node's record cells and attr
        first = list(dict.fromkeys(s_.hex() for r_ in prl(tree) for s_ in r_ if s_))   # the payee table: every claimed script once, in first-use order
        eq(first, v["payees"], "payee table " + v["name"])
        eq([[c.hex() for c in node_cells(r)] for r in prl(tree)], [n["cells"] for n in v["nodes_preorder"]], "record cells " + v["name"])
        eq([node_attr(r).hex() for r in prl(tree)], [n["attr"] for n in v["nodes_preorder"]], "attr cells " + v["name"])
        eq(root, hx(v["bstmt"]), "bstmt " + v["name"])
        eq((HV(0x86, b"\x01" + hx(v["proof_a"])), HV(0x86, b"\x02" + hx(v["proof_b"]))), ph, "proof hashes"); nb += 1
        outs = []                                # 15.5 since 0.5.4: the outputs the bundle creates, indexed across every record
        for i, t in enumerate(recs):
            if t["vout"] is None: continue
            rr = R(t["vout"]); n = rr.compact("Vout")
            for _ in range(n):
                val = int.from_bytes(rr.take(8), "little"); sc = rr.take(rr.compact("Vout"))
                outs.append({"transfer": i, "index": len(outs), "value": str(val), "script": sc.hex()})
        eq(outs, v["outputs"], "outputs " + v["name"])
        eq((hs[0], hs[0] + 96), (v["anchor_height"], v["expiry_height"]), "bundle anchor height and expiry " + v["name"])   # 15.1: the first (lowest) entry
    elif k == "statement-differs":
        out = []; root, _, _ = node_digests(tree_from_json(v["tree"]), [hx(x) for x in v["lpis"]], v["auth_mode"], out)
        eq(root, hx(v["bstmt"]), "altered bstmt " + v["name"])
        base = next(x for x in load("bundle.json") if x.get("name") == v["base"] and x["kind"] == "bundle")
        eq(root != hx(base["bstmt"]), True, "altered statement differs " + v["name"])
    elif k == "leaf-binding":                    # 15.3, A.1, A.2 (S7, M1): lpi, E_A and E_B over pi; every 48-byte input bound on all 48 bytes
        def ea_in(pb):                           # A.1, 0.4 layout: 372 bytes
            x = pb[0:208] + pb[297:345] + pb[232:296] + pb[208:232] + pb[296:297] + f"YugenProofA-wallet-mode{pb[296]}-v1".encode()
            eq(len(x), 372, "E_A input length"); return x
        def eb(pb): x = pb[:297] + bytes(7) + pb[297:]; eq(len(x), 352, "E_B 44 words"); return x
        rows = [v["base"]] + v["altered"]
        for r_ in rows:
            pb = hx(r_["pi"]); eq(len(pb), 345, "pi length")
            eq(H(0x80, pb), hx(r_["lpi"]), "lpi " + r_["name"]); eq(ea_in(pb), hx(r_["e_a_input"]), "E_A input " + r_["name"])
            eq(hashlib.shake_256(ea_in(pb)).digest(32), hx(r_["e_a"]), "E_A " + r_["name"]); eq(eb(pb), hx(r_["e_b_words"]), "E_B " + r_["name"])
        b0 = hx(v["base"]["pi"])
        for r_ in v["altered"]:
            pb = hx(r_["pi"]); d = [i for i in range(345) if pb[i] != b0[i]]; eq(len(d), 1, "one byte altered " + r_["name"])
            off = {"anchor_root": 0, "cm_1": 112, "cm_2": 160, "reg_root": 297}[r_["name"].rsplit("-byte-", 1)[0]]
            eq(d[0] - off in (32, 47), True, "byte 32 or 47 of the field " + r_["name"])
            for f_ in ("lpi", "e_a", "e_b_words"): eq(r_[f_] != v["base"][f_], True, f_ + " binds " + r_["name"])
    elif k == "anchor-below-activation":         # 8.1, 15.6 B2 (SPEC-135): a table slot resolving only below activation is refused
        anchors, _, _, _ = dec_bundle(hx(v["encoding"])); eq([a[0] for a in anchors], v["slots"], "slots")
        eq(v["activation_height"], ACTIVATION_HEIGHT, "activation height")
        hs = [resolve(a[0], v["height"]) for a in anchors]
        eq("AnchorExpired" if None in hs else None, v["error"], "anchor resolution " + v["name"])
        def resolve_unbounded(slot, h):
            ha = (h - 1) // 16 * 16
            while ha >= 0 and 1 <= h - ha <= 96:
                if (ha // 16) % 256 == slot: return ha
                ha -= 16
        eq(resolve_unbounded(anchors[0][0], v["height"]), v["resolved_without_the_bound"], "slot without the activation bound")
    elif k == "deposit-script":                 # 15.5 since 0.5.4: a deposit in a bundle spends exactly a P2PKH or TX_PQPKH coin
        sc = hx(v["script"])
        ok_ = ((len(sc) == 25 and sc[:3] == b"\x76\xa9\x14" and sc[23:] == b"\x88\xac")
               or (len(sc) == 35 and sc[0] == 0x20 and sc[33] in (0x51, 0x52) and sc[34] == 0xc2))
        eq(ok_, v["accepted"], "deposit script " + v["name"]); nenv += 1
    elif k == "envelope":                       # 15.1 rule B1a since 0.5.4 (bundle), 7.9 rule 1a since 0.5.3 (leaf)
        f = v["fields"]; h = v["height"]
        def env_result():
            if v["tx"] == "bundle":
                anchors, _, _, _ = dec_bundle(hx(v["encoding"]))
                if f["vin"] or f["vout"]: return "Transparent"
                if f["shielded"]: return "Shielded"
                if f["lock_time"] != 0: return "LockTime"
                ha = resolve(anchors[0][0], h)
            else:
                t = dec_transfer_alone(hx(v["encoding"]))
                if t["vb"] == 0 and (f["vin"] or f["vout"]): return "Transparent"
                if f["shielded"]: return "Shielded"
                if f["vin"]: return "ok"             # the inputs' signatures cover lock time and expiry
                if f["lock_time"] != 0: return "LockTime"
                ha = resolve(t["slot"], h)
            if ha is None: return "Anchor"
            return "ok" if f["expiry_height"] == ha + 96 else "Expiry"
        eq(env_result(), v["result"], "envelope " + v["name"]); nenv += 1
    elif k == "fee":
        eq(str((BASE_FEE << v["fee_class"]) + (LEAF_PROOF_FEE if v["flags"] & 0x40 else 0)), v["fee"], "fee")
    elif k == "recursion-canary":                # 13.2.2
        claim = H(0x2b, le(v["branch_id"], 4) + bytes([v["network"], v["system"]]) + HV(0x41, hx(v["vout"])))
        pb = H(0x2a, b"") + bytes(64) + bytes(96) + bytes(24) + claim + bytes(32) + bytes([v["auth_mode"]]) + bytes(48)
        eq(len(pb), 345, "canary pi length")
        eq(pb, hx(v["pi_bytes"]), "canary pi"); lpi = H(0x80, pb); eq(lpi, hx(v["lpi"]), "canary lpi")
        eq(pb[48:80] == pb[80:112], True, "canary leaf fails PC-2")
        eq(H(0x85, bytes([0, v["auth_mode"]]) + le(1, 2) + HV(0x81, lpi) + H(0x8a, bytes(128)) + le(2, 4)), hx(v["bstmt"]), "canary bstmt")   # 0.5.1: three unclaimed records, four zero cells
    elif k == "tree-shape":                      # 15.2: the tree field alone, the shape 4/4/5 (0.4.9, SPEC-201)
        r = R(hx(v["tree_encoding"]))
        try:
            tree = dec_tree_field(r); eq(r.p, len(r.b), "tree length " + v["name"])
            eq((leaves(tree), proofs(tree), depth(tree)), (v["transfers"], v["proofs"], v["depth"]), "tree shape " + v["name"])
            check_tree(tree); got = "ok"
        except Reject as e: got = str(e)
        eq(got, v["result"], "tree-shape " + v["name"]); ntl += 1

# 15.6: rules B6 to B8, and 16.2
# 13.3.3 since 0.5.1 (SPEC-207, SPEC-209): provers' pay per proof, written from the text.
PROVER_PERMILLE, MINER_MIN_PERMILLE, PAY_FRAC_BITS = 600, 200, 16
WORK_A = [4, 9, 13, 17]                          # provisional: System A's proof of a node of k inputs
WORK_BI_S, WORK_BT_S, WORK_BI_M, WORK_BT_M = 35, 37, 41, 41   # provisional: System B's Internal and Top proof, sub-bundle and merge
def nslots(k): return 3 if k <= 2 else 4         # 15.2: A, I1, T for 1 or 2 inputs; A, I1, I2, T for 3 or 4
def slot_ids(n): return [0, 1, 3] if n == 3 else list(range(n))
def ptree(j):                                    # a tree as the vectors give it: ("sub", count, records) | ("merge", kids, records)
    if "sub" in j: t = ("sub", j["sub"]["count"], [hx(s) for s in j["sub"]["records"]])
    else: t = ("merge", [ptree(c) for c in j["merge"]], [hx(s) for s in j["records"]])
    k = t[1] if t[0] == "sub" else len(t[1])
    eq(len(t[2]), 0 if t[0] == "merge" and k == 1 else nslots(k), "record count of a node")
    return t
def pleaves(n): return n[1] if n[0] == "sub" else sum(pleaves(c) for c in n[1])
def pay_records(n, applied, out):                # nodes in preorder, slots in order; returns (L, F) of the node
    k = n[1] if n[0] == "sub" else len(n[1])
    i = len(out)
    out.extend([None] * len(n[2]))
    if n[0] == "sub":
        xs = [a for a in applied[:n[1]] if a is not None]; L, F = len(xs), sum(a[1] for a in xs)
    else:
        L = F = at = 0
        for c in n[1]:
            l_, f_ = pay_records(c, applied[at:], out); L += l_; F += f_; at += pleaves(c)
    for j, (slot, script) in enumerate(zip(slot_ids(len(n[2])), n[2])):
        if slot == 0: w = WORK_A[k - 1]
        elif slot in (1, 2): w = WORK_BI_S if n[0] == "sub" else WORK_BI_M
        else: w = WORK_BT_S if n[0] == "sub" else WORK_BT_M
        out[i + j] = dict(script=script, slot=slot, l=L, f=F, w=w, u=(w * F << PAY_FRAC_BITS) // L if L else 0)
    return L, F
def bundle_pay(tree, applied):
    recs = []; pay_records(tree, applied, recs)
    fees = sum(a[0] for a in applied if a is not None); pot = fees * PROVER_PERMILLE // 1000; U = sum(r["u"] for r in recs)
    for r in recs: r["pay"] = pot * r["u"] // U if U else 0
    return fees, pot, U, recs
def block_owed(pays):                            # P_s in first-paid order, with the bundle that pays first
    out = []
    for bi, (_, _, _, recs) in enumerate(pays):
        for r in recs:
            if not r["script"] or r["pay"] == 0: continue
            hit = next((o for o in out if o[0] == r["script"]), None)
            if hit: hit[1] += r["pay"]
            else: out.append([r["script"], r["pay"], bi])
    return out
def papplied(a): return [None if x is None else (int(x[0]), int(x[1])) for x in a]

MAX_MONEY = 2_100_000_000_000_000
# 15.6 B6 to B9 and, for a leaf, 7.9 rules 1a to 1c with 13.3.2 and 13.3.6, since 0.6.0 (free
# movement): no pool state refuses a bundle (B0), no withdrawal is above a window cap or classified,
# every output is spendable at once; S3 before the checks that need the inputs' coins and before the
# turnstile; the turnstile with rule DR (D the block's running debit); the cap for a leaf deposit.
# Since SPEC-235 (S2 as ycashd decides it): a coin is (value, spendable_from, height or None,
# coinbase, deposit_ok); a provably unspendable output (OP_RETURN first, or more than 10,000 bytes)
# is never created, a record output included; in a bundle a coinbase coin and a coin of the block
# itself are skipped; a coin that is not P2PKH or TX_PQPKH fails an applied deposit (DepositCoin).
def unspendable(script): return script[:1] == b"\x6a" or len(script) > 10_000
def utxo_out(k, v):
    d = dict(txid=k[0], index=k[1], value=str(v[0]), spendable_from=v[1])
    if v[2] is not None: d["height"] = v[2]
    if v[3]: d["coinbase"] = True
    if not v[4]: d["deposit_ok"] = False
    return d
def connect(pool, env, b, leaf=False, D=0):
    nfs = set(pool["nullifiers"]); utx = {(u["txid"], u["index"]): (int(u["value"]), u["spendable_from"], u.get("height"), u.get("coinbase", False), u.get("deposit_ok", True)) for u in pool["utxos"]}
    B = int(pool["balance"]); h, cap = env["h"], int(env["cap"])
    verd, fees, undo = [], [], dict(applied=[], nullifiers=[], spent=[], created=[]); oi = 0; ncm = 0; skipped = 0
    if not b["transfers"]: return "Malformed"
    for i, t in enumerate(b["transfers"]):
        first = oi; outs = [int(x) for x in t["vout"]]; oi += len(outs)
        fee, vin_, vout_ = int(t["fee"]), int(t["vb_in"]), int(t["vb_out"])
        if (vin_ > 0 and vout_ > 0) or (vin_ > 0) != bool(t["vin"]) or t["nf_1"] == t["nf_2"]: return "Malformed"   # B1; a leaf: rules 1a, 1b (no input in a withdrawal)
        if vin_ == 0 and sum(outs) != vout_: return "Malformed"                 # B1; a leaf: rule 1b (SPEC-219), and no output without a value balance
        skip = None
        if t["nf_1"] in nfs or t["nf_2"] in nfs: skip = "SkipNullifier"         # S1
        coins = [utx.get((x["txid"], x["index"])) for x in t["vin"]]
        if skip is None and any(c is None or c[1] > h for c in coins): skip = "SkipInput"   # S2
        if skip is None and not leaf and any(c[3] or (c[2] is not None and c[2] >= h) for c in coins): skip = "SkipInput"   # S2, a bundle: coinbase, same block
        d = vout_ - vin_ + fee; after = B - d
        if skip is None and vin_ > 0 and not leaf and after > cap: skip = "SkipCap"         # S3
        if skip:
            if leaf: return f"Leaf({skip})"
            verd.append(skip); fees.append(None); skipped += fee; continue
        if vin_ > 0:
            if not leaf and not all(c[4] for c in coins): return f"DepositCoin({i})"   # B6, the coin's script (15.5)
            if not all(x["sig_ok"] for x in t["vin"]): return f"Signature({i})"
            if sum(c[0] for c in coins) != vin_ + sum(outs): return f"DepositBalance({i})"   # B6; a leaf: rule 1c (SPEC-220)
        if not (0 <= after <= MAX_MONEY) or not (-MAX_MONEY <= D + d <= MAX_MONEY): return f"Turnstile({i})"
        if vin_ > 0 and leaf and after > cap: return "Leaf(SkipCap)"            # 13.3.6: bad-yugen-value-cap
        nfs |= {t["nf_1"], t["nf_2"]}; undo["nullifiers"] += [t["nf_1"], t["nf_2"]]; ncm += 2; B = after; D += d
        for x in t["vin"]: del utx[(x["txid"], x["index"])]; undo["spent"].append([x["txid"], x["index"]])
        scripts = [hx(x) for x in t.get("vout_scripts", [])]
        for j, val in enumerate(outs):
            if scripts and unspendable(scripts[j]): continue
            utx[(b["txid"], first + j)] = (val, h, h, False, deposit_ok(scripts[j]) if scripts else True); undo["created"].append([b["txid"], first + j])
        undo["applied"].append(i); fees.append((fee, int(t["class_fee"]))); verd.append("Applied")
    if not undo["applied"]: return "NoneApplied"
    tot, pot, U, recs = bundle_pay(tree_from_json(b["tree"]), fees)
    owed = sum(r["pay"] for r in recs if r["script"])
    after = dict(nullifiers=sorted(nfs), commitments=str(int(pool["commitments"]) + ncm), balance=str(B),
                 utxos=[utxo_out(k, v) for k, v in sorted(utx.items())])
    undo["commitments"] = str(ncm)
    return dict(verdicts=verd, fees=str(tot), skipped_fees=str(skipped), pot=str(pot), u_total=str(U), owed=str(owed), miner=str(tot - owed), undo=undo, pool_after=after, D=D,
                records=[dict(script=r["script"].hex(), slot=r["slot"], l=r["l"], f=str(r["f"]), w=r["w"], u=str(r["u"]), pay=str(r["pay"])) for r in recs])

def weight(overhead, txs, R=LEAF_RESERVE, pmax=(LEAF_PROOF_MAX_A, LEAF_PROOF_MAX_B), RB=LEAF_BYTES_RESERVE):
    W, PMAX, BMAX = 4_000_000, 1_835_008, 2_000_000
    w = lambda t: t["bytes"] + sum(t["proofs"])
    leafish = lambda t: t["kind"] in ("Leaf", "ClaimA", "ClaimB")
    heavy = [t for t in txs if t["kind"] in ("Bundle", "RecursionClaim")]           # W-2: recursion claims count with bundles
    if any(p > PMAX for t in txs for p in t["proofs"]): return "ProofSize"
    if overhead + sum(t["bytes"] for t in txs) > BMAX: return "BlockBytes"
    if overhead + sum(w(t) for t in txs) > W: return "Weight"
    if any(leafish(t) and w(t) > R for t in txs): return "LeafWeight"
    if any(leafish(t) and t["bytes"] > RB for t in txs): return "LeafBytes"      # W4 since 0.3.1
    if pmax:                                                                     # W4 since 0.3.4: per system
        for t in txs:
            pr = {"Leaf": t["proofs"][:2], "ClaimA": t["proofs"][:1], "ClaimB": [None] + t["proofs"][:1]}.get(t["kind"])
            if pr is None: continue
            if len(pr) > 0 and pr[0] is not None and pr[0] > pmax[0]: return "LeafProofA"
            if len(pr) > 1 and pr[1] > pmax[1]: return "LeafProofB"
    if sum(w(t) for t in heavy) > W - R: return "BundleWeight"
    if sum(t["bytes"] for t in heavy) > BMAX - RB: return "BundleBytes"                   # W5 since 0.3.1 (W-1)
    return "ok"

# 13.3.2, 13.3.6 since 0.6.0: a block of leaf transfers and bundles in order, with the block's running
# debit D carried from one item to the next; nothing changes when an item is invalid.
def block_connect(st, env, items):
    st = json.loads(json.dumps(st)); D = fees = skipped = 0
    for i, it in enumerate(items):
        b = it["bundle"] if "bundle" in it else dict(txid=it["leaf"]["txid"], tree={"sub": {"count": 1, "records": ["", "", ""]}}, transfers=[it["leaf"]["transfer"]])
        r = connect(st, env, b, leaf="leaf" in it, D=D)
        if isinstance(r, str): return f"Item({i}, {r})"
        st = r["pool_after"]; D = r["D"]; fees += int(r["fees"]); skipped += int(r["skipped_fees"])
    return st, D, fees, skipped

nc = nonce = nshape = nmade = 0
shapes = set()
for v in load("bundle_rules.json"):
    if v["kind"] == "connect":
        if "made_by" in v:                       # SPEC-235: the block that created the coins, then the pool it left
            m = block_connect(v["made_by"]["pool"], v["made_by"]["env"], v["made_by"]["items"])
            eq(m[0] if not isinstance(m, str) else m, v["pool"], "connect made_by " + v["name"]); nmade += 1
        got = connect(v["pool"], v["env"], v["bundle"])
        if isinstance(got, str): eq({"invalid": got}, v["result"], "connect " + v["name"])
        else:
            eq(None, v["result"].get("invalid"), "connect " + v["name"])
            for key in ("verdicts", "fees", "skipped_fees", "pot", "u_total", "records", "owed", "miner", "pool_after"): eq(got[key], v["result"][key], f"connect {v['name']}: {key}")
            for key in ("applied", "nullifiers", "commitments", "spent", "created"): eq(got["undo"][key], v["result"]["undo"][key], f"undo {v['name']}: {key}")
            eq(int(got["miner"]) >= 0, True, "payouts within fees")
        nc += 1
    elif v["kind"] == "block-sequence":
        st, stack = v["start"], []
        for step in v["steps"]:
            if step["op"] == "connect":
                r = block_connect(st, step["env"], step["items"])
                if isinstance(r, str): eq(r, step["result"].get("invalid"), "block " + v["name"])
                else:
                    eq(None, step["result"].get("invalid"), "block " + v["name"])
                    eq(dict(balance=st["balance"]), step["result"]["undo"], "block undo " + v["name"])
                    eq(int(st["balance"]) - r[1], int(r[0]["balance"]), "the balance falls by the running debit " + v["name"])
                    stack.append(st); st = r[0]
                    eq([str(r[1]), str(r[2]), str(r[3])], [step["result"]["running_debit"], step["result"]["fees"], step["result"]["skipped_fees"]], "block " + v["name"])
            else: st = stack.pop()
            eq(st, step["result"]["chain_after"], f"block state {v['name']}")
        nc += 1
    elif v["kind"] == "leaf-connect":            # 7.9 rules 1b, 1c since 0.6.0 (SPEC-219, SPEC-220)
        got = connect(v["pool"], v["env"], dict(txid=v["txid"], tree={"sub": {"count": 1, "records": ["", "", ""]}}, transfers=[v["transfer"]]), leaf=True)
        if isinstance(got, str): eq({"invalid": got}, v["result"], "leaf " + v["name"])
        else: eq(dict(fees=got["fees"], pool_after=got["pool_after"]), v["result"], "leaf " + v["name"])
        nc += 1
    elif v["kind"] == "bundle-once":             # 15.6 rule B1b since 0.6.0 (SPEC-234): a bundle txid mined once
        W_ONCE = ANCHOR_WINDOW - 1; eq(v["window"], W_ONCE, "B1b window")
        h, seen, bad = v["h"], [], None
        near = {x for e in v["chain"] if h - W_ONCE <= e["height"] and e["height"] <= h - 1 for x in e["txids"]}
        for i, tx in enumerate(v["block"]):
            if tx["bundle"] and (tx["txid"] in seen or tx["txid"] in near): bad = i; break
            seen.append(tx["txid"])
        eq(["ok" if bad is None else "bad-yugen-bundle-duplicate", bad], [v["result"], v["index"]], "bundle once " + v["name"])
        nonce += 1
    elif v["kind"] == "block-shape":             # 15.6 "Mined once": the Merkle-mutation guard before B1b (CVE-2012-2459)
        def merkle(ids, every=False):            # SHA-256d of each pair, an odd level pairs its last node with itself
            lv, mut = list(ids), False
            while len(lv) > 1:
                n = len(lv)
                if every: mut |= any(lv[i] == lv[i + 1] for i in range(0, n - 1, 2))
                elif n % 2 == 0 and lv[n - 2] == lv[n - 1]: mut = True   # ycashd: the last two nodes of an even level
                lv = [hashlib.sha256(hashlib.sha256(lv[i] + lv[min(i + 1, n - 1)]).digest()).digest() for i in range(0, n, 2)]
            return (lv[0] if lv else bytes(32)), mut
        ids = [hx(tx["txid"]) for tx in v["block"]]
        root, mut = merkle(ids)
        same = next((k for k in range(1, len(ids)) if merkle(ids[:k])[0] == root), None)
        prior, bad = set(), None                 # B1b clause (a); the vector has no chain
        for i, tx in enumerate(v["block"]):
            if tx["bundle"] and tx["txid"] in prior: bad = i; break
            prior.add(tx["txid"])
        cls, why = (("invalid, body-replaceable", "bad-txns-duplicate") if mut else ("invalid, hash-level", "bad-yugen-bundle-duplicate") if bad is not None
                    else ("valid-shape", None))
        eq([root.hex(), mut, merkle(ids, True)[1], None if same is None else v["block"][:same], "ok" if bad is None else "bad-yugen-bundle-duplicate", bad, cls, why],
           [v["merkle_root"], v["mutated"], v["mutated_every_pair"], v["same_root_as"], v["b1b"], v["b1b_index"], v["class"], v["reason_ycashd"]], "block shape " + v["name"])
        if mut: eq(merkle(ids, True)[1], True, "the every-pair test flags what ycashd flags " + v["name"])
        shapes.add(cls); nshape += 1
    elif v["kind"] == "weight":
        eq(weight(v["overhead"], v["txs"]), v["result"], "weight " + v["name"])
    elif v["kind"] == "leaf-size":                                   # 16.2 since 0.3.4 (SPEC-132)
        eq([v["leaf_proof_max_a"], v["leaf_proof_max_b"], v["leaf_bytes_reserve"], v["leaf_reserve"], v["leaf_reserve_0_3_4"]],
           [LEAF_PROOF_MAX_A, LEAF_PROOF_MAX_B, LEAF_BYTES_RESERVE, LEAF_RESERVE, reserve(*L034)], "derived leaf limits")
        eq(weight(v["overhead"], v["txs"]), v["result"], "leaf size " + v["name"])
        eq(weight(v["overhead"], v["txs"], R=1_150_000, pmax=None, RB=17_456), v["result_0_3_3"], "leaf size under 0.3.3 " + v["name"])
        eq(v["leaf_reserve_0_3_3"], 1_150_000, "0.3.3 constant")
        eq(weight(v["overhead"], v["txs"], R=reserve(*L034), pmax=L034[:2], RB=L034[2]), v["result_0_3_4"], "leaf size under 0.3.4 " + v["name"])
eq(nonce > 0, True, "bundle_rules.json holds bundle-once vectors (B1b)")
eq(shapes, {"valid-shape", "invalid, hash-level", "invalid, body-replaceable"}, "bundle_rules.json holds block-shape vectors of every class")

# 13.3.12 and 16.2 W5 since 0.5.0 (SPEC-204, SPEC-205): the coinbase record run and W5's coinbase term
def block_run(v):
    pays = [bundle_pay(tree_from_json(b_["tree"]), papplied(b_["applied"])) for b_ in v["bundles"]]
    F = sum(x[0] for x in pays); owed = block_owed(pays)
    vals = [o[1] for o in owed]                  # since 0.6.0 (SPEC-230): v_s = P_s, unscaled; the whole of F is fee income
    cbw = [0] * len(pays)
    for o, y in zip(owed, vals):
        if y > 0: cbw[o[2]] += 9 + len(o[0])
    run = [[o[0].hex(), str(y)] for o, y in zip(owed, vals) if y > 0]
    eq([str(F), [[o[0].hex(), str(o[1]), o[2]] for o in owed], [str(y) for y in vals], str(F - sum(vals)), run, cbw],
       [v["fees"], v["owed"], v["values"], v["miner_income"], v["run"], v["coinbase_weight"]], "block run " + v["name"])
    eq(sum(vals) * 1000 <= F * 600 and "kf_block" not in v, True, "the includer keeps at least 400 permille of the applied fees; no budget")
    return run
def check_cb(outputs, run):
    if len(run) > RECORD_RUN_MAX: return "RecordsTooMany"
    if len(outputs) < len(run): return "RecordsMissing"
    for i, (o, r) in enumerate(zip(outputs[len(outputs) - len(run):], run)):
        if o[1] != r[0] or o[0] != r[1]: return f"RecordOutput({i})"
    return "ok"
runs, ncb = {}, 0
for v in load("coinbase.json"):
    if v["kind"] == "coinbase-run": runs[v["name"]] = block_run(v)
    elif v["kind"] == "run-cap":                 # 13.3.12 since 0.5.1: entry i is the P2SH script over LE32(i) || 0^16, value 1
        run = [[(b"\xa9\x14" + le(i, 4) + bytes(16) + b"\x87").hex(), "1"] for i in range(v["entries"])]
        eq(v["record_run_max"], RECORD_RUN_MAX, "RECORD_RUN_MAX")
        eq(check_cb([["1", r[0]] for r in run], run), v["result"], "run cap " + v["name"])
    else:
        sig = hx(v["script_sig"]); i = sig.find(b"\x31YED!")
        if i >= 0: eq(sig[i + 5], 2, "a v2 quote tag in the scriptSig")       # read by nobody here: no consensus field in the scriptSig
        eq(check_cb(v["outputs"], runs[v["run_of"]]), v["result"], "coinbase " + v["name"])
    ncb += 1
for v in load("weight.json"):
    if v["kind"] == "sizing": eq(v["addresses"] * (9 + {"tx_pqpkh": 35, "p2pkh": 25, "p2sh": 23}[v["script"]]), v["coinbase_bytes"], "sizing")
    elif v["kind"] == "record-count":            # 16.2 since 0.5.1: the record counts behind the sizing rows
        nodes = recs = 0; width = v["payments"]
        while True:
            lv = [min(4, width - 4 * i) for i in range(-(-width // 4))]
            nodes += len(lv); recs += sum(3 if k <= 2 else 4 for k in lv); width = len(lv)
            if width == 1: break
        full_nodes = sum(4 ** i for i in range(6))
        eq([nodes, recs, full_nodes, 4 * full_nodes], [v["jobs"], v["records"], v["full_tree_record_nodes"], v["full_tree_records"]], "record counts")
        eq([nodes, recs, 4 * full_nodes], [502, 2005, RECORD_RUN_MAX], "502 jobs, 2,005 records, 5,460 a full tree")
    elif v["kind"] == "capacity":                # 16.2 since 0.5.1 (SPEC-213), computed: one full-arity bundle in W5 with the payee table
        def shape(N):                            # nodes and records of the tree of N transfers built bottom-up in groups of four
            w = [min(4, N - 4 * i) for i in range(-(-N // 4))]; nodes = len(w); recs = sum(3 if k <= 2 else 4 for k in w)
            while len(w) > 1:
                w = [min(4, len(w) - 4 * i) for i in range(-(-len(w) // 4))]; nodes += len(w); recs += sum(0 if k == 1 else 3 if k == 2 else 4 for k in w)
            return nodes, recs
        def size(N, P):                          # transfers, the tree field (table and nodes with 2-byte records), the run
            nodes, recs = shape(N); P = min(P, recs)
            return 232 * N + 2 + 36 * P + 2 * nodes + 2 * recs + 44 * P
        room = 4_000_000 - LEAF_RESERVE - v["root_proof_a"] - v["root_proof_b"]
        maxn = lambda P: max(n for n in range(1, 4097) if size(n, P) <= room)
        eq([room, size(4096, 0), size(4096, 40), max((p_ for p_ in range(5461) if size(4096, p_) <= room), default=None), maxn(40), maxn(10**9), size(1500, 40), size(1500, 10**9)],
           [v["room"], v["full_tree_unclaimed"], v["full_tree_40_payees"], v["full_tree_max_payees"], v["transfers_40_payees"], v["transfers_all_fresh"], v["n1500_40_payees"], v["n1500_all_fresh"]], "capacity")
        eq([v["full_tree_max_payees"], v["transfers_40_payees"], v["transfers_all_fresh"]], [None, 3619, 2499], "capacity figures (0.5.2: the full tree does not fit)")
    elif v["kind"] == "w5-coinbase": block_run(v)
    elif v["kind"] == "w5":
        eq("ok" if int(v["bundle_weight"]) + sum(v["coinbase_terms"]) <= int(v["limit"]) else "BundleWeight", v["result"], "w5 " + v["name"])
        eq(int(v["limit"]), 4_000_000 - LEAF_RESERVE, "W5 limit")
    ncb += 1
eq(sorted(x["coinbase_bytes"] for x in load("weight.json") if x["kind"] == "sizing" and x["script"] == "tx_pqpkh"), [1_760, 88_220, 240_240], "PQ sizing")

# 17: host indexes
def HN(level, kids):                             # §3.1 since 0.4 (SPEC-134): the framed node call of the note tree T1
    c = [kids[48 * j:48 * j + 48] for j in range(4)]; assert len(kids) == 192
    return H(0x21, bytes([level]) + bytes(11) + c[0] + c[1] + bytes(24) + c[2] + c[3])
def blen(sl): return -(-4 * sl // 64) * 64       # §17 since 0.4: four slots padded to a multiple of 64 bytes (256 or 320)
def bidx(kind, i, slc, tag, page, n):
    return int.from_bytes(H(0x90, bytes([kind, i]) + le(slc, 4) + tag.ljust(8, b"\0") + le(page, 2))[:8], "little") % n
def scan(table, kind, slc, tag, page, n, stash, sl):
    out = []
    for b in dict.fromkeys([bidx(kind, 0, slc, tag, page, n), bidx(kind, 1, slc, tag, page, n)] + list(range(n, n + stash))):
        for k in range(4):
            slot = table[blen(sl) * b + sl * k:blen(sl) * b + sl * (k + 1)]
            if slot[len(tag)] != 0 and slot[:len(tag)] == tag: out.append(slot)
    return out
nh = 0
for v in load("host_index.json"):
    k = v["kind"]; nh += 1
    if k == "itag-slot":
        eq(hx(v["itag"]) + bytes([v["count"]]) + le(int(v["position"]), 5) + bytes([v["j"]]) + hx(v["nf_1"]) + hx(v["iamt"]) + bytes(7), hx(v["slot"]), "itag slot")
    elif k == "otag-slot":
        eq(hx(v["otag"]) + bytes([v["count"]]) + le(int(v["position"]), 5) + hx(v["cm"]) + hx(v["orec"]) + bytes(6), hx(v["slot"]), "otag slot")
    elif k == "itag-slice":                      # 17.1 since 0.4.4 (SPEC-176, L-1): every slot in position order, served whole
        sl = hx(v["slots"]); eq(v["slot_len"], 60, "itag slot length"); eq(len(sl) % 60, 0, "whole slots")
        slots = [sl[60 * i:60 * i + 60] for i in range(len(sl) // 60)]
        pos = [int.from_bytes(x[7:12], "little") for x in slots]; eq(pos, sorted(set(pos)), "slots in position order, one per output")
        eq([x[6] for x in slots], [1] * len(slots), "count byte 1 in every slot"); eq([x[53:] for x in slots], [bytes(7)] * len(slots), "slot padding")
        rk, a = hx(v["request_k"]), le(v["asset"], 4); found = []
        slim = b"".join(x[:6] + NJ(x[13:45], x[12:13]) for x in slots)          # 17.1 since 0.4.5 (SPEC-184): the slim slice, 14 bytes a slot
        eq([v["slim_entry_len"], hx(v["slim"])], [14, slim], "slim slice"); eq(HV(0x94, slim), hx(v["slim_hash"]), "H_slim of the slim slice (m-2)")
        for o in range(len(slim) // 14):                                        # 9.3 since 0.4.5: the scan reads the slim layer alone
            e = slim[14 * o:14 * o + 14]
            if e[:6] == PRF(0x33, rk, a + e[6:])[:6]:
                x = slots[o]; nf, j = x[13:45], x[12:13]                        # the fetched slot: only now are nf_1, j and iamt read
                found.append({"offset": o, "position": str(int.from_bytes(x[7:12], "little")), "v": str(int.from_bytes(bytes(p ^ q for p, q in zip(x[45:53], PRF(0x34, rk, a + nf + j)[:8])), "little"))})
        eq(found, v["found"], "holder scan of the slim slice")
        accept = ACCEPT
        e0 = hx(v["matched_entry"]); eq(e0, slim[14 * found[0]["offset"]:14 * found[0]["offset"] + 14], "matched entry")
        for f in v["fetched"]: eq(accept(hx(f["slot"]), e0, int(f["position"])), f["accepted"], "fetched slot " + f["name"])
        eq([f["name"] for f in v["fetched"] if f["accepted"]], ["genuine"], "only the genuine slot is accepted")
        tags = [x[:6] for x in slots if str(int.from_bytes(x[7:12], "little")) in {f["position"] for f in found}]
        eq(len(tags) >= 2 and len(set(tags)) == len(tags), True, "a request paid more than once, every tag distinct")
    elif k == "sync-queries":                    # 17.8 since 0.4.4 (SPEC-177, L-2): a fixed count per sync, real or cover, oldest first, the rest carried
        eq(v["count"], {"path": 8, "address": 2}[v["name"].split("-")[0]], "SYNC_PATH_QUERIES / SYNC_ADDR_QUERIES")
        u = list(dict.fromkeys(v["pending"])); c = v["count"]
        eq([v["queries"], v["carry"]], [u[:c] + ["cover"] * (c - len(u[:c])), u[c:]], "sync queries " + v["name"]); eq(len(v["queries"]), c, "fixed count")
    elif k == "slot-flood":                      # 17.8 since 0.4.5 (SPEC-186, M-2): a holder of k floods with matching tags and wrong cm
        rk, a = hx(v["request_k"]), le(v["asset"], 4); cr = []
        for c in v["cases"]:
            x = hx(c["slot"]); nf, j = x[13:45], x[12:13]; e = x[:6] + NJ(nf, j)
            eq([hx(c["slim_entry"]), e[:6] == PRF(0x33, rk, a + e[6:])[:6]], [e, c["slim_match"]], "flood slot matches under k")
            val = int.from_bytes(bytes(p ^ q for p, q in zip(x[45:53], PRF(0x34, rk, a + nf + j)[:8])), "little")
            cm = H(0x14, a + le(val, 8) + hx(v["auth_d"]) + hx(v["nkc_d"]) + H(0x16, nf + j) + PRF(0x17, rk, a + nf + j)); eq(cm, hx(c["recomputed_cm"]), "flood recomputed cm")
            eq(cm == hx(c["committed_cm"]), c["credited"], "credited only if cm is the committed one"); cr.append(c["credited"])
        eq([all(c["slim_match"] for c in v["cases"]), cr.count(True)], [True, 1], "every flood slot matches, one genuine credited")
    elif k == "slot-queries":                    # 17.8 since 0.4.5 (SPEC-184, SPEC-186): fixed count; requests in turn, oldest first within one; flood flagged
        c = v["count"]; eq([c, v["flood_bound"]], [4, 16], "SYNC_SLOT_QUERIES, SLOT_FLOOD_BOUND")
        u = list(dict.fromkeys((p["request"], p["index"]) for p in v["pending"])); rq = list(dict.fromkeys(r for r, _ in u))
        qs = [[x for x in u if x[0] == r] for r in rq]; ch = []
        for rnd in range(max([len(q) for q in qs] + [0])):
            for q in qs:
                if len(ch) < c and len(q) > rnd: ch.append(q[rnd])
        eq(v["queries"], [x[1] for x in ch] + ["cover"] * (c - len(ch)), "slot queries " + v["name"]); eq(len(v["queries"]), c, "fixed slot count")
        eq([(p["request"], p["index"]) for p in v["carry"]], [x for x in u if x not in ch], "slot carry " + v["name"])
        eq(v["flagged"], [r for r, q in zip(rq, qs) if len(q) > v["flood_bound"]], "flooded requests " + v["name"])
        if v["name"].startswith("slot-flooded"):     # S-3 (SPEC-194): the flood takes one slot; the others share the other count - 1
            eq([v["flagged"], sum(1 for x in ch if x[0] != 1)], [[1], min(sum(1 for x in u if x[0] != 1), c - 1)], "a flooded request leaves count - 1 slots to the others")
    elif k == "slot-window":                     # 17.8 since 0.4.5 (SPEC-185, M-1): nine slices t-8..t, one database indexed by global position
        t = v["sync_day"]; eq([v["first_slice"], v["last_slice"]], [max(t - 8, 0), t], "slot window"); sz = [int(x) for x in v["slice_sizes"]]
        eq(len(sz), v["last_slice"] - v["first_slice"] + 1, "window slices"); w = v["slice"] - v["first_slice"]
        eq([int(v["index"]), int(v["domain"])], [sum(sz[:w]) + int(v["offset"]), sum(sz)], "window index")
    elif k == "sync-order":                      # 17.8 item 3 since 0.4.5 (SPEC-188, models P-1): queries first, for needs pending at the session's start
        eq(v["order"], ["path-queries", "address-queries", "slot-queries", "bucket-lists", "downloads"], "session order: every query before any download")
        u = list(dict.fromkeys(v["pending_at_start"])); c = v["count"]
        eq(v["queries"], u[:c] + ["cover"] * (c - len(u[:c])), "session queries " + v["name"])
        eq(v["next_pending"], list(dict.fromkeys(u[c:] + v["found_during"])), "needs found during the session wait " + v["name"])
    elif k == "addr-slots":                      # 17.8 item 2 since 0.4.5 (SPEC-190, models P-3): a fixed count of bucket lists per epoch
        c = v["slots"]; eq(c, 4, "SYNC_ADDR_SLOTS"); o = v["own"]
        eq([v["lists"], v["rotated"]], [o[:c] + ["cover"] * (c - len(o[:c])), o[c:]], "bucket lists " + str(o))
    elif k == "post-session":                    # 17.8 item 6 since 0.4.5 (SPEC-189, models P-2, P-4): posts in their own session, at an independent time
        eq([v["in_sync_session"], v["fresh_transport_keys"], v["anonymising_transport"], v["window"]], [False, True, "required", 16], "post session " + v["message"])
        eq(v["send_height"], v["ready_height"] + v["draw"] % v["window"], "post time " + v["message"])
    elif k == "backlog-delay":                   # 17.8 item 3 since 0.4.5 (SPEC-191, models P-5): ceil((B + 1) / count) syncs
        w = -(-(v["backlog"] + 1) // v["count"]); eq([v["wait_syncs"], v["wait_blocks"]], [w, 16 * w], "backlog wait")
        eq(v["warn"], v["expiry_in_syncs"] < w, "warn when the expiry comes before the wait ends (expiry < wait, SPEC-195)")
    elif k == "answer-checks":                   # 17.1, 17.8 item 3 since 0.4.6 (SPEC-192, models S-1): every answer, real or cover, checked by one rule
        sl = hx(v["slots"]); slots = [sl[60 * i:60 * i + 60] for i in range(len(sl) // 60)]; rs = []
        for c in v["cases"]:
            for a in c["answers"]:
                o = a["offset"]; e = slots[o][:6] + NJ(slots[o][13:45], slots[o][12:13])
                eq(hx(a["slim_entry"]), e, "slim entry at the answer's index"); eq(int(a["position"]), int.from_bytes(slots[o][7:12], "little"), "answer position")
                eq(ACCEPT(hx(a["slot"]), e, int(a["position"])), a["passed"], "answer check " + c["name"])
            eq(c["reaction"], REACT(all(a["passed"] for a in c["answers"])), "session reaction " + c["name"]); rs.append(c)
        eq([c["name"] for c in rs if not all(a["passed"] for a in c["answers"]) and any(not a["real"] for a in c["answers"] if not a["passed"])] != [], True, "a failing cover answer is in the vectors")
        eq(len({json.dumps(c["reaction"], sort_keys=True) for c in rs if not all(a["passed"] for a in c["answers"])}), 1, "one reaction whichever answer failed")
    elif k == "answer-reaction":                 # 17.8 item 3 since 0.4.6 (SPEC-192, models S-1): slot, path and address answers alike
        eq(v["reaction"], REACT(all(a["passed"] for a in v["answers"])), "reaction " + v["name"])
    elif k == "flood-wait":                      # 17.8 item 3 since 0.4.6 (SPEC-194, models S-3): others wait at most ceil(R / (count - 1)) syncs
        c, r = v["count"], v["others"]; pend = [(1, i) for i in range(v["flood_matches"])] + [(2 + n, 10 ** 6 + n) for n in range(r)]; syncs = 0
        while any(x[0] != 1 for x in pend):
            rq = list(dict.fromkeys(x[0] for x in pend)); qs = [[x for x in pend if x[0] == q] for q in rq]; ch = []
            for rnd in range(max(len(q) for q in qs)):
                for q in qs:
                    if len(ch) < c and len(q) > rnd: ch.append(q[rnd])
            eq(sum(1 for x in ch if x[0] != 1), min(sum(1 for x in pend if x[0] != 1), c - 1), "the flood takes one slot a round, the others share count - 1")
            pend = [x for x in pend if x not in ch]; syncs += 1
        eq([v["syncs_until_others_served"], v["bound"]], [syncs, -(-r // (c - 1))], "others' wait behind a flood")
    elif k == "addr-root":                       # 17.5 since 0.4.7 (SPEC-196, models S-5): the address records under a root both hosts publish
        eq([v["depth"], v["record_max"], v["entry_len"]], [24, 2468, 32 + 2 + 2468 + 32 * 24], "address tree depth, record and entry lengths")
        eq(ALOCS(hx(v["locs_prev"]), [hx(x) for x in v["appended"]]), hx(v["locs"]), "locs: H_alocs(prev || appended locators)")
        eq(v["empty_leaf_is_zero"], True, "unused index: leaf of 32 zero bytes")
        eq(ATOP([hx(x) for x in v["leaves"]]), hx(v["top"]), "address tree top")
        eq(H(0x98, le(v["height"], 4) + le(v["n"], 4) + hx(v["top"]) + hx(v["locs"])), hx(v["root"]), "aroot = H_aroot(LE32(h) || LE32(n) || top || locs)")
    elif k == "addr-answer":                     # 17.8 item 3 since 0.4.7 (SPEC-196, models S-5): every address answer checked against the root, one reaction
        oks = []
        for a in v["answers"]:
            p = ACHECK(hx(a["entry"]), a["index"], v["height"], v["n"], hx(v["locs"]), hx(v["root"])) if v["roots_agree"] else None
            eq(p is not None, a["passed"], "address answer check " + v["name"])
            want = H(0x63, hx(a["short"])) if a["real"] else None
            oc = "fault" if p is None or (want is not None and p[0] != want) else "discarded" if want is None else "resolved" if a["opens"] else "record-invalid"
            eq([a["outcome"], a["retry"]], [oc, a["real"] and oc == "fault"], "address outcome " + v["name"]); oks.append(oc != "fault")
        eq(v["reaction"], REACT(all(oks)), "address session reaction " + v["name"])
    elif k == "addr-catch-up":                   # 17.5, 17.8 item 2 since 0.4.8 (SPEC-199, models S-7): n at every missed boundary from both hosts, the chain rebuilt per boundary
        ca, cb, n0, app = v["counts_a"], v["counts_b"], v["n_prev"], [hx(x) for x in v["appended"]]; at, lc, got = n0, hx(v["locs_prev"]), []
        bad = ca != cb or not ca
        for n in ([] if bad else ca):
            if n < at or n > n0 + len(app): bad = True; break
            lc = ALOCS(lc, app[at - n0:n - n0]); got.append(lc); at = n
        bad = bad or at != n0 + len(app)
        eq([v["fault"], v["locs"]], [bad, None if bad else [x.hex() for x in got]], "catch-up chain per boundary " + v["name"])
        eq(v["bytes_per_boundary_per_host"], 4, "LE32(n) per missed boundary per host")
        if not bad:
            eq(H(0x98, le(v["height"], 4) + le(ca[-1], 4) + hx(v["top"]) + got[-1]).hex(), v["root"], "catch-up root over the rebuilt locs_h " + v["name"])
            eq(len(ca) == 1 or ALOCS(hx(v["locs_prev"]), app) != got[-1], True, "one hash over the delta differs after several boundaries")
    elif k == "addr-cover-range":                # 17.8 item 3 since 0.4.8 (SPEC-200, models S-8): covers uniform in [0, n_h); none at all while n_h = 0
        n, c, u = v["n"], v["count"], list(dict.fromkeys(v["pending"])); dr = [int(x) for x in v["draws"]]
        exp = [] if n == 0 else u[:c] + [dr[j] % n for j in range(c - len(u[:c]))]
        eq([v["indices"], v["address_check"]], [exp, n > 0], "address query indices " + v["name"]); eq(all(0 <= i < n for i in v["indices"]), True, "indices below n_h")
    elif k == "flood-rounds":                    # 17.8 item 3 since 0.4.7 (SPEC-197, models S-6): the flood takes one slot a round, ceil(count / (R + 1)) a sync
        c, r, m = v["count"], v["others"], v["matches_each"]; qs = [[0] * 200] + [[1] * m for _ in range(r)]; ch = []
        for rnd in range(max(len(q) for q in qs)):
            for n, q in enumerate(qs):
                if len(ch) < c and len(q) > rnd: ch.append(n)
        f = ch.count(0); eq([v["flood_slots"], v["other_slots"], v["flood_bound"]], [f, len(ch) - f, -(-c // (r + 1))], "flood rounds R=%d m=%d" % (r, m))
        eq(v["others_fill"], m >= -(-c // (r + 1)), "others fill every round"); eq(not v["others_fill"] or f == -(-c // (r + 1)), True, "flood slots = ceil(count / (R + 1)) while the others fill")
    elif k == "flood-recovery":                  # 17.8 items 3, 4 since 0.4.6 (SPEC-193, models S-2): a full restore, never a partial one
        d = v["dropped_slices"]; eq([v["slot_queries_outside_window"], v["restore_slot_bytes"]], [False, 60], "recovery by restore of full slots")
        eq([v["recovery"], v["restore_slices"]], [["none", None], ["full-restore", [v["activation_slice"], v["tip_slice"]]]][bool(d)], "dropped matches recovered by a full restore")
    elif k == "tag-table":
        n, st, sl, tl, kind, slc = v["buckets"], v["stash"], v["slot_len"], v["tag_len"], v["table_kind"], v["slice"]
        main, ovf = hx(v["main"]), hx(v["overflow"]); eq(len(main), blen(sl) * (n + st), "table length")
        for lk in v["lookups"]:
            tag = hx(lk["tag"]); eq([bidx(kind, 0, slc, tag, 0, n), bidx(kind, 1, slc, tag, 0, n)], [lk["bucket_0"], lk["bucket_1"]], "bucket index")
            found = scan(main, kind, slc, tag, 0, n, st, sl); eq(len(found), 1, "one main slot per tag")
            count = found[0][tl]
            for page in range((count - 1 + 3) // 4):
                more = sorted({x for x in scan(ovf, kind + 1, slc, tag, page, n, st, sl) if (x[tl] - 2) // 4 == page}, key=lambda x: x[tl]); found += more
            eq([x.hex() for x in found], lk["slots"], "lookup " + lk["tag"])
            want = sorted((int(e["position"]), e["body"]) for e in v["entries"] if e["tag"] == lk["tag"])
            eq([(int.from_bytes(x[tl + 1:tl + 6], "little"), x[tl + 6:].hex()) for x in found], [(p_, b_.ljust(2 * (sl - tl - 6), "0")) for p_, b_ in want], "every output of the tag, in position order")
            eq(count, min(len(want), 255), "count")
    elif k == "path-record":
        rec = hx(v["record"]); eq(len(rec), 3840, "path record length"); eq(rec[3792:], bytes(48), "path record padding")
        lvl = [rec[48 * i:48 * i + 48] for i in range(64)]
        for l in (1, 2, 3): lvl = [HN(l, b"".join(lvl[4 * i:4 * i + 4])) for i in range(len(lvl) // 4)]
        cur, g = lvl[0], v["group"]
        for l in range(4, 9):
            d = (g >> (2 * (l - 4))) & 3; sib = [rec[48 * (64 + 3 * (l - 4) + i):48 * (65 + 3 * (l - 4) + i)] for i in range(3)]
            cur = HN(l, b"".join(sib[:d] + [cur] + sib[d:]))
        eq(cur, hx(v["level_8_node"]), "path record to the level-8 node")
    elif k == "package-bucket":
        eq(int.from_bytes(hx(v["pkg_field_prefix"]), "little"), v["pkg_bucket"], "package bucket prefix"); eq(v["pkg_bucket"] < 1 << v["bucket_bits"], True, "bucket width")
        eq(v["epoch"], v["anchor_height"] // 1152, "bucket epoch")
    elif k == "package-bucket-width":            # 17.4 since 0.3.1: the width a sender uses on a small network
        P, f, r = int(v["packages"]), v["floor"], v["packages_per_address"]
        eq(max([b for b in range(9) if (1 << b) * f * r <= P], default=0), v["width"], "package bucket width")
    elif k == "package-bucket-narrow":           # 17.4 since 0.3.1: first b bits, the rest zero; the receiver fetches every width
        full = int.from_bytes(H(0x65, hx(v["ek"]) + le(v["epoch"], 4))[:4], "big") >> 24
        by = [(full >> (8 - b)) << (8 - b) for b in range(9)]; eq(by, v["by_width"], "bucket at each width"); eq(sorted(set(by)), v["fetch"], "fetch list")
    elif k == "dpf-prg":                         # 17.6 (SPEC-142): G(s) = H_dpf-prg(s), 66 bytes; t_L, t_R the low bits of bytes 64, 65
        s_ = hx(v["seed"]); g = hashlib.shake_256(b"Yg\x00\x91" + s_).digest(66); eq(g, hx(v["g"]), "dpf G(s)")
        eq([g[:32], g[32:64], g[64] & 1, g[65] & 1], [hx(v["s_l"]), hx(v["s_r"]), v["t_l"], v["t_r"]], "dpf split")
        eq(g[64] > 1 or g[65] > 1, True, "dpf vector shows discarded high bits")
        eq(H(0x92, s_), hx(v["convert"]), "dpf Convert")
    elif k == "bucket-prefix":
        x = int.from_bytes(H(0x65, hx(v["ek"]) + le(v["epoch"], 4))[:4], "big")
        eq([x >> 16, x >> 24], [v["mailbox_bucket"], v["pkg_bucket"]], "mailbox bucket and its 8-bit prefix")
    else: eq(k, "a host-index kind this checker knows", "host-index kind")
print(f"ok: {checks} values recomputed ({ntr} transfer decodings, {nb} bundles, {nrej} decoding rejections, {ntl} tree-shape vectors, {nenv} envelope and deposit-script vectors, {nc} rule sequences ({nmade} with the block that made their coins), {nonce} bundle-once vectors, {nshape} block-shape vectors, {nh} host-index vectors, {ncb} coinbase and W5 vectors)")
