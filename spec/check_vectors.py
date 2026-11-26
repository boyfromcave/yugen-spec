#!/usr/bin/env python3
"""Recomputes test vectors from the formulas of spec/yugen-protocol.md version 0.4
with the Python standard library only (hashlib SHAKE256). It is written from the
specification text, not from the Rust crate, and covers the constructions that
need no ML-KEM, ChaCha20-Poly1305 or Falcon arithmetic (the ML-KEM-1024
encapsulation-key check of §10 is plain integer arithmetic and is included).

Run: python3 -I spec/check_vectors.py   (from the repository root)
"""
import hashlib, json, os, sys

V = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "vectors")
def load(n): return json.load(open(os.path.join(V, n)))["vectors"]
def hx(s): return bytes.fromhex(s)
def le(n, k): return n.to_bytes(k, "little")
def shake(b, n=32): return hashlib.shake_256(b).digest(n)
# §3.2 since 0.4 (SPEC-133): the output length is the registry's, per identifier: 48 bytes for the
# binding set, 66 for dpf-prg, 32 for every other identifier.
BINDING = {0x10, 0x14, 0x16, 0x20, 0x21, 0x22, 0x23, 0x26, 0x28, 0x29, 0x2a, 0x2c, 0x40, 0x73, 0x74, 0x75}
def OUT(i): return 48 if i in BINDING else 66 if i == 0x91 else 32
def H(i, body): return shake(b"Yg\x00" + bytes([i]) + body, OUT(i))
def PRF(i, k, m): assert len(k) == 32; return H(i, k + m)
def HV(i, x): return H(i, le(len(x), 8) + x)
def NJ(nf1, j): return H(0x36, nf1 + j)[:8]   # 7.6 since 0.4.5 (SPEC-184): n_j = trunc_8(H_nonce(nf_1 || j)), public
def node_body(level, kids):                   # §3.1 since 0.4 (SPEC-134): level, 11 zero bytes, children on 16-byte boundaries
    assert all(len(k) == 48 for k in kids)
    if len(kids) == 4: return bytes([level]) + bytes(11) + kids[0] + kids[1] + bytes(24) + kids[2] + kids[3]
    assert len(kids) == 2
    return bytes([level]) + bytes(11) + kids[0] + kids[1]
def HN(i, level, kids):                       # tree-node call: a framed SHAKE256 call over node_body (4 children for 0x21, 2 for 0x2c, 0x74)
    k = [kids[48 * j:48 * j + 48] for j in range(len(kids) // 48)]
    assert len(k) * 48 == len(kids) and len(k) == {0x21: 4, 0x2c: 2, 0x74: 2}[i]
    b = node_body(level, k); assert len(b) == {4: 228, 2: 108}[len(k)]
    return H(i, b)
checks = 0
def eq(a, b, what):
    global checks
    checks += 1
    if a != b:
        sys.exit(f"MISMATCH: {what}")

# section 3: every registry entry
for v in load("hash.json"):
    if v.get("kind") == "node-0.3-retired":      # the 0.3 call (SPEC-61), recomputed: differs from every 0.4 node
        kids = b"".join(hx(c) for c in v["children"]); eq(len(kids), 128, "0.3 node children")
        eq(hashlib.sha3_256(kids + b"Yg\x00\x21" + bytes([v["level"]])).digest(), hx(v["out"]), "0.3 node, retired"); continue
    if v.get("kind") == "binding-48":            # SPEC-133: the 48-byte output; its 32-byte prefix is not accepted
        i = {"nkc": 0x10, "cm": 0x14, "rho": 0x16, "leaf": 0x20, "transfer": 0x40, "reg-leaf": 0x73}[v["domain"]]
        o = H(i, hx(v["body"])); eq(o, hx(v["out"]), "binding-48 " + v["domain"])
        eq([o[:32], len(o) == 32], [hx(v["out_first_32"]), v["accept_32"]], "binding-48 prefix " + v["domain"]); continue
    i = v["id"]
    if v["mode"] == "fixed": eq(H(i, hx(v["body"])), hx(v["out"]), v["domain"])
    elif v["mode"] == "prf": eq(PRF(i, hx(v["key"]), hx(v["msg"])), hx(v["out"]), v["domain"])
    elif v["mode"] == "node":
        kids = b"".join(hx(c) for c in v["children"]); eq(node_body(v["level"], [hx(c) for c in v["children"]]), hx(v["body"]), v["domain"] + " body")
        eq(HN(i, v["level"], kids), hx(v["out"]), v["domain"])
    else: eq(HV(i, hx(v["data"])), hx(v["out"]), v["domain"])
    eq(OUT(i), v["out_len"], v["domain"] + " output length")
    # 3.2 (0.3.2, SPEC-110; 0.4): no fixed or keyed body of 304 or 368 bytes, the framed lengths of system A's
    # unframed leaf public-input hash under 0.3 and 0.4 (Appendix A.1); bundle-node has six cells, 72 bytes.
    if v["mode"] == "fixed": eq(len(hx(v["body"])) not in (304, 368), True, v["domain"] + " reserved length")
    if i == 0x33: eq(len(hx(v["msg"])), 12, "tag: LE32(asset) || n_j(8) since 0.4.5 (SPEC-184)")
    if i == 0x36: eq([v["mode"], len(hx(v["body"]))], ["fixed", 33], "nonce: nf_1(32) || j(1), fixed (SPEC-184)")
    if v["mode"] == "prf": eq(32 + len(hx(v["msg"])) not in (304, 368), True, v["domain"] + " reserved length")
    if v["domain"] == "bundle-node": eq(len(hx(v["body"])), 72, "bundle-node body")

# 3.2 since 0.4.7 (SPEC-198): 0xbf is reserved (H_int, System B's internal-node commitment), never a registry entry
eq(0xbf in {v["id"] for v in load("hash.json") if "id" in v}, False, "0xbf reserved")

# section 4
def seed_verdict(source, n, len_, generated, accept_label):   # §4.1 since 0.4 (SPEC-138)
    bits = {"random": 8 * len_, "mnemonic": 11 * n - 11 * n // 33, "declared": n}[source]
    if not 32 <= len_ <= 64: return bits, "refused"
    if bits >= 256: return bits, "full"
    return bits, "labelled-category-1" if not generated and accept_label else "refused"
for v in load("keys.json"):
    if v.get("kind") == "seed-entropy":
        eq(seed_verdict(v["source"], v["words_or_bits"], v["seed_len"], v["generated"], v["accept_label"]), (v["entropy_bits"], v["verdict"]), "seed entropy")
        continue
    if v.get("kind") == "falcon-seed-scheme":   # §4.2 since 0.4 (SPEC-139, SPEC-150): PRF_falcon-seed-s(sk_m, network || LE32(account) || scheme || LE32(group))
        sk_m = HV(0x01, hx(v["seed"]))
        eq(PRF(0x0a, sk_m, bytes([v["network"]]) + le(v["account"], 4) + bytes([v["scheme"]]) + le(v["group"], 4)), hx(v["falcon_seed_s"]), "falcon_seed_s")
        continue
    path = bytes([v["network"]]) + le(v["account"], 4)
    sk_m = HV(0x01, hx(v["seed"])); eq(sk_m, hx(v["sk_m"]), "sk_m")
    sk_a = PRF(0x02, sk_m, path); eq(sk_a, hx(v["sk_a"]), "sk_a")
    for tag, name in enumerate(["nk", "ovk_view", "rsk", "ivk_req", "dkm", "rkm", "saltm", "delm"], 1):
        eq(PRF(0x03, sk_a, bytes([tag])), hx(v[name]), name)
    eq(PRF(0x04, sk_m, path), hx(v["falcon_seed"]), "falcon_seed")
    for a in v["addresses"]:
        d = bytes([a["kind"]]) + le(a["a"], 4) + le(a["b"], 2); eq(d, hx(a["d"]), "d")
        nk_d = PRF(0x05, hx(v["nk"]), d); eq(nk_d, hx(a["nk_d"]), "nk_d")
        eq(H(0x10, nk_d), hx(a["nkc_d"]), "nkc_d")
        rk = PRF(0x07, hx(v["rkm"]), d); eq(rk, hx(a["rk_d"]), "rk_d")
        eq(H(0x11, rk), hx(a["rkh_d"]), "rkh_d")
        eq(PRF(0x08, hx(v["saltm"]), d), hx(a["salt_d"]), "salt_d")
        eq(PRF(0x06, hx(v["dkm"]), d + b"\x00"), hx(a["kem_d"]), "kem_d")
        eq(PRF(0x06, hx(v["dkm"]), d + b"\x01"), hx(a["kem_z"]), "kem_z")
        eq(PRF(0x09, hx(v["delm"]), d), hx(a["del_token"]), "del_token")

# section 5
for v in load("auth.json"):                    # scheme 0x01: H_sig over a 897-byte key; scheme 0x02 (SPEC-139): H_sig-1024 over 1,793 bytes
    sid, plen = {1: (0x12, 897), 2: (0x1f, 1793)}[v["scheme"]]; eq(len(hx(v["pk"])), plen, "pk length")
    sig = H(sid, bytes([v["scheme"]]) + hx(v["pk"]) + hx(v["salt_d"])); eq(sig, hx(v["sig_d"]), "sig_d")
    eq(H(0x13, H(0x11, hx(v["rk_d"])) + sig), hx(v["auth_d"]), "auth_d")
for v in load("note.json"):
    val = int(v["v"])
    cm = H(0x14, le(v["asset"], 4) + le(val, 8) + hx(v["auth_d"]) + hx(v["nkc_d"]) + hx(v["rho"]) + hx(v["rcm"]))
    eq(cm, hx(v["cm"]), "cm")
    nf = PRF(0x15, hx(v["nk_d"]), hx(v["rho"]) + cm); eq(nf, hx(v["nf"]), "nf")
    eq(H(0x16, nf + b"\x01"), hx(v["rho_out"]["rho_1"]), "rho_1")
    eq(H(0x16, nf + b"\x02"), hx(v["rho_out"]["rho_2"]), "rho_2")
    r = v["rcm_request"]
    eq(PRF(0x17, hx(r["k"]), le(r["asset"], 4) + nf + bytes([r["j"]])), hx(r["rcm"]), "rcm-req")
    s = v["rcm_static"]
    rid = H(0x1a, hx(v["auth_d"]) + hx(v["nkc_d"])); eq(rid, hx(s["rid"]), "rid")
    mh = HV(0x1b, hx(s["memo"])); eq(mh, hx(s["memo_hash"]), "memo_hash")
    rseed = PRF(0x18, hx(s["rsk"]), nf + bytes([s["j"]]) + le(val, 8) + rid + mh); eq(rseed, hx(s["rseed"]), "rseed")
    eq(H(0x19, rseed), hx(s["rcm"]), "rcm")
    d = v["dummy"]
    dx = PRF(0x1d, hx(d["nk"]), PRF(0x1c, hx(d["rsk"]), le(d["anchor_height"], 4) + le(d["c"], 4)))
    eq(dx, hx(d["dx"]), "dx"); eq(H(0x1e, dx), hx(d["nf"]), "nf-dummy")

# section 6
E = [H(0x22, b"")]
for l in range(1, 21): E.append(HN(0x21, l, E[-1] * 4))
def root_from_path(leaf, pos, path):
    cur = leaf
    for l in range(1, 21):
        g = (pos >> (2 * (l - 1))) & 3
        sib = [path[(l - 1) * 144 + 48 * i:(l - 1) * 144 + 48 * i + 48] for i in range(3)]
        kids = sib[:g] + [cur] + sib[g:]
        cur = HN(0x21, l, b"".join(kids))
    return cur
def tree_root(leaves):
    level = list(leaves)
    for l in range(1, 21):
        nxt = []
        for i in range(0, max(len(level), 1), 4):
            kids = level[i:i + 4]
            kids += [E[l - 1]] * (4 - len(kids))
            nxt.append(HN(0x21, l, b"".join(kids)))
        level = nxt
    return level[0]
EB = [E[0]]                                     # T1b (SPEC-134): binary, depth 40, node-b 0x2c, the same leaves
for l in range(1, 41): EB.append(HN(0x2c, l, EB[-1] * 2))
def root_from_path_b(leaf, pos, path):
    assert len(path) == 40 * 48
    cur = leaf
    for l in range(1, 41):
        s_ = path[48 * (l - 1):48 * l]
        cur = HN(0x2c, l, cur + s_ if (pos >> (l - 1)) & 1 == 0 else s_ + cur)
    return cur
def tree_root_b(leaves):
    level = list(leaves)
    for l in range(1, 41):
        level = [HN(0x2c, l, level[i] + (level[i + 1] if i + 1 < len(level) else EB[l - 1])) for i in range(0, max(len(level), 1), 2)]
    return level[0]
for v in load("tree.json"):
    if v["kind"] == "t1b-empty_roots": eq([e.hex() for e in EB], v["E"], "T1b empty roots"); continue
    if v["kind"] == "t1b-node": eq(HN(0x2c, v["level"], b"".join(hx(c) for c in v["children"])), hx(v["node"]), "T1b node"); continue
    if v["kind"] == "t1b-tree":
        leaves = [H(0x20, hx(c)) for c in v["commitments"]]; pos = int(v["pos"])
        eq(tree_root_b(leaves), hx(v["root"]), "T1b tree root"); eq(root_from_path_b(leaves[pos], pos, hx(v["path"])), hx(v["root"]), "T1b tree path")
        continue
    if v["kind"] == "empty_roots": eq([e.hex() for e in E], v["E"], "empty roots")
    elif v["kind"] == "leaf": eq(H(0x20, hx(v["cm"])), hx(v["leaf"]), "leaf")
    elif v["kind"] == "node": eq(HN(0x21, v["level"], b"".join(hx(c) for c in v["children"])), hx(v["node"]), "node")
    else:
        leaves = [H(0x20, hx(c)) for c in v["commitments"]]
        eq(tree_root(leaves), hx(v["root"]), "tree root")
        pos = int(v["pos"])
        eq(root_from_path(leaves[pos], pos, hx(v["path"])), hx(v["root"]), "tree path")

# section 7
for v in load("transfer.json"):
    if v["kind"] == "transfer-hash-binds-48":    # M1 (SPEC-146): byte 32 or 47 of the transfer hash changes m
        th, alt = hx(v["transfer_hash"]), hx(v["altered"])
        eq([i for i in range(48) if th[i] != alt[i]], [int(v["name"].rsplit("-", 1)[1])], "one byte of the transfer hash altered")
        m0, m1 = (shake(b"YugenFalconSigV1" + b"\x0f" + b"YugenTransferV1" + x, 64) for x in (th, alt))
        eq([m0, m1], [hx(v["sig_digest"]), hx(v["sig_digest_of_altered"])], "m of the transfer hash and of the altered one"); eq(m0 != m1, True, "m binds byte " + v["name"])
        continue
    if v["kind"] not in ("transfer", "canary-transfer-hash"): continue   # canary claims since 0.4: zero bytes for the block hash
    f, c = v["fields"], v["context"]
    vb = int(f["value_balance"])
    fixed = (bytes([f["fee_class"], f["anchor_slot"]]) + le(f["flags"], 2)
             + b"".join(hx(x) for k in ("nf", "cm", "otag", "orec", "itag", "iamt") for x in f[k]))
    enc = fixed + (vb.to_bytes(8, "little", signed=True) if f["flags"] & 0x10 else b"") \
        + b"".join(hx(p) for p in f["pkg"] if p)
    eq(enc, hx(v["encoding"]), "transfer encoding"); eq(len(fixed), 232, "fixed length")
    eq(f["anchor_slot"], (c["anchor_height"] // 16) % 256, "anchor slot")
    if "fee" in v: eq(int(v["fee"]), 100000 << f["fee_class"], "fee")
    else: eq(f["flags"] & 0x1a0 != 0 and c["anchor_block_hash"] != "00" * 32, True, "canary claim with a block hash in its context")
    z = bytes(32)
    abh = z if f["flags"] & 0x1a0 else hx(c["anchor_block_hash"])   # §7.3 since 0.4 (SPEC-135): zero for a canary claim
    body = (le(c["branch_id"], 4) + bytes([c["network"], f["fee_class"]]) + le(f["flags"], 2)
            + le(c["anchor_height"], 4) + hx(c["anchor_root"]) + abh + fixed[4:]
            + vb.to_bytes(8, "little", signed=True)
            + (HV(0x41, hx(c["vout"])) if f["flags"] & 0x10 else z)
            + b"".join(HV(0x42, hx(p)) if p else z for p in f["pkg"]))
    th = H(0x40, body); eq(th, hx(v["transfer_hash"]), "transfer hash"); eq(len(body), 424, "transfer hash body")
    eq(shake(b"YugenFalconSigV1" + b"\x0f" + b"YugenTransferV1" + th, 64), hx(v["sig_digest"]), "digest m")
def xor(a, b): return bytes(x ^ y for x, y in zip(a, b))
for v in load("tags.json"):
    eq(PRF(0x30, hx(v["ovk_view"]), le(v["epoch"], 4) + le(v["c"], 4))[:8], hx(v["otag"]), "otag")
    eq(xor(le(int(v["v"]), 8) + le(v["info"], 4), PRF(0x31, hx(v["ovk_view"]), hx(v["cm"]))[:12]), hx(v["orec"]), "orec")
    a = le(v["asset"], 4)
    nj = NJ(hx(v["nf_1"]), bytes([v["j"]])); eq(nj, hx(v["n_j"]), "n_j")
    eq(PRF(0x33, hx(v["k"]), a + nj)[:6], hx(v["itag"]), "itag")   # 7.6: per payment since 0.4.4 (SPEC-176), keyed on n_j since 0.4.5 (SPEC-184)
    eq(xor(le(int(v["v"]), 8), PRF(0x34, hx(v["k"]), a + hx(v["nf_1"]) + bytes([v["j"]]))[:8]), hx(v["iamt"]), "iamt")
    fill = PRF(0x35, hx(v["rsk"]), hx(v["nf_1"]) + bytes([v["j"]]))
    eq(fill[:6], hx(v["fill_itag"]), "fill itag"); eq(fill[6:14], hx(v["fill_iamt"]), "fill iamt")

# section 8
ACTIVATION_HEIGHT = 4096                          # §8.1 since 0.4 (SPEC-135): no anchor below activation (provisional value)
for v in load("anchor.json"):
    if v.get("kind") == "forgery-window":           # 7.3, 18.1 since 0.4.1 (SPEC-160, A-1): W + d - 1 honest blocks, d at most REORG_DEPTH_MAX
        eq(v["anchor_window"] + min(v["reorg_depth"], 99) - 1, v["honest_blocks"], "forging miner's window"); continue
    if v.get("kind") == "forgery-window-trace":     # the models' Withhold trace: replay it
        ha, W, R, hon, fa = v["anchor"], v["anchor_window"], v["reorg_depth"], v["honest_blocks_before_release"], v["forgery_at"]
        eq(1 <= fa - ha <= W, True, "forgery within the window by height"); eq(fa > v["fork_after"] and fa in v["attacker_blocks"], True, "forgery on the attacker's branch")
        eq(max(hon) - v["fork_after"] <= R and max(v["attacker_blocks"]) > max(hon), True, "the branch wins a reorganisation of at most R")
        eq([len(hon), W - 1, W + R - 1], [v["honest_blocks_of_time"], v["honest_blocks_of_time_without_reorganisation"], v["honest_blocks_of_time"]], "A-1 trace attains W + R - 1"); continue
    if v.get("kind") == "wallet-dropped":           # 8.4 wallet rule since 0.4.1 (SPEC-159, A-2): the chain's block hash at the anchor, never a mempool
        exp = v["tip"] + 1 > v["anchor_height"] + 96
        d = not v["on_chain"] and (exp or (v["chain_block_hash_at_anchor"] is not None and v["chain_block_hash_at_anchor"] != v["committed_block_hash"]))
        eq(d, v["dropped"], "wallet dropped " + v["name"]); eq(not v["on_chain"] and not v["mempool_holds_it"], v["dropped_by_mempool_reading"], "mempool reading")
        if v["on_chain"]: eq(v["chain_block_hash_at_anchor"], v["committed_block_hash"], "on chain only with its anchor block (V-3)")
        rs = not v["on_chain"] and not d and not v["mempool_holds_it"] and v["chain_block_hash_at_anchor"] == v["committed_block_hash"]
        eq(rs, v["resubmit"], "wallet resubmits " + v["name"] + " (A-3, SPEC-165)")
        continue
    if v.get("kind") == "wallet-remake-transfers":  # 8.4 since 0.4.3 (SPEC-173, A-4): judged transfer by transfer (the versions with one nf_1)
        dr = lambda t: not t["on_chain"] and (v["tip"] + 1 > t["anchor_height"] + 96 or (t["chain_block_hash_at_anchor"] is not None and t["chain_block_hash_at_anchor"] != t["committed_block_hash"]))
        nfs = list(dict.fromkeys(t["nf_1"] for t in v["made"]))
        eq([[n for n in nfs if all(dr(t) for t in v["made"] if t["nf_1"] == n)], all(dr(t) for t in v["made"])], [v["remake"], v["remake_payment_reading"]], "wallet re-make by transfer " + v["name"])
        continue
    if v.get("kind") == "wallet-remake":            # 8.4 since 0.4.2 (SPEC-165): re-make only when every transfer made for the payment is dropped
        ds = [not t["on_chain"] and (v["tip"] + 1 > t["anchor_height"] + 96 or (t["chain_block_hash_at_anchor"] is not None and t["chain_block_hash_at_anchor"] != t["committed_block_hash"])) for t in v["made"]]
        eq([ds, len(ds) > 0 and all(ds), any(ds)], [v["dropped"], v["remake"], v["remake_if_any_dropped"]], "wallet re-make " + v["name"])
        continue
    h = v["block_height"]
    valid = [a for a in range(0, h) if a % 16 == 0 and 1 <= h - a <= 96 and a >= ACTIVATION_HEIGHT]
    eq(valid, [x["anchor_height"] for x in v["valid_anchors"]], "valid anchors")
    for x in v["valid_anchors"]:
        eq(x["slot"], (x["anchor_height"] // 16) % 256, "slot"); eq(x["expiry_height"], x["anchor_height"] + 96, "expiry")
    eq(v["wallet_anchor_for_tip"], max(h - 3, 0) // 16 * 16, "wallet anchor")

# section 9
for v in load("request.json"):
    d = b"\x01" + le(v["day"], 4) + le(v["c"], 2); eq(d, hx(v["d"]), "request d")
    k = PRF(0x32, hx(v["ivk_req"]), d); eq(k, hx(v["k"]), "request k")
    b = (bytes([0x80 if v["single_payer"] else 0x00, v["network"]]) + le(v["asset"], 4) + le(v["day"], 4)
         + hx(v["auth_d"]) + hx(v["nkc_d"]) + k)
    eq(b, hx(v["bytes"]), "request bytes"); eq(len(b), 122, "request length"); eq(b[0] & 0x7f, 0, "request version (bit 0, scheme 0x02, refused at launch)")
    p = v["payment"]; a = le(v["asset"], 4); nf1 = hx(p["nf_1"]); j = bytes([p["j"]]); val = int(p["v"])
    rho = H(0x16, nf1 + j); rcm = PRF(0x17, k, a + nf1 + j)
    eq(rho, hx(p["rho"]), "request rho"); eq(rcm, hx(p["rcm"]), "request rcm")
    eq(H(0x14, a + le(val, 8) + hx(v["auth_d"]) + hx(v["nkc_d"]) + rho + rcm), hx(p["cm"]), "request cm")
    eq(NJ(nf1, j), hx(p["n_j"]), "request n_j"); eq(PRF(0x33, k, a + NJ(nf1, j))[:6], hx(p["itag"]), "request itag")   # 7.6 (SPEC-176, SPEC-184)
    eq(xor(le(val, 8), PRF(0x34, k, a + nf1 + j)[:8]), hx(p["iamt"]), "request iamt")
    i = v["issue"]; anc = lambda tip: max(tip - 3, 0) // 16 * 16                 # §8.3
    payable = lambda day, ah: 0 <= ah // 1152 - day < 7                             # §9.2
    eq(i["day"], anc(i["tip"]) // 1152, "issue day (SPEC-62)"); eq(i["payer_anchor"], anc(i["tip"]), "payer anchor")
    eq(payable(i["day"], i["payer_anchor"]), True, "issued request payable at the same tip")
    eq(i["tip_day"], i["tip"] // 1152, "tip day"); eq(payable(i["tip_day"], i["payer_anchor"]), i["tip_day_payable"], "tip-day request")
    c = v["conflicting_payment"]                                                    # SPEC-62: why the wallet rule exists
    eq(xor(le(int(c["v"]), 8), PRF(0x34, k, a + nf1 + j)[:8]), hx(c["iamt"]), "conflicting iamt")
    s2 = v["second_payment"]; nf2 = hx(s2["nf_1"]); j2 = bytes([s2["j"]])                    # SPEC-176 (L-1): a second payment, an unrelated tag
    eq(NJ(nf2, j2), hx(s2["n_j"]), "second payment n_j"); eq(PRF(0x33, k, a + NJ(nf2, j2))[:6], hx(s2["itag"]), "second payment itag")
    eq([s2["itag"] != p["itag"], s2["n_j"] != p["n_j"]], [True, True], "two payments, unrelated (itag, n_j)")
    eq(xor(le(int(s2["v"]), 8), PRF(0x34, k, a + nf2 + j2)[:8]), hx(s2["iamt"]), "second payment iamt")
    eq(H(0x14, a + le(int(s2["v"]), 8) + hx(v["auth_d"]) + hx(v["nkc_d"]) + H(0x16, nf2 + j2) + PRF(0x17, k, a + nf2 + j2)), hx(s2["cm"]), "second payment cm")
    eq(xor(hx(p["iamt"]), hx(c["iamt"])), le(int(c["v_xor"]), 8), "pad reuse leaks v xor v'")

# section 10 (hash parts and the encapsulation-key check)
EK_LEN, EK_POLY = 1568, 1536                      # ML-KEM-1024 since 0.4 (SPEC-137): 4 x 256 twelve-bit coefficients, then rho
def ek_ok(ek):                                    # FIPS 203 §7.2 modulus check: every coefficient below 3329
    if len(ek) != EK_LEN: return False
    for i in range(0, EK_POLY, 3):
        a, b, c = ek[i], ek[i + 1], ek[i + 2]
        if (a | (b & 0x0f) << 8) >= 3329 or (b >> 4 | c << 4) >= 3329: return False
    return True
for v in load("package.json"):
    if v.get("kind") == "ek-reject": eq(ek_ok(hx(v["ek"])), False, "ek refused " + v["name"]); continue
    if v.get("kind") in ("transport-key", "transport-key-reject"):   # §17.7 (SPEC-151): the hybrid transport key's combiner
        body = hx(v["ss_m"]) + hx(v["ss_x"]) + hx(v["ct_m"]) + hx(v["ct_x"]) + hx(v["pk_x"])
        eq(len(body), 1696, "transport-key body length")
        ok = hx(v["ss_x"]) != bytes(32) and len(hx(v["ct_m"])) == 1568
        eq(ok, v["kind"] == "transport-key", "transport-key all-zero X25519 secret refused")
        if ok: eq(body, hx(v["body"]), "transport-key body"); eq(H(0x93, body), hx(v["key"]), "transport key")
        continue
    eq(ek_ok(hx(v["ek"])), True, "ek accepted")
    ad = hx(v["cm"]) + bytes([v["j"]]) + le(v["branch_id"], 4) + bytes([v["network"]]); eq(ad, hx(v["associated_data"]), "ad")
    pt = le(int(v["v"]), 8) + hx(v["rho"]) + hx(v["rseed"]) + hx(v["memo"]); eq(pt, hx(v["plaintext"]), "plaintext")
    eq(PRF(0x50, hx(v["rsk"]), ad + HV(0x51, pt)), hx(v["coins"]), "coins")
    eq(len(pt) in (88, 600), True, "plaintext length"); eq(len(hx(v["package"])), 1568 + len(pt) + 16, "package length")
    eq(HV(0x42, hx(v["package"])), hx(v["package_hash"]), "package hash")

# section 12 (hash parts only)
for v in load("address.json"):
    hosts = bytes([len(v["hosts"])]) + b"".join(bytes([len(x)]) + x.encode() for x in v["hosts"])
    eq(ek_ok(hx(v["ek_d"])), True, "address ek accepted"); eq(v["flags"] & ~0x01, 0, "address flags (bit 1, scheme 0x02, refused at launch)")
    full = bytes([0, v["network"], v["flags"]]) + hx(v["ek_d"]) + hx(v["auth_d"]) + hx(v["nkc_d"]) + hosts
    eq(full, hx(v["full_address"]), "full address")
    ekh = H(0x60, hx(v["ek_d"])); eq(ekh, hx(v["ek_hash"]), "ek hash")
    sa = H(0x62, bytes([0, v["network"], v["flags"]]) + ekh + hx(v["auth_d"]) + hx(v["nkc_d"]) + HV(0x61, hosts))
    eq(sa, hx(v["short_address"]), "short address")
    eq(H(0x63, sa), hx(v["locator"]), "locator"); eq(H(0x64, sa), hx(v["record_key"]), "record key")
    eq(H(0x66, hx(v["del_token"])), hx(v["del_hash"]), "del hash"); eq(hx(v["record"])[:32], hx(v["del_hash"]), "record prefix")
    bk = int.from_bytes(H(0x65, hx(v["ek_d"]) + le(v["bucket_epoch"], 4))[:2], "big"); eq(bk, v["bucket"], "bucket")

# section 13
for v in load("exit.json"):
    nkc = H(0x10, hx(v["nk_d"])); eq(nkc, hx(v["nkc_d"]), "exit nkc")
    auth = H(0x13, H(0x11, hx(v["rk_d"])) + hx(v["sig_d"]))
    cm = H(0x14, le(v["asset"], 4) + le(int(v["v"]), 8) + auth + nkc + hx(v["rho"]) + hx(v["rcm"])); eq(cm, hx(v["cm"]), "exit cm")
    nf = PRF(0x15, hx(v["nk_d"]), hx(v["rho"]) + cm); eq(nf, hx(v["nf"]), "exit nf")
    ps = hx(v["payout_script"])
    xc = H(0x70, nf + HV(0x71, ps) + hx(v["rk_d"])); eq(xc, hx(v["xc"]), "xc")
    t = H(0x72, nkc + hx(v["rk_d"])); eq(t, hx(v["exit_tag"]), "exit tag")
    eq(b"\x00" + xc + t, hx(v["commit_message"]), "commit message"); eq(b"\x00" + xc, hx(v["refresh_message"]), "refresh message")
    rev = (b"\x00" + le(v["asset"], 4) + le(int(v["v"]), 8) + hx(v["sig_d"]) + hx(v["rk_d"]) + hx(v["nk_d"]) + hx(v["rho"])
           + hx(v["rcm"]) + le(int(v["pos"]), 8) + le(v["anchor_height"], 4) + hx(v["path"]) + le(len(ps), 2) + ps)
    eq(rev, hx(v["reveal_message"]), "reveal message")
    eq(root_from_path(H(0x20, cm), int(v["pos"]), hx(v["path"])), hx(v["anchor_root"]), "exit path")
# section 13.1.1 to 13.1.3: node rules X1..X8 replayed from the text (SPEC-55 to SPEC-58)
EXIT_REVEAL_MIN, EXIT_REVEAL_MAX, EXIT_REFRESH_LEAD, EXIT_PAYOUT_MAX = 112, 40320, 1152, 520
def dec_reveal(b):                                # §13.1.2 since 0.4: rho 48 bytes, path 60 x 48; fixed part 3,083 bytes
    g = lambda p: b[p:p + 32]
    n = int.from_bytes(b[3081:3083], "little")
    assert b[0] == 0 and len(b) == 3083 + n
    return dict(asset=int.from_bytes(b[1:5], "little"), v=int.from_bytes(b[5:13], "little"), sig_d=g(13), rk=g(45),
                nk=g(77), rho=b[109:157], rcm=g(157), pos=int.from_bytes(b[189:197], "little"),
                ah=int.from_bytes(b[197:201], "little"), path=b[201:3081], payout=b[3083:])
def exit_replay(v):
    pend, reg, payouts, claims, nfs = {}, set(), {}, {}, set()    # pend: (xc, t) -> [pos, expiry, refreshed]; reg: every tag ever committed (SPEC-63)
    cap = [None]                                                  # K of the window in normal mode; None in frozen mode (SPEC-99)
    def prune(h):
        for k in [k for k, c in pend.items() if c[1] < h]: del pend[k]
    def reveal(r, g):
        prune(g)
        if r["asset"] != 0 or r["v"] < 1 or r["pos"] >= 1 << 40 or not 1 <= len(r["payout"]) <= EXIT_PAYOUT_MAX: return "Malformed"
        if cap[0] is not None and r["v"] > cap[0]: return "AboveWindowCap"       # X1 since 0.3.1: v <= K in normal mode
        nkc = H(0x10, r["nk"]); auth = H(0x13, H(0x11, r["rk"]) + r["sig_d"])
        cm = H(0x14, le(r["asset"], 4) + le(r["v"], 8) + auth + nkc + r["rho"] + r["rcm"]); nf = PRF(0x15, r["nk"], r["rho"] + cm)
        ph = HV(0x71, r["payout"]); key = (H(0x70, nf + ph + r["rk"]), H(0x72, nkc + r["rk"]))
        if key not in pend: return "NoCommit"                                   # X2: xc AND tag
        pos, exp, _ = pend[key]
        if g < pos[0] + EXIT_REVEAL_MIN: return "CommitTooRecent"               # X3
        if g > exp: return "CommitExpired"
        if r["ah"] % 16 or r["ah"] >= g or r["ah"] != v["anchor_height"]: return "BadAnchor"   # X4
        if root_from_path(H(0x20, cm), r["pos"], r["path"]) != hx(v["anchor_root"]): return "NotInTree"   # X5
        replace = nkc in payouts and payouts[nkc][0] != ph                     # X6
        if replace and not pos < payouts[nkc][1]: return "PayoutMismatch"
        c = claims.get(nf); out = "Opened"                                      # X7
        if c is None and nf in nfs: return "Spent"
        if c and c["st"] == "released": return "Spent"
        if c and c["st"] == "held":
            if not pos < c["pos"]: return "LaterCommit"
            out = "Superseded"
        del pend[key]
        if replace:
            for c2 in claims.values():
                if c2["nkc"] == nkc and c2["st"] == "held" and c2["pay"] != r["payout"]: c2["st"] = "voided"
        payouts[nkc] = (ph, pos if replace or nkc not in payouts else min(payouts[nkc][1], pos))
        nfs.add(nf); claims[nf] = dict(pos=pos, nkc=nkc, tag=key[1], pay=r["payout"], st="held")
        return out
    reveals = [dec_reveal(hx(x)) for x in v["reveals"]]
    for s in v["steps"]:
        g = s.get("height")
        if s["op"] == "commit":
            k = (hx(s["xc"]), hx(s["tag"]))
            if k not in pend: pend[k] = [(g, s["index"]), g + EXIT_REVEAL_MAX, False]
            reg.add(k[1])
        elif s["op"] == "expire": prune(s["height"])
        elif s["op"] == "window-cap": cap[0] = None if s["k"] is None else int(s["k"])
        elif s["op"] == "registry": eq(hx(s["tag"]) in reg, s["expect"], v["name"] + " registry")
        elif s["op"] == "refresh":
            hit = [c for k, c in pend.items() if k[0] == hx(s["xc"]) and not c[2] and c[0][0] < g <= c[1] and g >= c[1] - EXIT_REFRESH_LEAD]
            for c in hit: c[1], c[2] = g + EXIT_REVEAL_MAX, True
            eq("ok" if hit else "RefreshRefused", s["expect"], v["name"] + " refresh")
        elif s["op"] == "reveal": eq(reveal(reveals[s["reveal"]], g), s["expect"], v["name"] + " reveal")
        else:                                                                    # X8, end of block
            prune(g + 1); rel = []
            for nf, c in claims.items():
                lim = min(c["pos"], payouts[c["nkc"]][1]) if c["nkc"] in payouts else c["pos"]   # X8 since 0.3.1 (SPEC-103): earlier than the registry entry too
                if c["st"] == "held" and not any(k[1] == c["tag"] and p[0] < lim for k, p in pend.items()):
                    c["st"] = "released"; rel.append(nf.hex())
            eq(sorted(rel), s["expect"], v["name"] + " release")
for v in load("exit_rules.json"): exit_replay(v)
RE = [H(0x75, b"")]
for l in range(1, 41): RE.append(HN(0x74, l, RE[-1] * 2))
for v in load("registry.json"):
    if v["kind"] == "empty_roots": eq([e.hex() for e in RE], v["E"], "registry empty roots")
    elif v["kind"] == "exit_tag": eq(H(0x72, hx(v["nkc_d"]) + hx(v["rk_d"])), hx(v["tag"]), "tag")
    else:
        b = [bytes(32)] + sorted(hx(t) for t in v["tags"]) + [b"\xff" * 32]
        level = [H(0x73, b[i] + b[i + 1]) for i in range(len(b) - 1)]
        for l in range(1, 41):
            level = [HN(0x74, l, level[i] + (level[i + 1] if i + 1 < len(level) else RE[l - 1])) for i in range(0, len(level), 2)]
        eq(level[0], hx(v["root"]), "registry root")
        q, lo, hi, pos, path = hx(v["query"]), hx(v["lo"]), hx(v["hi"]), int(v["pos"]), hx(v["path"])
        eq(lo < q < hi, True, "range")
        cur = H(0x73, lo + hi)
        for l in range(1, 41):
            s = path[48 * (l - 1):48 * l]
            cur = HN(0x74, l, cur + s if (pos >> (l - 1)) & 1 == 0 else s + cur)
        eq(cur, hx(v["root"]), "registry path")
c = load("canary.json")[0]
eq(H(0x23, b""), hx(c["canary_root"]), "canary root"); nk = H(0x24, b""); eq(nk, hx(c["nk_d"]), "canary nk")
cm = H(0x14, le(0, 4) + le(int(c["v"]), 8) + H(0x25, b"") + H(0x10, nk) + H(0x26, b"") + H(0x27, b"")); eq(cm, hx(c["cm"]), "canary cm")
eq(PRF(0x15, nk, H(0x26, b"") + cm), hx(c["nf"]), "canary nf"); eq(tree_root([H(0x20, cm)]), hx(c["root_after_insertion"]), "canary tree")
c2 = load("canary.json")[1]                      # 13.2.1, 13.2.2: the single-system and recursion canary roots
eq([H(0x28, b""), H(0x29, b""), H(0x2a, b"")], [hx(c2[x]) for x in ("canary_a_root", "canary_b_root", "canary_r_root")], "canary roots A, B, R")

# section 13.3: the safety arithmetic, from the formulas of §13.3
def cap(h, h0, C0, P, Cmax, hf):
    if hf is not None: h = min(h, hf)
    if h <= h0: return C0
    q, r = divmod(h - h0, P); X = C0 << q
    return Cmax if X >= Cmax else min(Cmax, X + X * r // P)
floor_stale = 0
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

for v in load("safety.json"):
    k = v["kind"]
    if k == "ratchet":
        eq(cap(v["h"], v["h0"], int(v["c0"]), v["p"], int(v["cmax"]), v["frozen_at"]), int(v["cap"]), "ratchet")
    elif k == "outflow":
        a, G, I, K, Ks, tau = (int(v[x]) for x in ("amount", "gross", "immediate", "k", "ks", "tau"))
        r = "Queued" if G + a > K else ("Immediate" if a <= tau and I + a <= Ks else "Maturing")
        eq(r, v["result"], "outflow")
    elif k == "maturity":
        eq(2304 if int(v["trailing_gross"]) * 1000 > int(v["pool_balance"]) * 50 else 1152, v["blocks"], "maturity")
    elif k == "pause":
        end = cool = 0; paused = []
        sig = lambda h: any(a <= h < b for a, b in v["signal_from_to"])
        for h in range(3000):
            if sig(h):
                if h < end or h >= cool: end = h + 1152; cool = end + 1152
            paused.append(h < end)
        rng, st = [], None
        for h, x in enumerate(paused + [False]):
            if x and st is None: st = h
            if not x and st is not None: rng.append([st, h]); st = None
        eq(rng, v["paused_ranges"], "pause ranges")
        for c, m, want in v["maturity_examples"]:
            h, left = c, m
            while left: h += 1; left -= 0 if (h < 3000 and paused[h]) else 1
            eq(h, want, "maturity under pause")
    elif k == "outflow-caps":                    # 13.3.5 since 0.3: K and Ks as fractions of cap at the window start
        c = int(v["cap_at_window_start"])
        if "h" in v:
            ws = v["h0"] + (v["h"] - v["h0"]) // 1152 * 1152; eq(ws, v["window_start"], "window start")
            eq(cap(ws, v["h0"], 2_100_000_000_000, 103_680, 64 * 2_100_000_000_000, None), c, "cap at window start")
        K = c * 125 // 1000; eq(str(K), v["k"], "K"); eq(str(K * 250 // 1000), v["ks"], "Ks")
    elif k == "host-fees" and "tree_encoding" in v:   # 15.2: a merge of one child carries no record list
        e = hx(v["tree_encoding"])                # the payee table, then 0x01 || 0x01 || node_1
        p_ = 2
        for _ in range(int.from_bytes(e[0:2], "little")): p_ += 1 + e[p_]
        # with a record index written after k, its bytes 01 00 are read as the child: a merge of no children
        eq("Arity" if e[p_:p_ + 2] == b"\x01\x01" and e[p_ + 2:p_ + 4] == b"\x01\x00" else "ok", v["result"], "host fees " + v["name"])
    elif k == "host-fees" and "bundles" in v:     # 13.3.3 at block level since 0.5.0: P_s first paid, scaled by p / x, zeros dropped
        pays = [bundle_pay(ptree(b_["tree"]), papplied(b_["applied"])) for b_ in v["bundles"]]
        F = sum(x[0] for x in pays); owed = block_owed(pays)
        K = 2_100_000_000_000 * 125 // 1000; eq(str(K), v["k"], "K at C0")
        x = F - F * 20 // 1000; p = min(x, int(v["kf_block"])); vals = [o[1] * p // x for o in owed]
        eq([str(F), str(x), str(p), [[o[0].hex(), str(o[1]), o[2]] for o in owed], [str(y) for y in vals], str(p - sum(vals)),
            [[o[0].hex(), str(y)] for o, y in zip(owed, vals) if y > 0]],
           [v["fees"], v["income"], v["paid"], v["owed"], v["values"], v["miner"], v["run"]], "host fees " + v["name"])
        eq(p < x and 0 in vals, True, "the budget binds and a value scales to 0")
    elif k == "host-fees":                       # 13.3.3 since 0.5.0 (SPEC-202): POT, u_n, U_b, pay(n); unclaimed and residue to the includer
        fees, pot, U, recs = bundle_pay(ptree(v["tree"]), papplied(v["applied"]))
        got = [dict(script=r["script"].hex(), slot=r["slot"], l=r["l"], f=str(r["f"]), w=r["w"], u=str(r["u"]), pay=str(r["pay"])) for r in recs]
        owed = sum(r["pay"] for r in recs if r["script"])
        eq([str(fees), str(pot), str(U), got, str(owed), str(pot - sum(r["pay"] for r in recs))],
           [v["fees"], v["pot"], v["u_total"], v["records"], v["owed"], v["residue"]], "host fees " + v["name"])
        assert U < 2**55 and all(r["u"] < 2**42 and r["w"] <= 63 for r in recs) and pot < 2**32 and len(recs) <= 5460   # the stated bounds
        if v["name"] == "HF-1-rounding":            # the integer rule pays 131,999 where the exact rational pays 132,000
            from fractions import Fraction as Fr
            den = sum(Fr(r["w"] * r["f"], r["l"]) for r in recs)
            exact = [int(Fr(pot) * Fr(r["w"] * r["f"], r["l"]) / den) for r in recs]
            eq(([r["pay"] for r in recs][7:9], exact[7:9]), ([131_999, 131_999], [132_000, 132_000]), "HF-1 pays")
        if v["name"] == "HF-2-uniform":             # one class: pay follows the weights
            eq([r["w"] for r in recs], [17, 41, 41, 41] + [17, 35, 35, 37] * 4, "HF-2 weights")
            eq(all(r["pay"] == pot * r["w"] // sum(x["w"] for x in recs) for r in recs), True, "HF-2 by work")
    elif k == "bounty":                          # 13.3.4 since 0.3.1: entitlement, the part paid at the claim, the bounty claim
        e = max(int(v["min"]), int(v["pool_balance"]) * v["permille"] // 1000); eq(str(e), v["entitlement"], "entitlement")
        now = min(int(v["at_claim"]), e); eq(str(now), v["paid_now"], "paid now"); eq(str(e - now), v["bounty_claim"], "bounty claim")
    elif k == "bounty-shares":                   # 13.3.9 since 0.3.4 (SPEC-129): capped by the sources, then net of lambda times the over-claim
        cl = [int(x) for x in v["claims"]]; left = max(0, min(sum(cl), int(v["available"])) - v["lambda"] * int(v["over_claim"])); paid = []
        for c in cl: x = min(c, left); left -= x; paid.append(str(x))
        eq(paid, v["paid"], "bounty shares")
    elif k == "bounty-incentive":                # 13.3.4: T + now + max(0, E - now - lambda * measured), against E
        E, now, T, L, lam = int(v["entitlement"]), int(v["at_claim"]), int(v["stolen"]), int(v["unclaimed_honest"]), v["lambda"]
        m = max(0, T - L); eq(str(m), v["measured_over_claim"], "measured")
        pay = T + min(now, E) + max(0, E - min(now, E) - lam * m); eq(str(pay), v["payoff"], "payoff " + v["name"])
        eq(str(T + now + max(0, E - now - m)), v["payoff_lambda_1"], "payoff under 0.3")
        eq(T == 0 or pay < E, v["firing_at_once_strictly_better"], "dominance " + v["name"])
        if L == 0 and T > 0: eq(pay < E, T < E - now, "dominance iff T < E - now")
    elif k == "funded-note-withdrawal":          # 13.3.4 since 0.3.1: exactly BOUNTY_AT_CLAIM
        eq(int(v["vb_out"]) == int(v["at_claim"]), v["valid"], "funded note withdrawal")
    elif k == "canary-reserve":                  # 13.3.4 since 0.3.1: the canary reserve
        bal, unf = int(v["init"]), 4
        for st in v["steps"]:
            a, op = int(st["amount"]), st["op"]
            free = lambda: max(0, bal - unf * int(v["at_claim"]))
            if op == "accrue": x = a * v["permille"] // 1000; bal += x; eq(str(x), st["result"], "accrual")
            elif op == "claim":
                if unf == 0: r = "NoneLeft"
                elif not 100_000_000 <= a <= int(v["at_claim"]): r = "ClaimAmount"
                else: unf -= 1; bal -= a; r = str(a)
                eq(r, st["result"], "reserve claim")
            elif op == "deferred": x = min(a, free()); bal -= x; eq(str(x), st["result"], "reserve deferred")
            eq([str(bal), unf, str(free())], [st["balance"], st["unfired"], st["free"]], "reserve state")
    elif k == "canary-reserve-rearm":            # 13.3.4 since 0.4.2 (SPEC-164): a clear re-arms a fired canary; the upgrade funds the reserve up to unfired x BOUNTY_AT_CLAIM
        bal, unf, bac = int(v["init"]), 4, int(v["at_claim"])
        for st in v["steps"]:
            a, op = int(st["amount"]), st["op"]
            free = lambda: max(0, bal - unf * bac)
            if op == "claim":
                if unf == 0: r = "NoneLeft"
                elif not 100_000_000 <= a <= bac: r = "ClaimAmount"
                else: unf -= 1; bal -= a; r = str(a)
            elif op == "rearm": unf += 1; f_ = max(0, unf * bac - bal); bal += f_; r = str(f_)
            elif op == "deferred": x = min(a, free()); bal -= x; r = str(x)
            else: r = None
            eq([r, str(bal), unf, str(free())], [st["result"], st["balance"], st["unfired"], st["free"]], "reserve re-arm " + op)
        eq(bal >= unf * bac, True, "every unfired canary payable")
    elif k == "maturity-trigger":                # 13.3.5 since 0.4.3 (SPEC-170, SPEC-171; M-1, M-2): the OUTFLOW_WINDOW blocks before the output's block, less the fee excess; B at that block's start; a served entry created when served
        W, pm, M_, B0 = v["window"], v["permille"], v["exit_maturity"], int(v["b0"])
        cnt, exc, deb = [0] * v["heights"], [0] * v["heights"], [0] * v["heights"]
        for f_, t_, c_, e_, d_ in v["runs"]:
            for x in range(f_, t_ + 1): cnt[x], exc[x], deb[x] = int(c_), int(e_), int(d_)
        mat = lambda tr, b: 2 * M_ if tr * 1000 > b * pm else M_
        trig = lambda h, own, ex: sum(cnt[x] - (0 if ex else exc[x]) for x in range(max(0, h + own - W), h + own))
        for o in v["outputs"]:
            h = o["h"]; b = B0 - sum(deb[:h]); t = trig(h, 0, False); t42 = trig(h, 0, True); to = trig(h, 1, False)
            eq([str(b), str(t), mat(t, b), str(t42), mat(t42, b), str(to), mat(to, b)],
               [o["b_start"], o["trigger"], o["blocks"], o["trigger_0_4_2"], o["blocks_0_4_2"], o["trigger_own_block"], o["blocks_own_block"]], "maturity trigger " + v["name"])
            if o["created_by"] == "served":
                q = o["queued_at"]; bq = B0 - sum(deb[:q]); tq = trig(q, 0, False)
                eq([str(bq), str(tq), mat(tq, bq)], [o["b_start_when_queued"], o["trigger_if_created_when_queued"], o["blocks_if_created_when_queued"]], "queued entry read at queueing " + v["name"])
    elif k == "canary-release-trace":            # 13.2.1 since 0.4.2 (SPEC-163, R-1): records cleared only at an upgrade with a new BRANCH_ID; a claim is valid only under the branch of its block
        W, P, rule, br = v["window"], v["pause_blocks"], v["rule"], v["initial_branch"]
        fired, standing, cleared, end, frozen, stale, upgraded = set(), set(), {"A": 0, "B": 0}, 0, False, 0, False
        for st in v["steps"]:
            h = st["h"]
            if st["op"] == "upgrade":
                upgraded = True
                if rule == "0.4.2": br = st["new_branch"]                    # since 0.4.3 (V-4): the floor alone does not change BRANCH_ID
                re_ = []
                for i, s_ in enumerate("AB"):
                    x = False
                    if st["clear"][i]: x = s_ in fired; fired.discard(s_); standing.discard(s_); cleared[s_] = h
                    re_.append(x)
                r = "rearmed [" + ", ".join("true" if x else "false" for x in re_) + "]"
            else:
                s_, a, cb = st["system"], st["anchor"], st["claim_branch"]
                if st["fresh"]: eq(cb, br, "a fresh claim is computed under the branch in effect")
                if frozen: r = "Invalid(Frozen)"
                elif not (a < h and h - a <= W): r = "Invalid(Anchor)"
                elif cb != br: r = "Invalid(Branch)"
                elif rule == "anchor-height-floor" and a < cleared[s_]: r = "Invalid(AnchorFloor)"
                elif s_ in fired: r = "Invalid(AcceptedBefore)"
                else:
                    fired.add(s_)
                    if ({"A", "B"} - {s_}) & standing: frozen = True; r = "Freeze"
                    else: end = max(end, h + P + 1); r = "Pause"
                    standing.add(s_)
                    if not st["fresh"] and upgraded: stale += 1                # held from before an upgrade, accepted after it
            eq([r, br, ["A" in standing, "B" in standing], end, frozen], [st["result"], st["branch_after"], st["standing_after"], st["pause_end_after"], st["frozen_after"]],
               "canary release trace " + v["name"] + " " + rule)
        if rule == "0.4.2": eq(stale, 0, "no claim held from before an upgrade is accepted after it")
        if rule == "anchor-height-floor": floor_stale += stale             # V-4: the floor alone lets held claims fire
    elif k == "system-canaries":                 # 13.2.1 since 0.3.1: the second standing system freezes
        fired, standing = set(), set()
        for st in v["steps"]:
            op = st["op"]
            if op.startswith("release"): standing.discard(op[-1]); fired.discard(op[-1]); r = "ok"    # since 0.4.2 (SPEC-163) the clear re-arms
            elif op in fired: r = "Invalid"
            else: fired.add(op); r = "Freeze" if ({"A", "B"} - {op}) & standing else "Pause"; standing.add(op)
            eq(r, st["result"], "system canaries " + v["name"])
    elif k == "fee-outflow":                     # 13.3.3, 13.3.5 since 0.4.1 (SPEC-156, O-5): p = min(x, kf), kf = floor(Kf / OUTFLOW_WINDOW); hosts floor(P_s p / x); x - p to the reserve
        K = 2_100_000_000_000 * 125 // 1000; Kf = K * 250 // 1000; kfb = Kf // 1152
        eq([str(K), str(Kf), str(kfb)], [v["k"], v["kf"], v["kf_block"]], "K, Kf and kf at C0")
        F, owed = int(v["fees"]), [int(x) for x in v["owed"]]
        af = K * 500 // 1000 // 1152; g0 = int(v["g_before"]); eq(str(af), v["af_block"], "af at C0")   # 0.4.2 (SPEC-167): af = floor(floor(K phi / 1000) / OUTFLOW_WINDOW), phi 500
        rs = F * 20 // 1000; x = F - rs; p = min(x, kfb); b0 = p; e = min(x - p, af, K - g0); p += e; hs = [o * p // x if x else 0 for o in owed]
        eq([str(rs), str(x), str(b0), str(e), str(g0 + e), str(p), [str(h_) for h_ in hs], str(p - sum(hs)), str(x - p)],
           [v["reserve_share"], v["income"], v["base"], v["excess"], v["g_after"], v["paid"], v["hosts"], v["miner"], v["over_budget"]], "fee outflow " + v["name"])
    elif k == "fee-fill":                        # 13.3.5 since 0.4.2 (SPEC-167): miner pay at a fill of 4,345 bundled transfers at BASE_FEE, G with room
        K = 2_100_000_000_000 * 125 // 1000; kfb = K * 250 // 1000 // 1152; af = K * 500 // 1000 // 1152
        F = 4_345 * 100_000 * v["fill_percent"] // 100; x = F - F * 20 // 1000; p = min(x, kfb) + min(x - min(x, kfb), af, K)
        eq([str(F), str(x), str(kfb), str(af), str(p), str(min(x, kfb)), p * 1000 // x if x else 0],
           [v["fees"], v["income"], v["kf_block"], v["af_block"], v["paid"], v["paid_0_4_1"], v["paid_permille_of_income"]], "fee fill " + str(v["fill_percent"]))
    elif k == "fee-excess-trace":                # SPEC-167's cost in the models' units: the excess fills G, a later withdrawal queues
        K_, kb_, af_, g = v["k"], v["kf_block"], v["af_block"], 0
        eq(af_, 2 if v["rule"] == "0.4.2" else 0, "af of the rule")
        for st in v["steps"]:
            w = st["withdraw"]; cl = "counted" if g + w <= K_ else "queued"
            if cl == "counted": g += w
            x = st["income"]; b_ = min(x, kb_); e = min(x - b_, af_, K_ - g); g += e
            eq([cl, b_, e, b_ + e, x - b_ - e, g], [st["withdrawal"], st["base"], st["excess"], st["paid"], st["to_reserve"], st["g_after"]], "fee excess trace " + v["rule"])
    elif k == "fee-outflow-window":              # one window of honest blocks: the budget per block binds in every block above it (0.4: from a block on)
        Kf = int(v["kf"]); kfb = Kf // 1152; eq(str(kfb), v["kf_block"], "kf")
        F = v["transfers_per_block"] * int(v["fee_per_transfer"]); eq(str(F), v["fees_per_block"], "fees per block")
        paid = over = Fw = 0; first = first4 = None
        K = int(v["k"]); af = K * 500 // 1000 // 1152; eq(str(af), v["af_block"], "af"); g = paid1 = 0; first1 = None
        for b_ in range(v["blocks"]):
            x = F - F * 20 // 1000; p = min(x, kfb)
            if p < x and first1 is None: first1 = b_                       # 0.4.1's rule, for comparison
            paid1 += p
            e = min(x - p, af, K - g); g += e; p += e                         # 0.4.2 (SPEC-167): the excess, counted to G
            if p < x and first is None: first = b_
            paid += p; over += x - p
            p4 = min(x, max(0, Kf - Fw))                                 # 0.4's window counter, for comparison
            if p4 < x and first4 is None: first4 = b_
            Fw += p4
        eq([str(paid), str(over), first, str(g), str(paid1), first1, str(Fw), first4], [v["paid_in_window"], v["to_reserve_over_budget"], v["first_block_over_budget"],
           v["excess_in_window"], v["paid_in_window_0_4_1"], v["first_block_over_budget_0_4_1"], v["paid_in_window_0_4"], v["first_block_over_budget_0_4"]], "fee outflow window " + v["name"])
    elif k == "fee-budget":                      # 13.3.5 since 0.4.1 (SPEC-156, SPEC-158): the block's budget and the load at which it binds
        c = int(v["cap"]); K = c * 125 // 1000; Kf = K * 250 // 1000; kfb = Kf // 1152
        eq([v["permille"], str(K), str(Kf), str(kfb), str(kfb * 1152), str(K + Kf)],
           [250, v["k"], v["kf"], v["kf_block"], v["window_paid_at_most"], v["forger_rate_per_window"]], "fee budget")
        most = lambda f: kfb // (f - f * 20 // 1000)                  # x = 0.98 n f exactly for these fees
        eq([most(100_000), most(800_000)], [v["most_transfers_within_budget_at_base_fee"], v["most_transfers_within_budget_at_8_base_fee"]], "binding load")
        af = K * 500 // 1000 // 1152                                   # 0.4.2 (SPEC-167): paid in full up to kf + af while G has room
        most_v = lambda f: (kfb + af) // (f - f * 20 // 1000)
        eq([v["excess_permille"], str(af), str(af * 1152), most_v(100_000), most_v(800_000)],
           [500, v["af_block"], v["window_excess_at_most"], v["most_transfers_paid_in_full_at_base_fee"], v["most_transfers_paid_in_full_at_8_base_fee"]], "paid in full with the excess")
    elif k == "fee-budget-trace":                # O-5: under 0.4's window budget block 0's miner takes the later blocks' fee income
        Kf, kfb, wn = int(v["kf"]), int(v["kf_block"]), v["blocks"]; eq(Kf // wn, kfb, "kf")
        hon, own = int(v["honest_income_per_block"]), int(v["own_income_block_0"]); Fw = short = p0 = rest = 0
        for b_ in range(wn):
            x = hon + (own if b_ == 0 else 0)
            p = min(x, max(0, Kf - Fw)) if v["rule"] == "0.4" else min(x, kfb)
            Fw += p; short += p < min(x, kfb)
            if b_ == 0: p0 = p
            else: rest += p
        eq([str(p0), str(rest), short, short == 0], [v["paid_block_0"], v["paid_blocks_after_0"], v["blocks_short"], v["every_miner_paid_its_share"]], "O-5 " + v["name"] + " " + v["rule"])
        eq(v["every_miner_paid_its_share"], v["rule"] == "0.4.1", "O-5: 0.4 fails, 0.4.1 holds")
    elif k == "pause-canary-trace":              # P-2 (SPEC-157): since 0.4.1 a canary pause leaves cool_end unchanged
        P, C = v["pause_blocks"], v["cooldown"]; end = cool = 0; refused_after_canary_only = False; miners_set = False
        for st in v["steps"]:
            h = st["h"]
            if st["op"] == "claim-a":
                end = max(end, h + P + 1); ok = True
                if v["rule"] == "0.4": cool = end + C; miners_set = False
            else:
                ok = h < end or h >= cool
                if ok: end = h + P; cool = end + C; miners_set = True
                elif not miners_set: refused_after_canary_only = True
            eq([ok, end, cool], [st["accepted"], st["end"], st["cool_end"]], "pause canary " + v["name"] + " " + v["rule"])
        eq(refused_after_canary_only, v["rule"] == "0.4", "P-2: a cool-down only a canary set refuses the miners under 0.4 only")
    elif k == "fee-outflow-trace":               # the models' trace (yugen-models fees), in units, under 0.3.4 and under the fix
        Ku, Ksu, kf, wn, M_, tau, f_ = v["k"], v["ks"], v["kf"], v["window_blocks"], v["maturity"], v["tau"], v["freeze_at"]
        kfb = v.get("kf_block")                                    # 0.4.1: the budget per block (SPEC-156)
        if kfb is not None: eq(kfb, kf // wn, "kf of the trace")
        pend = []; ext = rsv = Fw = G = I = 0; hb = None
        for st in v["steps"]:
            h = st["h"]
            if h % wn == 0 and st is next(x for x in v["steps"] if x["h"] == h): G = I = Fw = 0
            if kfb is not None and h != hb: Fw = 0; hb = h
            x = 1 if kf is None else min(1, (kf if kfb is None else kfb) - Fw); rsv += 1 - x; Fw += x
            if x: pend.append((h, x))
            a_ = st["withdraw"]
            if a_ == 0: c = "none"
            elif G + a_ > Ku: c = "queued"
            elif a_ <= tau and I + a_ <= Ksu: G += a_; I += a_; ext += a_; c = "immediate"
            else: G += a_; pend.append((h, a_)); c = "maturing"
            eq([x, 1 - x, c], [st["fee_to_forger"], st["fee_to_reserve"], st["class"]], "fee trace step")
        ext += sum(q for c_, q in pend if c_ + M_ <= f_)
        eq([ext, sum(q for c_, q in pend if c_ + M_ > f_), rsv, Ku + (kf or 0)], [v["extracted"], v["voided"], v["to_reserve"], v["window_cap"]], "fee trace " + v["name"])
        eq(ext <= Ku + (kf or 0), v["within_window_cap"], "window cap " + v["name"]); eq(v["within_window_cap"], v["rule"] != "0.3.4", "O-4: 0.3.4 exceeds K, the fixes do not")
    elif k in ("extraction-bound", "extraction-trace"):   # 13.3.5: per window (SPEC-101); since 0.3.4 over [a, E + 1) with the exempt withdrawal (SPEC-128)
        a, E, ha = v["a"], v["e"], v["h_act"]; phi = int(v.get("phi", "0")); fired = v.get("funded_note_fired", True)
        def KK(w):
            K = cap(ha + w * 1152, ha, 2_100_000_000_000, 103_680, 64 * 2_100_000_000_000, None) * 125 // 1000; return K, K * 250 // 1000
        W = lambda x: range((a - ha) // 1152, (x - 1 - ha) // 1152 + 1) if x > a else range(0)
        Ell = E - 1152 if E >= 1152 else None                       # the last creation height whose maturity ends at or before E
        eq(Ell, v["e_last_matured"], "last matured creation height")
        Em = min(E + 1, Ell + 1) if Ell is not None else a
        b4 = sum(KK(w)[1] for w in W(E + 1)) + sum(KK(w)[0] - KK(w)[1] for w in W(Em)) + phi * max(0, Em - a) + (100_000_000 if fired else 0)
        eq(str(b4), v["bound_0_3_4"], "extraction bound as 0.3.4 wrote it")
        KF = lambda w: KK(w)[0] * 250 // 1000                        # 0.4 (SPEC-148, O-4): Kf = floor(K * OUTFLOW_FEE_PERMILLE / 1000), provisional 250 since 0.4.1 (SPEC-158)
        b = sum(KK(w)[1] for w in W(E + 1)) + sum(KK(w)[0] - KK(w)[1] + KF(w) for w in W(Em)) + (100_000_000 if fired else 0)
        eq(str(b), v["bound"], "extraction bound")
        if k == "extraction-bound": eq(str(sum(KF(w) for w in W(Em))), v["fee_term"], "fee term")
        else: eq(int(v["extracted"]), b4, "a trace without fee income attains the withdrawal part")
        Eb = E - 1153 if E >= 1153 else None                        # 0.3.3: maturity ending before E, windows of [a, E), no exemption
        Em3 = min(E, Eb) if Eb is not None else a
        b3 = sum(KK(w)[1] for w in W(E)) + sum(KK(w)[0] - KK(w)[1] for w in W(Em3)) + phi * max(0, Em3 - a)
        eq(str(b3), v["bound_0_3_3"], "extraction bound as 0.3.3 wrote it")
        if k == "extraction-bound":
            eq(Em, v["e_m"], "E_m")
            K0, Ks0 = KK((a - ha) // 1152)
            eq(str(Ks0 * len(W(E + 1)) + (K0 - Ks0) * len(W(Em)) + phi * max(0, Em - a) + (100_000_000 if fired else 0)), v["single_window_k_bound"], "0.3 form")
            eq(b >= int(v["single_window_k_bound"]), True, "per-window bound at least the 0.3 form")
        else:                                                       # replay the trace: classes, maturity, what was taken
            G = I = 0; win = None; got = 0; ready = {}
            for st in v["steps"]:
                h, amt = st["h"], int(st["amount"])
                if (h - ha) // 1152 != win: win = (h - ha) // 1152; G = I = 0
                K, Ks = KK(win)
                if st["op"] == "withdraw":
                    cls = "Queued" if G + amt > K else ("Immediate" if amt <= 10_000_000_000 and I + amt <= Ks else "Maturing")
                    eq(cls, st["class"], "trace class"); G += amt
                    if cls == "Immediate": I += amt; got += amt
                    else: eq(h + 1152, st["spendable_from"], "spendable from"); ready[h + 1152] = amt
                elif st["op"] == "spend-matured": eq(ready.pop(h), amt, "matured amount"); got += amt
                else: eq((st["op"], amt, h), ("funded-note-spend", 100_000_000, E), "exempt withdrawal at the freeze"); got += amt
            eq(str(got), v["extracted"], "extracted")
            eq([got <= b, got <= b3], [v["within_bound"], v["within_bound_0_3_3"]], "within bound " + v["name"])
            eq(got == b4, True, "trace attains the bound's withdrawal part " + v["name"])   # no fee income in the trace; 0.4 adds the Kf term on top
    elif k == "settlement":                      # 13.3.9; the bounty since 0.3.1 (SPEC-105)
        B, Z = int(v["balance"]), v["cutoff"]
        cl = [(int(a), c, late) for a, c, late in v["claims"]]
        paid, R = [0] * len(cl), B
        for rnd in (False, True):
            for b in sorted({min(c, Z) for _, c, l in cl if l == rnd}):
                idx = [i for i, (_, c, l) in enumerate(cl) if l == rnd and min(c, Z) == b]
                Vt = sum(cl[i][0] for i in idx)
                if Vt <= R:
                    for i in idx: paid[i] = cl[i][0]
                    R -= Vt
                else:
                    for i in idx: paid[i] = cl[i][0] * R // Vt
                    R = 0
        over = max(0, sum(a for a, _, _ in cl) - B)
        eq([str(x) for x in paid], v["paid"], "settlement " + v["name"]); eq([str(R), str(over)], [v["rest"], v["over_claim"]], "rest and over-claim " + v["name"])
        left = max(0, min(sum(int(x) for x in v["bounty_claims"]), int(v["outside"]) + R) - v["lambda"] * over); bp = []
        for c in v["bounty_claims"]: x = min(int(c), left); left -= x; bp.append(str(x))
        eq(bp, v["bounty"], "bounty " + v["name"])

eq(floor_stale > 0, True, "V-4: under the anchor-height floor alone a claim held from before an upgrade fires (the floor is not sufficient)")
# section 13.3 since 0.3.4 (SPEC-127 to SPEC-131): the traces of findings K-2, O-3 and I-2,
# the over-claim with the unspent funded note, the incentive region of I-3
C0, VC, BAC, BMIN, LAM = 2_100_000_000_000, 100_000_000_000, 100_000_000, 2_100_000_000_000 // 20, 2
A0 = (C0 // 20 - BAC) + (C0 // 10 - 4 * BAC)                       # root output rest + reserve free part at activation
ent = lambda B, sp=100: max(BMIN, B * sp // 1000)
def payoff(T, O, E, A, cap_first=True):                             # T + now + deferred (SPEC-129: cap, then net)
    now = min(BAC, E)
    d = max(0, min(E - now, A) - LAM * O) if cap_first else min(max(0, E - now - LAM * O), A)
    return T + now + d
def settle(B, Z, cl):
    paid, R = [0] * len(cl), B
    for b in sorted({min(c, Z) for _, c, _ in cl}):
        idx = [i for i, (_, c, _) in enumerate(cl) if min(c, Z) == b]; Vt = sum(cl[i][0] for i in idx)
        if Vt <= R:
            for i in idx: paid[i] = cl[i][0]
            R -= Vt
        else:
            for i in idx: paid[i] = cl[i][0] * R // Vt
            R = 0
    return paid, R
def check_safety_034():
    for v in load("safety.json"):
        k = v["kind"]
        if k == "funded-note-firing":                # K-2 (SPEC-127): B = CANARY_VALUE at activation
            b0 = VC if v["rule"] == "0.3.4" else 0; eq(str(b0), v["balance_at_activation"], "balance at activation " + v["name"])
            notes, bal = VC, b0
            for st in v["steps"]:
                if st["op"] == "deposit": notes += int(st["amount"]); bal += int(st["amount"])
                elif st["op"] == "funded-note-spend":
                    eq([st["exempt_withdrawal"], st["output_note"]], [str(BAC), str(VC - BAC)], "funded note spend (SPEC-107)")
                    notes += VC - BAC - VC; bal -= BAC
                eq([str(notes), str(bal)], [st["notes"], st["balance"]], "notes and balance " + v["name"])
            eq(notes == bal, v["pool_holds_every_note"], "Theorem V' " + v["name"])
            eq(v["freeze_height"] - 96, v["cutoff"], "cut-off")
            cl = [(int(a), c, l) for a, c, l in v["claims"]]; paid, R = settle(bal, v["cutoff"], cl)
            eq([[str(x) for x in paid], str(R)], [v["paid"], v["rest"]], "settlement " + v["name"])
            eq(str(cl[0][0] - paid[0]), v["alice_loss"], "Alice's loss " + v["name"])
            if v["rule"] == "0.3.4": eq(v["alice_loss"], "0", "firing the funded note alone costs the honest holder nothing")
        elif k == "bounty-netting-trace":            # I-2 (SPEC-129)
            B, T, A = int(v["pool"]), int(v["stolen"]), int(v["sources"])
            E0, E = ent(B), ent(B - T); eq([str(E0), str(E)], [v["entitlement_at_once"], v["entitlement_after_theft"]], "entitlements")
            P0 = payoff(0, 0, E0, A); eq(str(P0), v["fire_at_once"], "fire at once")
            P, P3 = payoff(T, T, E, A), payoff(T, T, E, A, cap_first=False)
            eq([str(P), str(P3)], [v["payoff"], v["payoff_0_3_3"]], "payoffs " + v["name"])
            eq([P > P0, P3 > P0], [v["steal_then_fire_beats_firing_at_once"], v["steal_then_fire_beats_firing_at_once_0_3_3"]], "dominance " + v["name"])
            eq(P > P0, False, "SPEC-129: firing at once is best " + v["name"])
        elif k == "over-claim":                      # SPEC-131: O = max(0, V + CANARY_VALUE [nf* unspent] - B_f)
            Vf, Bf = int(v["total_face"]), int(v["balance_at_freeze"])
            eq([str(max(0, Vf + (VC if v["funded_note_unspent"] else 0) - Bf)), str(max(0, Vf - Bf))], [v["over_claim"], v["over_claim_without_the_note"]], "over-claim " + v["name"])
        elif k == "canary-value-masking":            # SPEC-131 on the I-2 trace: the unspent note's value never hides theft
            H, Bf, T, A = int(v["honest_value"]), int(v["balance_at_freeze"]), int(v["stolen"]), int(v["sources"])
            eq(Bf, H + VC - T, "balance at freeze"); R = Bf - H; eq(str(R), v["remainder"], "remainder")
            P0 = payoff(0, 0, ent(H + VC), A + VC); eq(str(P0), v["fire_at_once"], "fire at once")
            O, Ow = max(0, H + VC - Bf), max(0, H - Bf)
            eq([str(O), str(Ow)], [v["over_claim"], v["over_claim_without_the_note"]], "over-claims " + v["name"])
            P, Pw = payoff(T, O, ent(Bf), A + R), payoff(T, Ow, ent(Bf), A + R)
            eq([str(P), str(Pw)], [v["payoff"], v["payoff_without_the_note"]], "payoffs " + v["name"])
            eq([P > P0, Pw > P0], [v["steal_then_fire_beats_firing_at_once"], v["steal_then_fire_beats_firing_at_once_without_the_note"]], "dominance " + v["name"])
            eq(P > P0, False, "SPEC-131: firing at once is best " + v["name"])
        elif k == "incentive-region":                # I-3 (SPEC-130): R1 to R3
            c, B, N, L, A = (int(v[x]) for x in ("cap", "pool", "windows", "unclaimed", "sources"))
            K = c * v["outflow_cap_permille"] // 1000; Ks = K * v["outflow_immediate_permille"] // 1000
            Q = min(B, N * Ks + max(0, N - v["maturity_windows"]) * (K - Ks))
            E = max(int(v["bounty_min"]), B * v["bounty_freeze_permille"] // 1000); n = min(int(v["at_claim"]), E)
            D = min(E - n, A + L); binds = E - n >= A + L
            r1, r2, r3 = Q <= D, L == 0 or binds, v["lambda"] >= 1 or (Q <= L and binds)
            eq([str(Q), str(E), str(D), r1, r2, r3, r1 and r2 and r3], [v["q"], v["entitlement"], v["d"], v["r1"], v["r2"], v["r3"], v["firing_at_once_dominates"]], "region " + v["name"])
check_safety_034()

# section 11.4: hash-to-point and the Falcon constraints on the stored vectors
def htp(nonce, m):
    z = shake(nonce + m, 1360); out = []
    for u in range(680):
        t = 256 * z[2 * u] + z[2 * u + 1]
        if t < 61445: out.append(t % 12289)
    assert len(out) >= 512
    return out[:512]
def unpack14(pk):
    assert pk[0] == 9; bits = int.from_bytes(pk[1:], "big")
    return [(bits >> (14 * (511 - i))) & 0x3fff for i in range(512)]
for v in load("falcon.json"):
    if v["kind"] == "framing-coincidence":  # SPEC-51
        r, m = hx(v["nonce"]), hx(v["sig_digest"])
        eq(r[:4] + r[4:12], b"Yg\x00\x71" + le(92, 8), "coincidence prefix")
        eq(shake(r + m), HV(0x71, r[12:] + m), "framing coincidence")
        continue
    if v["kind"] != "accept": continue
    c = htp(hx(v["nonce"]), hx(v["sig_digest"]))
    eq(b"".join(le(x, 2) for x in c), hx(v["hash_to_point_le16"]), "hash-to-point")
    h = unpack14(hx(v["pk"])); s2b = hx(v["s2_le16"])
    s2 = [int.from_bytes(s2b[2 * i:2 * i + 2], "little", signed=True) for i in range(512)]
    prod = [0] * 512
    for a in range(512):
        if s2[a]:
            for b in range(512):
                if a + b < 512: prod[a + b] += s2[a] * h[b]
                else: prod[a + b - 512] -= s2[a] * h[b]
    norm = 0
    for t in range(512):
        s1 = (c[t] - prod[t]) % 12289
        if s1 > 6144: s1 -= 12289
        norm += s1 * s1 + s2[t] * s2[t]
    eq(norm <= 34034726 and all(x <= 12288 for x in h) and all(abs(x) <= 2047 for x in s2), True, "Falcon F1..F5")
print(f"ok: {checks} values recomputed from the specification")
