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

# section 13.3: the safety arithmetic, from the formulas of §13.3. Since 0.6.0 (free movement,
# SPEC-226 to SPEC-233): the provers' pay (13.3.3) and the pool cap schedule with the turnstile and
# the block's running debit (13.3.2, 13.3.6). The ratchet, outflow, maturity, pause, bounty, reserve,
# fee-budget and settlement checks of 0.5.5 are gone with their rules and their vectors.
MAX_MONEY = 2_100_000_000_000_000
def well_formed(sched):                          # 13.3.6: the five conditions
    return (len(sched) > 0 and sched[0][0] == 0
            and all(sched[i][0] < sched[i + 1][0] for i in range(len(sched) - 1))
            and all(sched[i][1] <= sched[i + 1][1] for i in range(len(sched) - 1))
            and all(0 <= c <= MAX_MONEY for _, c in sched))
def cap_at(sched, h):                            # the cap of the last entry whose height is at or below h
    return [c for hh, c in sched if hh <= h][-1]
def pool_block(cap, B0, ts):                     # 13.3.2 (turnstile, rule DR), 13.3.6 (leaf deposit), 15.6 S3
    B, D, fees, skipped, steps = B0, 0, 0, 0, []
    for t in ts:
        vb = int(t["vb_out"]) - int(t["vb_in"]); fee = int(t["fee"]); d = vb + fee
        after = B - d
        if vb < 0 and not t["leaf"] and after > cap:               # S3: decided before the turnstile; nothing moves
            skipped += fee; steps.append((d, "skipped", B, D)); continue
        if not (0 <= after <= MAX_MONEY) or not (-MAX_MONEY <= D + d <= MAX_MONEY):
            steps.append((d, "bad-yugen-turnstile", B, D)); return steps, "bad-yugen-turnstile", B0, 0, 0, 0
        if vb < 0 and t["leaf"] and after > cap:
            steps.append((d, "bad-yugen-value-cap", B, D)); return steps, "bad-yugen-value-cap", B0, 0, 0, 0
        B, D, fees = after, D + d, fees + fee; steps.append((d, "applied", B, D))
    return steps, "valid", B, D, fees, skipped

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

npc = 0
for v in load("safety.json"):
    k = v["kind"]
    if k == "host-fees" and "tree_encoding" in v:   # 15.2: a merge of one child carries no record list
        e = hx(v["tree_encoding"])                # the payee table, then 0x01 || 0x01 || node_1
        p_ = 2
        for _ in range(int.from_bytes(e[0:2], "little")): p_ += 1 + e[p_]
        # with a record index written after k, its bytes 01 00 are read as the child: a merge of no children
        eq("Arity" if e[p_:p_ + 2] == b"\x01\x01" and e[p_ + 2:p_ + 4] == b"\x01\x00" else "ok", v["result"], "host fees " + v["name"])
    elif k == "host-fees" and "bundles" in v:     # 13.3.3 at block level since 0.6.0 (SPEC-230): P_s first paid, unscaled; the miner keeps the rest
        pays = [bundle_pay(ptree(b_["tree"]), papplied(b_["applied"])) for b_ in v["bundles"]]
        F = sum(x[0] for x in pays); owed = block_owed(pays)
        eq([str(F), [[o[0].hex(), str(o[1]), o[2]] for o in owed], str(F - sum(o[1] for o in owed)), [[o[0].hex(), str(o[1])] for o in owed]],
           [v["fees"], v["owed"], v["miner"], v["run"]], "host fees " + v["name"])
        eq(all(o[1] > 0 for o in owed) and 10 * (F - sum(o[1] for o in owed)) >= 4 * F, True, "no zero-value entry; the includer keeps at least 400 permille")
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
    elif k == "pool-cap" and v["case"] == "schedule":   # 13.3.6 since 0.6.0 (SPEC-227)
        npc += 1
        sched = [(h, int(c)) for h, c in v["schedule"]]
        eq(well_formed(sched), v["well_formed"], "schedule well formed " + v["name"])
        eq(v["error"] is None, v["well_formed"], "an error label exactly when malformed " + v["name"])
        if v["well_formed"]:
            eq([[h, str(cap_at(sched, h))] for h, _ in v["lookups"]], v["lookups"], "cap(h) " + v["name"])
        else: eq("lookups" in v, False, "no lookup in a malformed schedule")
    elif k == "pool-cap" and v["case"] == "block":      # 13.3.2, 13.3.6, 15.6 S3 since 0.6.0 (SPEC-227, SPEC-228)
        npc += 1
        sched = [(h, int(c)) for h, c in v["schedule"]]; eq(well_formed(sched), True, "block schedule " + v["name"])
        c_ = cap_at(sched, v["h"]); eq(str(c_), v["cap"], "cap in force " + v["name"])
        steps, res, B, D, fees, skipped = pool_block(c_, int(v["balance_before"]), v["transfers"])
        eq([dict(debit=str(d), result=r, balance=str(b), running_debit=str(dd)) for d, r, b, dd in steps], v["steps"], "pool steps " + v["name"])
        eq([res, str(B), str(D), str(fees), str(skipped)], [v["result"], v["balance_after"], v["running_debit"], v["fees"], v["skipped_fees"]], "pool block " + v["name"])
        for t in v["transfers"]:                 # every vector's transfers are within 7.1's range, fees below 2^20
            assert 0 <= int(t["vb_in"]) <= MAX_MONEY and 0 <= int(t["vb_out"]) <= MAX_MONEY and int(t["fee"]) < 2**20
    else: eq(k, "a safety kind this checker knows", "safety kind")
pc = {x["name"]: x for x in load("safety.json") if x["kind"] == "pool-cap"}
eq(pc["activation-one-entry-1000000-yec"]["schedule"], [[0, "100000000000000"]], "the activation schedule: one entry, 1,000,000 YEC")
eq([pc[n]["result"] for n in ("leaf-deposit-to-exactly-the-cap", "leaf-deposit-one-zatoshi-above-the-cap", "raise-leaf-deposit-one-block-before", "raise-leaf-deposit-at-the-raise-height",
                               "cap-max-money-leaf-deposit-to-exactly-max-money", "cap-max-money-leaf-deposit-one-zatoshi-above", "whole-pool-withdrawn-by-one-leaf")],
   ["valid", "bad-yugen-value-cap", "bad-yugen-value-cap", "valid", "valid", "bad-yugen-turnstile", "valid"], "the pool-cap cases of 13.3.6")
eq([s_["result"] for s_ in pc["bundled-deposit-past-the-cap-is-skipped"]["steps"]] + [pc["bundled-deposit-past-the-cap-is-skipped"]["skipped_fees"]], ["applied", "skipped", "applied", "100000"], "S3 skips and its fee is not a block fee")
eq(npc >= 40, True, "pool-cap vectors present")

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
