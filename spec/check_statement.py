#!/usr/bin/env python3
"""Independent evaluation of the wallet statement (spec/yugen-protocol.md
version 0.4, §11) on every stored vector of vectors/statement.json (note tree
T1) and vectors/statement_t1b.json (note tree T1b), the public-input prechecks of
§11.1.1 on vectors/prechecks.json, and the Falcon coverage set of
vectors/falcon_coverage.json; Python standard library only.

Written from the specification text alone, without reading yugen-ref/src: it
is a second implementation of constraints C0 to C11, including the Falcon
checks F2 to F5 of §11.4 (integer polynomial arithmetic modulo 12289 and the
SHAKE256 hash-to-point). For each vector it computes the verdict ("ok" or the
label of the first violated constraint in the order of §11.6) and compares it
with the recorded one.

Run: python3 -I spec/check_statement.py   (from the repository root)
"""
import hashlib, json, os, sys

V = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "vectors")
def hx(s): return bytes.fromhex(s)
def le(n, k): return n.to_bytes(k, "little")
def shake(b, n=32): return hashlib.shake_256(b).digest(n)

# §3.2 registry since 0.4: (mode, body length, output length) for the identifiers the statement uses;
# 48-byte outputs for the binding set (SPEC-133)
REG = {0x10: ("fixed", 32, 48), 0x11: ("fixed", 32, 32), 0x12: ("fixed", 930, 32), 0x13: ("fixed", 64, 32),
       0x14: ("fixed", 172, 48), 0x15: ("keyed", 128, 32), 0x16: ("fixed", 33, 48), 0x1e: ("fixed", 32, 32),
       0x20: ("fixed", 48, 48), 0x21: ("node", 228, 48), 0x2c: ("node", 108, 48), 0x72: ("fixed", 80, 32),
       0x73: ("fixed", 64, 48), 0x74: ("node", 108, 48)}
def H(i, body):
    mode, n, o = REG[i]
    if mode == "node" or len(body) != n: raise ValueError(f"body length {len(body)} for id {i:#x}")  # §3.1
    return shake(b"Yg\x00" + bytes([i]) + body, o)
def HN(i, level, kids):                          # §3.1 since 0.4 (SPEC-134): level, 11 zero bytes, children on 16-byte boundaries
    mode, n, o = REG[i]
    c = [kids[48 * j:48 * j + 48] for j in range(len(kids) // 48)]
    if mode != "node" or len(kids) % 48: raise ValueError(f"tree-node call for id {i:#x}")
    if len(c) == 4: body = bytes([level]) + bytes(11) + c[0] + c[1] + bytes(24) + c[2] + c[3]
    else: body = bytes([level]) + bytes(11) + b"".join(c)
    if len(body) != n: raise ValueError(f"tree-node call for id {i:#x}")
    return shake(b"Yg\x00" + bytes([i]) + body, o)
def PRF(i, k, m):
    assert len(k) == 32
    return H(i, k + m)

ASSET_YEC = 0
Q, N, BOUND, K_HTP = 12289, 512, 34034726, 680

class Fail(Exception):
    pass
def need(cond, label):
    if not cond: raise Fail(label)

def root(leaf, pos, path):                       # §6: T1 (60 x 48 bytes: 4-ary, depth 20) or T1b (40 x 48: binary, depth 40)
    cur = leaf
    if len(path) == 40 * 48:                     # T1b: bit l-1 of pos set means the right child
        for l in range(1, 41):
            s = path[48 * (l - 1):48 * l]
            cur = HN(0x2c, l, cur + s if (pos >> (l - 1)) & 1 == 0 else s + cur)
        return cur
    if len(path) != 60 * 48: raise Fail("C5")
    for l in range(1, 21):
        g = (pos >> (2 * (l - 1))) & 3
        sib = [path[(l - 1) * 144 + 48 * s:(l - 1) * 144 + 48 * s + 48] for s in range(3)]
        cur = HN(0x21, l, b"".join(sib[:g] + [cur] + sib[g:]))
    return cur
def reg_root(leaf, rpos, rpath):                 # §13.1.4
    cur = leaf
    for l in range(1, 41):
        s = rpath[48 * (l - 1):48 * l]
        cur = HN(0x74, l, cur + s if (rpos >> (l - 1)) & 1 == 0 else s + cur)
    return cur
def dec_h(pk):                                   # enc(h), §11.4: 0x09 then 512 x 14 bits, MSB first
    assert len(pk) == 897 and pk[0] == 0x09
    bits = int.from_bytes(pk[1:], "big")
    return [(bits >> (14 * (511 - t))) & 0x3fff for t in range(N)]
def htp(r, m):                                   # F2
    z = shake(r + m, 2 * K_HTP)
    c = []
    for u in range(K_HTP):
        t = 256 * z[2 * u] + z[2 * u + 1]
        if t < 61445:
            c.append(t % Q)
            if len(c) == N: break
    return c
def negacyclic(s2, h):                           # (s2 * h) mod (x^512 + 1), over the integers
    p = [0] * N
    for a in range(N):
        if s2[a] == 0: continue
        for b in range(N):
            if a + b < N: p[a + b] += s2[a] * h[b]
            else: p[a + b - N] -= s2[a] * h[b]
    return p

def evaluate(pub, w, skip_c0=False):
    nf = {1: hx(pub["nf_1"]), 2: hx(pub["nf_2"])}
    cm = {1: hx(pub["cm_1"]), 2: hx(pub["cm_2"])}
    mode = int(pub["auth_mode"])
    sp = {i: w[f"spend_{i}"] for i in (1, 2)}
    out = {j: w[f"output_{j}"] for j in (1, 2)}
    # C0: distinct nullifiers, on public inputs (SPEC-38)
    need(skip_c0 or nf[1] != nf[2], "C0")
    # C1
    need(mode in (0, 1) and all(int(sp[i]["is_dummy"]) in (0, 1) for i in (1, 2)), "C1")
    # C2
    v = {i: int(sp[i]["v"]) for i in (1, 2)}
    wv = {j: int(out[j]["v"]) for j in (1, 2)}
    need(all(0 <= x < 2**64 for x in list(v.values()) + list(wv.values())), "C2")
    need(all(0 <= int(sp[i]["pos"]) < 2**40 for i in (1, 2)), "C2")
    if mode == 1:                                # rpos_i exists in the mode-1 witness only (§11.2)
        need(all(0 <= int(sp[i]["reg_pos"]) < 2**40 for i in (1, 2)), "C2")
    pk = hx(w["pk"])
    nkc = {}
    for i in (1, 2):
        s = sp[i]
        if int(s["is_dummy"]) == 1:              # C3.i
            need(v[i] == 0 and nf[i] == H(0x1e, hx(s["dx"])), f"C3.{i}")
        else:                                    # C4.i, C5.i
            nk = hx(s["nk_d"])
            nkc[i] = H(0x10, nk)
            sig = H(0x12, b"\x01" + pk + hx(s["salt"]))
            auth = H(0x13, hx(s["rkh"]) + sig)
            cmin = H(0x14, le(ASSET_YEC, 4) + le(v[i], 8) + auth + nkc[i] + hx(s["rho"]) + hx(s["rcm"]))
            need(nf[i] == PRF(0x15, nk, hx(s["rho"]) + cmin), f"C4.{i}")
            need(root(H(0x20, cmin), int(s["pos"]), hx(s["path"])) == hx(pub["anchor_root"]), f"C5.{i}")
    for j in (1, 2):                             # C6.j
        o = out[j]
        need(cm[j] == H(0x14, le(ASSET_YEC, 4) + le(wv[j], 8) + hx(o["auth"]) + hx(o["nkc"])
                        + H(0x16, nf[1] + bytes([j])) + hx(o["rcm"])), f"C6.{j}")
    need(v[1] + v[2] + int(pub["vb_in"]) == wv[1] + wv[2] + int(pub["fee"]) + int(pub["vb_out"]), "C7")
    h = dec_h(pk)
    need(all(0 <= x <= 12288 for x in h), "C8")
    if mode == 0:                                # C9: F2..F5
        c = htp(hx(w["sig_nonce"]), hx(pub["sig_digest"]))
        need(len(c) == N, "C9.F2")
        s2b = hx(w["sig_s2_le16"])
        s2 = [int.from_bytes(s2b[2 * t:2 * t + 2], "little", signed=True) for t in range(N)]
        need(all(-2047 <= x <= 2047 for x in s2), "C9.F3")
        p = negacyclic(s2, h)
        norm = 0
        for t in range(N):
            s1 = (c[t] - p[t]) % Q
            if s1 > 6144: s1 -= Q                # the unique s1 in [-6144, 6144]
            k, r = divmod(c[t] - p[t] - s1, Q)
            need(r == 0 and abs(k) < 2**20, "C9.F4")
            norm += s1 * s1 + s2[t] * s2[t]
        need(norm <= BOUND, "C9.F5")
    else:
        for i in (1, 2):
            s = sp[i]
            if int(s["is_dummy"]) != 0: continue
            rk = hx(s["rk"])
            need(hx(s["rkh"]) == H(0x11, rk), f"C10.{i}")      # C10.i
            t = H(0x72, nkc[i] + rk)                            # C11.i
            lo, hi = hx(s["reg_lo"]), hx(s["reg_hi"])
            need(int.from_bytes(lo, "big") < int.from_bytes(t, "big") < int.from_bytes(hi, "big"), f"C11.{i}")
            need(reg_root(H(0x73, lo + hi), int(s["reg_pos"]), hx(s["reg_path"])) == hx(pub["reg_root"]), f"C11.{i}")
    return "ok"

def precheck(pub, modes, scheme):                # §11.1.1: PC-1 (P8), then PC-2 (C0); since 0.4 one consensus mode per scheme (SPEC-150)
    mode = int(pub["auth_mode"])
    if scheme not in (1, 2) or modes[scheme - 1] is None or modes[scheme - 1] not in (0, 1): return "P8"
    if mode != modes[scheme - 1] + 2 * (scheme - 1): return "P8"
    if pub["nf_1"] == pub["nf_2"]: return "C0"
    return "accept"

def check_prechecks(stmt):
    by = {x["name"]: x for x in stmt}
    bad = 0
    pcs = json.load(open(os.path.join(V, "prechecks.json")))["vectors"]
    for x in pcs:
        sv = by[x["statement_vector"]]
        got = precheck(x["public"], x["consensus_auth_modes"], x["scheme"])
        ok = x["public"] == sv["public"] and got == x["expect"]
        # A vector refused by a precheck whose leaf constraints hold: C1 to C11
        # are evaluated by skipping C0 (the label C0 can only come from C0).
        try:
            v = evaluate(x["public"], sv["witness"], skip_c0=True)
        except Fail as e:
            v = str(e)
        ok = ok and ((v == "ok") == x["leaf_constraints_hold"])
        if not ok:
            bad += 1
            print(f"MISMATCH precheck {x['name']}: recorded {x['expect']}/{x['leaf_constraints_hold']}, computed {got}/{v}")
    return bad, len(pcs)

def check_coverage():                            # §11.4 coverage set: F2 to F5 and the recorded values
    vecs = json.load(open(os.path.join(V, "falcon_coverage.json")))["vectors"]
    bad, hits, hv, cv = 0, set(), set(), set()
    s2r, s1r, kr = [0, 0], [0, 0], [0, 0]
    summary = None
    for x in vecs:
        if x["kind"] == "coverage-summary":
            summary = x
            continue
        m, r = hx(x["sig_digest"]), hx(x["nonce"])
        h = dec_h(hx(x["pk"]))
        sig = hx(x["signature"])
        z = shake(r + m, 2 * K_HTP)
        draws = []
        for u in range(K_HTP):
            t = 256 * z[2 * u] + z[2 * u + 1]
            draws.append(t)
            if sum(1 for d in draws if d < 61445) == N: break
        c = htp(r, m)
        s2 = [int.from_bytes(hx(x["s2_le16"])[2 * t:2 * t + 2], "little", signed=True) for t in range(N)]
        p = negacyclic(s2, h)
        s1, k = [], []
        for t in range(N):
            y = (c[t] - p[t]) % Q
            if y > 6144: y -= Q
            s1.append(y); k.append((c[t] - p[t] - y) // Q)
        norm = sum(a * a for a in s1) + sum(a * a for a in s2)
        rec = lambda f, w: [int.from_bytes(hx(x[f])[w * t:w * t + w], "little", signed=True) for t in range(N)]
        ok = (sig[0] == 0x39 and sig[1:41] == r and len(c) == N and all(0 <= a <= 12288 for a in h)
              and all(-2047 <= a <= 2047 for a in s2) and norm <= BOUND and str(norm) == x["norm"]
              and rec("hash_to_point_le16", 2) == c and rec("s1_le16", 2) == s1 and rec("k_le32", 4) == k
              and all(abs(a) < 2**20 for a in k) and x["last_accepted_draw"] == len(draws) - 1
              and x["rejected_draws"] == sum(1 for d in draws if d >= 61445)
              and m == shake(b"YugenFalconSigV1" + b"\x0f" + b"YugenTransferV1" + hx(x["transfer_hash"]), 64))
        mine = {f"h={a}" for a in h} | {f"c={a}" for a in c} | {f"t={a}" for a in draws} \
            | {f"s2={a}" for a in s2} | {f"s1={a}" for a in s1} | {f"k={a}" for a in k}
        want = set(x["hits"])
        ok = ok and want <= mine
        hits |= want; hv |= set(h); cv |= set(c)
        s2r = [min(s2r[0], min(s2)), max(s2r[1], max(s2))]
        s1r = [min(s1r[0], min(s1)), max(s1r[1], max(s1))]
        kr = [min(kr[0], min(k)), max(kr[1], max(k))]
        if not ok:
            bad += 1
            print(f"MISMATCH coverage key {x['key_index']} message {x['message_index']}")
    ok = (summary is not None and set(summary["targets_hit"]) <= hits and summary["distinct_h_values"] == len(hv)
          and summary["distinct_c_values"] == len(cv) and summary["s2_range"] == s2r
          and summary["s1_range"] == s1r and summary["k_range"] == kr)
    if not ok:
        bad += 1
        print("MISMATCH coverage summary")
    return bad, len(vecs)

def run_statement(fname, tree):
    vecs = json.load(open(os.path.join(V, fname)))["vectors"]
    bad = 0
    for x in vecs:
        try:
            got = evaluate(x["public"], x["witness"])
        except Fail as e:
            got = str(e)
        if got != x["expect"]:
            bad += 1
            print(f"MISMATCH {x['name']}: recorded {x['expect']}, computed {got}")
    if bad: sys.exit(f"{bad} of {len(vecs)} statement vectors of {fname} disagree")
    print(f"ok: {len(vecs)} statement vectors ({tree}) evaluated independently, verdicts and labels agree")
    return vecs

def main():
    vecs = run_statement("statement.json", "note tree T1")
    run_statement("statement_t1b.json", "note tree T1b")
    bad, n = check_prechecks(vecs)
    if bad: sys.exit(f"{bad} of {n} precheck vectors disagree")
    print(f"ok: {n} precheck vectors (§11.1.1) agree")
    bad, n = check_coverage()
    if bad: sys.exit(f"{bad} of {n} Falcon coverage vectors disagree")
    print(f"ok: {n} Falcon coverage vectors (§11.4) recomputed, F2 to F5 hold, recorded values and hits agree")

if __name__ == "__main__":
    main()
