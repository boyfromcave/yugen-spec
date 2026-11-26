#!/usr/bin/env python3
"""For each 0.3.1 node-rule change, puts the 0.3 rule back into a copy of the independent
Python checkers and shows that the committed vectors then fail: every change has a vector
(negative or rule sequence) that an implementation of the 0.3 rule gets wrong. Since 0.3.2 also
the proof-count rule (SPEC-109) taken out, and since 0.3.3 the two readings of the exit
registry that 0.3.3's vectors exclude (SPEC-112): C11 comparing little-endian, and the range
leaf hashed over byte-reversed bounds; since 0.3.4 each fix of the models' findings K-2, O-3,
I-2 and I-3 and the SPEC-131 over-claim term put back (SPEC-127 to SPEC-131), and SPEC-132's derived
leaf limits replaced by the 0.3.3 constant or dropped; since 0.4 each 0.4 rule put back to its 0.3.4
form (SPEC-133 to SPEC-140): the binding set read at 32 bytes, the tree node without its alignment
padding or T1b's node under T1's identifier, the anchor block hash left out of the transfer hash, the
activation bound on anchors dropped, rho at 32 bytes, the encapsulation-key check at ML-KEM-768's
lengths, the seed rule accepting a 128-bit mnemonic without the label, the scheme-2 flag accepted,
and the 0.3.4 LEAF_RESERVE; since 0.4's review, each of SPEC-146 to SPEC-151 put back (a 48-byte value
compared or hashed on its first 32 bytes, the activation bound in a bundle's anchor resolution, the fee budget
and the bound's fee term, the scheme offset of PC-1 and the group in the key path, the transport key's
ciphertext and zero-secret rule) and S7's layouts misread; since 0.4.1 each fix of SPEC-156 to SPEC-160 put back (the
window fee budget for the budget per block, the 0.4 permille, the forger's rate `K`, the canary pause's cool-down, the
forging miner's window without reorganisations or uncapped, the wallet reading a mempool); since 0.4.3 each of SPEC-170, SPEC-171, SPEC-173 and SPEC-174 put back (the trigger reading the excess, the own block or the queueing block read, the re-make across the payment, the floor changing the identifier); since 0.4.4 SPEC-176 (the request tag without nf_1 and j, in the request and slice checks) and SPEC-177 (no cover queries); since 0.4.5 SPEC-184 (the tag keyed on nf_1 and j again, n_j without j, no cover slot queries), SPEC-185 (a ten-slice window), SPEC-186 (oldest first across requests, no flood flag) and SPEC-187 (a fetched slot checked by its tag alone), SPEC-188 to SPEC-191 (found needs queried at once, posts in a sync session, unpadded bucket lists, the wait rounded down); since 0.4.6 SPEC-192 (a cover answer's failure ignored), SPEC-193 (a partial restore), SPEC-194 (the wait behind a flood as ceil(R / count)) and SPEC-195 (the warning at expiry <= wait); since 0.4.7 SPEC-196 (an address answer checked by format only, a committed bad record reacted to, the locator list left out of the root) and SPEC-197 (the flood's slots a sync taken as one); since 0.4.8 SPEC-199 (one hash over the catch-up's delta, the hosts' counts not compared) and SPEC-200 (cover indices over all 2^24, queries at n_h = 0). Standard library only; run from the repository root:
python3 -I tools/checker_reverts.py

Since 0.4.9 (SPEC-201): the tree shape 4/4/5 put back to 16/16/3 bound by bound (sub-bundle size, arity,
depth 3), and a sixth merge level admitted; SPEC-109's revert is retired, its check unreachable within the shape.
Since 0.5.1 (SPEC-207 to SPEC-211): the record count by input count, the records of a node in the pay, the slot
of the Top record, the order of the node-recs cell, attr as one cell, the recursion canary's attr, each per-proof
weight, the run's cap (SPEC-202d, e, g restated for the record list), and the payee table (SPEC-213a to h).
Since 0.5.0 (SPEC-202 to SPEC-205): the pot, LEAFFEE in the density, U_b without unclaimed records, a merge of one
with a record, an unclaimed merge hashed, 0.4.9's share bound, the payout templates, the run at the head, zero outputs
kept, a zero-paid record counted as first paid, and W5's term for zero values.
"""
import os, shutil, subprocess, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TMP = os.path.join(ROOT, "target", "checker-reverts")

REVERTS = [
    ("B-1", "check_bundle.py", "                if u[\"txid\"] == q[\"txid\"] and u[\"index\"] in q[\"outputs\"]: u[\"spendable_from\"] = h + M",
     "                if u[\"txid\"] == q[\"txid\"] and u[\"index\"] in q[\"outputs\"]: u[\"spendable_from\"] = h + M\n            st[\"balance\"] = str(int(st[\"balance\"]) - int(q[\"amount\"]))"),
    ("B-2", "check_bundle.py", "                    st[\"balance\"] = str(int(st[\"balance\"]) + int(u[\"value\"])); voided += int(u[\"value\"])",
     "                    voided += int(u[\"value\"])"),
    ("B-3", "check_bundle.py", "                    stack.append(dict(balance=st[\"balance\"], gross=st[\"gross\"], immediate=st[\"immediate\"], window=st[\"window\"]))",
     "                    stack.append(dict(balance=st[\"balance\"], gross=step[\"result\"][\"chain_after\"][\"gross\"], immediate=step[\"result\"][\"chain_after\"][\"immediate\"], window=step[\"result\"][\"chain_after\"][\"window\"]) if not any('bundle' in x for x in step['items'] if isinstance(x, dict)) else dict(balance=st[\"balance\"], gross=st[\"gross\"], immediate=st[\"immediate\"], window=st[\"window\"]))"),
    ("B-4", "check_bundle.py", "        if vout_ > K: return f\"AboveWindowCap({i})\"", "        pass"),
    ("O-1", "check_bundle.py", "            if G + a > K: cls, frm = \"Queued\"", "            if False: cls, frm = \"Queued\""),
    ("O-2", "check_vectors.py", "b = sum(KK(w)[1] for w in W(E + 1)) + sum(", "b = KK((a - ha) // 1152)[1] * len(W(E + 1)) + sum("),
    ("K-1", "check_vectors.py", "else: fired.add(op); r = \"Freeze\" if ({\"A\", \"B\"} - {op}) & standing else \"Pause\"; standing.add(op)",
     "else: fired.add(op); r = \"Pause\"; standing.add(op)"),
    ("X-4", "check_vectors.py", "                lim = min(c[\"pos\"], payouts[c[\"nkc\"]][1]) if c[\"nkc\"] in payouts else c[\"pos\"]",
     "                lim = c[\"pos\"]"),
    ("X1 cap", "check_vectors.py", "        if cap[0] is not None and r[\"v\"] > cap[0]: return \"AboveWindowCap\"", "        pass"),
    ("W-1", "check_bundle.py", "    if sum(t[\"bytes\"] for t in heavy) > BMAX - RB: return \"BundleBytes\"", "    pass"),
    ("W-2", "check_bundle.py", "    heavy = [t for t in txs if t[\"kind\"] in (\"Bundle\", \"RecursionClaim\")]",
     "    heavy = [t for t in txs if t[\"kind\"] == \"Bundle\"]\n    for t in txs:\n        if t[\"kind\"] == \"RecursionClaim\": t[\"kind\"] = \"Leaf\""),
    ("I-1", "check_vectors.py", "left = max(0, min(sum(int(x) for x in v[\"bounty_claims\"]), int(v[\"outside\"]) + R) - v[\"lambda\"] * over)",
     "left = max(0, min(sum(int(x) for x in v[\"bounty_claims\"]), R) - over)"),
    ("SPEC-106", "check_vectors.py", "            free = lambda: max(0, bal - unf * int(v[\"at_claim\"]))", "            free = lambda: bal"),
    ("SPEC-107", "check_vectors.py", "        eq(int(v[\"vb_out\"]) == int(v[\"at_claim\"]), v[\"valid\"], \"funded note withdrawal\")",
     "        eq(int(v[\"vb_out\"]) >= 100_000_000_000, v[\"valid\"], \"funded note withdrawal\")"),
    ("SPEC-108", "check_bundle.py", "        eq(max([b for b in range(9) if (1 << b) * f * r <= P], default=0), v[\"width\"], \"package bucket width\")",
     "        eq(8, v[\"width\"], \"package bucket width\")"),
    # SPEC-109's revert (the proof-count check taken out) retired at 0.4.9: no tree within the shape
    # 4/4/5 reaches MAX_TREE_PROOFS (SPEC-201), so no vector can refuse it.
    ("SPEC-112a", "check_statement.py",
     "need(int.from_bytes(lo, \"big\") < int.from_bytes(t, \"big\") < int.from_bytes(hi, \"big\"), f\"C11.{i}\")",
     "need(int.from_bytes(lo, \"little\") < int.from_bytes(t, \"little\") < int.from_bytes(hi, \"little\"), f\"C11.{i}\")"),
    ("SPEC-112b", "check_statement.py", "reg_root(H(0x73, lo + hi),", "reg_root(H(0x73, lo[::-1] + hi[::-1]),"),
    # 0.3.4: each fix of the models' findings K-2, O-3, I-2 and I-3, and SPEC-131, put back.
    ("K-2", "check_vectors.py", "b0 = VC if v[\"rule\"] == \"0.3.4\" else 0", "b0 = 0"),
    ("O-3a", "check_vectors.py", "b = sum(KK(w)[1] for w in W(E + 1)) + sum(", "b = sum(KK(w)[1] for w in W(E)) + sum("),
    ("O-3b", "check_vectors.py", "for w in W(Em)) + (100_000_000 if fired else 0)\n        eq(str(b), v[\"bound\"]", "for w in W(Em))\n        eq(str(b), v[\"bound\"]"),
    ("O-3c", "check_vectors.py", "Em = min(E + 1, Ell + 1) if Ell is not None else a", "Em = min(E, Ell) if Ell is not None else a"),
    ("I-2a", "check_vectors.py", "left = max(0, min(sum(cl), int(v[\"available\"])) - v[\"lambda\"] * int(v[\"over_claim\"]))",
     "left = min(max(0, sum(cl) - v[\"lambda\"] * int(v[\"over_claim\"])), int(v[\"available\"]))"),
    ("I-2b", "check_vectors.py", "left = max(0, min(sum(int(x) for x in v[\"bounty_claims\"]), int(v[\"outside\"]) + R) - v[\"lambda\"] * over)",
     "left = min(max(0, sum(int(x) for x in v[\"bounty_claims\"]) - v[\"lambda\"] * over), int(v[\"outside\"]) + R)"),
    ("I-2c", "check_vectors.py", "d = max(0, min(E - now, A) - LAM * O) if cap_first else", "d = min(max(0, E - now - LAM * O), A) if cap_first else"),
    ("SPEC-131", "check_vectors.py", "O, Ow = max(0, H + VC - Bf), max(0, H - Bf)", "O, Ow = max(0, H - Bf), max(0, H - Bf)"),
    ("I-3", "check_vectors.py", "D = min(E - n, A + L); binds", "D = E - n; binds"),
    ("SPEC-132a", "check_bundle.py", "LEAF_RESERVE = reserve(LEAF_PROOF_MAX_A, LEAF_PROOF_MAX_B, LEAF_BYTES_RESERVE)",
     "LEAF_RESERVE = 1_150_000"),
    ("SPEC-132b", "check_bundle.py", "    if pmax:                                                                     # W4 since 0.3.4: per system",
     "    if False:"),
    # 0.4: each new rule put back to its 0.3.4 form.
    ("SPEC-133a", "check_vectors.py", "def OUT(i): return 48 if i in BINDING else", "def OUT(i): return 48 if i in BINDING - {0x14} else"),
    ("SPEC-133b", "check_bundle.py", "digest(48 if i in BINDING else 32)", "digest(48 if i in BINDING - {0x40} else 32)"),
    ("SPEC-134a", "check_statement.py",
     "    if len(c) == 4: body = bytes([level]) + bytes(11) + c[0] + c[1] + bytes(24) + c[2] + c[3]\n"
     "    else: body = bytes([level]) + bytes(11) + b\"\".join(c)\n"
     "    if len(body) != n: raise ValueError(f\"tree-node call for id {i:#x}\")",
     "    body = bytes([level]) + b\"\".join(c)"),
    ("SPEC-134b", "check_vectors.py", "for l in range(1, 41): EB.append(HN(0x2c, l, EB[-1] * 2))",
     "for l in range(1, 41): EB.append(H(0x21, node_body(l, [EB[-1]] * 2)))"),
    ("SPEC-135a", "check_vectors.py", "abh = z if f[\"flags\"] & 0x1a0 else hx(c[\"anchor_block_hash\"])", "abh = b\"\""),
    ("SPEC-135c", "check_vectors.py", "abh = z if f[\"flags\"] & 0x1a0 else hx(c[\"anchor_block_hash\"])", "abh = hx(c[\"anchor_block_hash\"])"),
    ("SPEC-135b", "check_vectors.py", "and 1 <= h - a <= 96 and a >= ACTIVATION_HEIGHT]", "and 1 <= h - a <= 96]"),
    ("SPEC-136", "check_vectors.py", "def OUT(i): return 48 if i in BINDING else", "def OUT(i): return 48 if i in BINDING - {0x16} else"),
    ("SPEC-137a", "check_vectors.py", "EK_LEN, EK_POLY = 1568, 1536", "EK_LEN, EK_POLY = 1184, 1152"),
    ("SPEC-137b", "check_vectors.py", "EK_LEN, EK_POLY = 1568, 1536", "EK_LEN, EK_POLY = 1568, 1152"),
    ("SPEC-138", "check_vectors.py", "    if bits >= 256: return bits, \"full\"", "    if bits >= 128: return bits, \"full\""),
    ("SPEC-139", "check_bundle.py", "    if flags & ~0x1ff or", "    if flags & ~0x3ff or"),
    ("SPEC-140", "check_bundle.py", "LEAF_RESERVE = reserve(LEAF_PROOF_MAX_A, LEAF_PROOF_MAX_B, LEAF_BYTES_RESERVE)", "LEAF_RESERVE = 1_353_000"),
    # 0.4's review (SPEC-146 to SPEC-151, S7): each fix put back or misread.
    ("SPEC-146a", "check_statement.py", 'need(root(H(0x20, cmin), int(s["pos"]), hx(s["path"])) == hx(pub["anchor_root"]), f"C5.{i}")',
     'need(root(H(0x20, cmin), int(s["pos"]), hx(s["path"]))[:32] == hx(pub["anchor_root"])[:32], f"C5.{i}")'),
    ("SPEC-146b", "check_statement.py", '        need(cm[j] == H(0x14,', '        H32 = lambda i_, b_: H(i_, b_)[:32]\n        need(cm[j][:32] == H32(0x14,'),
    ("SPEC-146c", "check_statement.py", 'hx(s["reg_path"])) == hx(pub["reg_root"]), f"C11.{i}")', 'hx(s["reg_path"]))[:32] == hx(pub["reg_root"])[:32], f"C11.{i}")'),
    ("SPEC-146d", "check_statement.py", '            cmin = H(0x14,', '            s = dict(s, rho=s["rho"][:64] + "0" * 32)\n            cmin = H(0x14,'),
    ("SPEC-146e", "check_vectors.py", 'b"YugenTransferV1" + x, 64) for x in (th, alt))', 'b"YugenTransferV1" + x[:32] + bytes(16), 64) for x in (th, alt))'),
    ("SPEC-146f", "check_bundle.py", 'x = pb[0:208] + pb[297:345]', 'x = pb[0:144] + bytes(16) + pb[160:208] + pb[297:345]'),
    ("SPEC-147", "check_bundle.py", "    while ha >= ACTIVATION_HEIGHT and 1 <= h - ha <= 96:", "    while ha >= 0 and 1 <= h - ha <= 96:"),
    ("SPEC-148a", "check_vectors.py", "rs = F * 20 // 1000; x = F - rs; p = min(x, kfb)", "rs = F * 20 // 1000; x = F - rs; p = x"),
    ("SPEC-148b", "check_vectors.py", "            x = F - F * 20 // 1000; p = min(x, kfb)\n", "            x = F - F * 20 // 1000; p = x\n"),
    ("SPEC-148c", "check_vectors.py", "sum(KK(w)[0] - KK(w)[1] + KF(w) for w in W(Em))", "sum(KK(w)[0] - KK(w)[1] for w in W(Em))"),
    ("SPEC-148d", "check_vectors.py", "x = 1 if kf is None else min(1, (kf if kfb is None else kfb) - Fw)", "x = 1"),
    ("SPEC-150a", "check_statement.py", 'if mode != modes[scheme - 1] + 2 * (scheme - 1): return "P8"', 'if mode != modes[scheme - 1]: return "P8"'),
    ("SPEC-150b", "check_vectors.py", 'bytes([v["scheme"]]) + le(v["group"], 4)), hx(', 'bytes([v["scheme"]])), hx('),
    ("SPEC-151a", "check_vectors.py", 'body = hx(v["ss_m"]) + hx(v["ss_x"]) + hx(v["ct_m"]) +', 'body = hx(v["ss_m"]) + hx(v["ss_x"]) + bytes(len(hx(v["ct_m"]))) +'),
    ("SPEC-151b", "check_vectors.py", 'ok = hx(v["ss_x"]) != bytes(32) and len(hx(v["ct_m"])) == 1568', 'ok = len(hx(v["ct_m"])) == 1568'),
    ("S7-dpf", "check_bundle.py", 'eq([g[:32], g[32:64], g[64] & 1, g[65] & 1]', 'eq([g[:32], g[32:64], g[64], g[65]]'),
    ("S7-eb", "check_bundle.py", "def eb(pb): x = pb[:297] + bytes(7) + pb[297:];", "def eb(pb): x = pb + bytes(7);"),
    # 0.4.1 (SPEC-156 to SPEC-160): each fix of the models' findings against 0.4 put back.
    ("O-5a", "check_vectors.py", "rs = F * 20 // 1000; x = F - rs; p = min(x, kfb)", "rs = F * 20 // 1000; x = F - rs; p = min(x, Kf)"),
    ("O-5b", "check_vectors.py", "            x = F - F * 20 // 1000; p = min(x, kfb)\n", "            x = F - F * 20 // 1000; p = min(x, max(0, Kf - paid))\n"),
    ("O-5c", "check_vectors.py", 'p = min(x, max(0, Kf - Fw)) if v["rule"] == "0.4" else min(x, kfb)', "p = min(x, max(0, Kf - Fw))"),
    ("O-5d", "check_vectors.py", "if kfb is not None and h != hb: Fw = 0; hb = h", "pass"),
    ("SPEC-158a", "check_vectors.py", "K = 2_100_000_000_000 * 125 // 1000; Kf = K * 250 // 1000; kfb = Kf // 1152", "K = 2_100_000_000_000 * 125 // 1000; Kf = K * 1000 // 1000; kfb = Kf // 1152"),
    ("SPEC-158b", "check_vectors.py", "KF = lambda w: KK(w)[0] * 250 // 1000", "KF = lambda w: KK(w)[0] * 1000 // 1000"),
    ("O-6", "check_vectors.py", "str(kfb * 1152), str(K + Kf)]", "str(kfb * 1152), str(K)]"),
    ("P-2", "check_vectors.py", 'if v["rule"] == "0.4": cool = end + C; miners_set = False', "cool = end + C; miners_set = False"),
    ("A-1a", "check_vectors.py", 'eq(v["anchor_window"] + min(v["reorg_depth"], 99) - 1, v["honest_blocks"]', 'eq(v["anchor_window"] - 1, v["honest_blocks"]'),
    ("A-1b", "check_vectors.py", 'eq(v["anchor_window"] + min(v["reorg_depth"], 99) - 1, v["honest_blocks"]', 'eq(v["anchor_window"] + v["reorg_depth"] - 1, v["honest_blocks"]'),
    ("A-2", "check_vectors.py", 'd = not v["on_chain"] and (exp or (v["chain_block_hash_at_anchor"] is not None and v["chain_block_hash_at_anchor"] != v["committed_block_hash"]))',
     'd = not v["on_chain"] and not v["mempool_holds_it"]'),
    # 0.4.2 (SPEC-163 to SPEC-167)
    ("R-1a", "check_vectors.py", 'elif cb != br: r = "Invalid(Branch)"', 'elif False: r = "Invalid(Branch)"'),
    ("R-1b", "check_vectors.py", 'if rule == "0.4.2": br = st["new_branch"]', 'pass'),
    ("SPEC-163", "check_vectors.py", 'if st["clear"][i]: x = s_ in fired; fired.discard(s_); standing.discard(s_); cleared[s_] = h',
     'if st["clear"][i]: x = s_ in fired; standing.discard(s_); cleared[s_] = h'),
    ("SPEC-163b", "check_vectors.py", 'standing.discard(op[-1]); fired.discard(op[-1]); r = "ok"', 'standing.discard(op[-1]); r = "ok"'),
    ("SPEC-164a", "check_vectors.py", 'elif op == "rearm": unf += 1; f_ = max(0, unf * bac - bal); bal += f_; r = str(f_)', 'elif op == "rearm": f_ = 0; r = str(f_)'),
    ("SPEC-164b", "check_vectors.py", 'elif op == "rearm": unf += 1; f_ = max(0, unf * bac - bal); bal += f_; r = str(f_)', 'elif op == "rearm": unf += 1; f_ = 0; r = str(f_)'),
    ("A-3", "check_vectors.py", 'rs = not v["on_chain"] and not d and not v["mempool_holds_it"] and v["chain_block_hash_at_anchor"] == v["committed_block_hash"]', 'rs = False'),
    ("SPEC-165", "check_vectors.py", 'len(ds) > 0 and all(ds), any(ds)]', 'len(ds) > 0 and any(ds), any(ds)]'),
    ("SPEC-167a", "check_vectors.py", 'rs = F * 20 // 1000; x = F - rs; p = min(x, kfb); b0 = p; e = min(x - p, af, K - g0); p += e;',
     'rs = F * 20 // 1000; x = F - rs; p = min(x, kfb); b0 = p; e = 0; p += e;'),
    ("SPEC-167b", "check_vectors.py", 'rs = F * 20 // 1000; x = F - rs; p = min(x, kfb); b0 = p; e = min(x - p, af, K - g0); p += e;',
     'rs = F * 20 // 1000; x = F - rs; p = min(x, kfb); b0 = p; e = min(x - p, af); p += e;'),
    ("SPEC-167c", "check_vectors.py", 'e = min(x - p, af, K - g); g += e; p += e', 'e = min(x - p, af, K - g); p += e'),
    ("SPEC-167d", "check_vectors.py", 'F = 4_345 * 100_000 * v["fill_percent"] // 100; x = F - F * 20 // 1000; p = min(x, kfb) + min(x - min(x, kfb), af, K)',
     'F = 4_345 * 100_000 * v["fill_percent"] // 100; x = F - F * 20 // 1000; p = min(x, kfb)'),
    ("SPEC-167e", "check_vectors.py", 'af = K * 500 // 1000 // 1152; g0 = int(v["g_before"])', 'af = K * 1000 // 1000 // 1152; g0 = int(v["g_before"])'),
    ("SPEC-167f", "check_vectors.py", 'x = st["income"]; b_ = min(x, kb_); e = min(x - b_, af_, K_ - g); g += e',
     'x = st["income"]; b_ = min(x, kb_); e = min(x - b_, af_, K_ - g)'),
    ("SPEC-170", "check_vectors.py", 'trig = lambda h, own, ex: sum(cnt[x] - (0 if ex else exc[x])', 'trig = lambda h, own, ex: sum(cnt[x] - 0'),
    ("SPEC-171a", "check_vectors.py", 'b = B0 - sum(deb[:h]); t = trig(h, 0, False); t42', 'b = B0 - sum(deb[:h]); t = trig(h, 1, False); t42'),
    ("SPEC-171b", "check_vectors.py", '            h = o["h"]; b = B0 - sum(deb[:h])', '            h = o.get("queued_at", o["h"]); b = B0 - sum(deb[:h])'),
    ("SPEC-173", "check_vectors.py", '[[n for n in nfs if all(dr(t) for t in v["made"] if t["nf_1"] == n)]', '[[n for n in nfs if all(dr(t) for t in v["made"])]'),
    ("SPEC-174", "check_vectors.py", 'if rule == "0.4.2": br = st["new_branch"]', 'if rule != "release-rule-not-followed": br = st["new_branch"]'),
    ("SPEC-176a", "check_vectors.py", 'eq(PRF(0x33, k, a + NJ(nf1, j))[:6], hx(p["itag"]), "request itag")', 'eq(PRF(0x33, k, a)[:6], hx(p["itag"]), "request itag")'),
    ("SPEC-176b", "check_bundle.py", 'if e[:6] == PRF(0x33, rk, a + e[6:])[:6]:', 'if e[:6] == PRF(0x33, rk, a)[:6]:'),
    ("SPEC-177", "check_bundle.py", '[u[:c] + ["cover"] * (c - len(u[:c])), u[c:]]', '[u[:c], u[c:]]'),
    ("SPEC-184a", "check_vectors.py", 'eq(PRF(0x33, hx(v["k"]), a + nj)[:6]', 'eq(PRF(0x33, hx(v["k"]), a + hx(v["nf_1"]) + bytes([v["j"]]))[:6]'),
    ("SPEC-184b", "check_bundle.py", 'if e[:6] == PRF(0x33, rk, a + e[6:])[:6]:', 'if e[:6] == PRF(0x33, rk, a + slots[o][13:45] + slots[o][12:13])[:6]:'),
    ("SPEC-184c", "check_vectors.py", 'def NJ(nf1, j): return H(0x36, nf1 + j)[:8]', 'def NJ(nf1, j): return H(0x36, nf1 + b"\\x01")[:8]'),
    ("SPEC-184d", "check_bundle.py", 'eq(v["queries"], [x[1] for x in ch] + ["cover"] * (c - len(ch)), "slot queries " + v["name"])', 'eq(v["queries"], [x[1] for x in ch], "slot queries " + v["name"])'),
    ("SPEC-185", "check_bundle.py", '[max(t - 8, 0), t]', '[max(t - 9, 0), t]'),
    ("SPEC-186a", "check_bundle.py", 'qs = [[x for x in u if x[0] == r] for r in rq]', 'qs = [u] + [[] for r in rq[1:]]'),
    ("SPEC-186b", "check_bundle.py", 'len(q) > v["flood_bound"]]', 'len(q) > 10 ** 9]'),
    ("SPEC-187", "check_bundle.py", 'x[:6] + NJ(x[13:45], x[12:13]) == e and', 'x[:6] == e[:6] and'),
    ("SPEC-188", "check_bundle.py", 'u = list(dict.fromkeys(v["pending_at_start"])); c = v["count"]', 'u = list(dict.fromkeys(v["pending_at_start"] + v["found_during"])); c = v["count"]'),
    ("SPEC-189", "check_bundle.py", '[False, True, "required", 16]', '[True, True, "required", 16]'),
    ("SPEC-190", "check_bundle.py", '[o[:c] + ["cover"] * (c - len(o[:c])), o[c:]]', '[o, []]'),
    ("SPEC-191", "check_bundle.py", 'w = -(-(v["backlog"] + 1) // v["count"])', 'w = (v["backlog"] + 1) // v["count"]'),
    ("SPEC-192a", "check_bundle.py", 'eq(c["reaction"], REACT(all(a["passed"] for a in c["answers"])), "session reaction " + c["name"])', 'eq(c["reaction"], REACT(all(a["passed"] for a in c["answers"] if a["real"])), "session reaction " + c["name"])'),
    ("SPEC-192b", "check_bundle.py", 'eq(v["reaction"], REACT(all(a["passed"] for a in v["answers"])), "reaction " + v["name"])', 'eq(v["reaction"], REACT(all(a["passed"] for a in v["answers"] if a["real"] or a["answer"] == "slot")), "reaction " + v["name"])'),
    ("SPEC-193", "check_bundle.py", '["full-restore", [v["activation_slice"], v["tip_slice"]]]][bool(d)]', '["full-restore", [min(d or [0]), max(d or [0])]]][bool(d)]'),
    ("SPEC-194", "check_bundle.py", '[syncs, -(-r // (c - 1))]', '[syncs, -(-r // c)]'),
    ("SPEC-195", "check_bundle.py", 'eq(v["warn"], v["expiry_in_syncs"] < w,', 'eq(v["warn"], v["expiry_in_syncs"] <= w,'),
    ("SPEC-196a", "check_bundle.py", 'return (loc, x[34:34 + ln]) if H(0x98, le(h, 4) + le(n, 4) + t + locs) == root else None', 'return (loc, x[34:34 + ln])'),
    ("SPEC-196b", "check_bundle.py", 'else "resolved" if a["opens"] else "record-invalid"', 'else "resolved" if a["opens"] else "fault"'),
    ("SPEC-196c", "check_bundle.py", 'eq(H(0x98, le(v["height"], 4) + le(v["n"], 4) + hx(v["top"]) + hx(v["locs"])), hx(v["root"]),', 'eq(H(0x98, le(v["height"], 4) + le(v["n"], 4) + hx(v["top"])), hx(v["root"]),'),
    ("SPEC-197", "check_bundle.py", '[f, len(ch) - f, -(-c // (r + 1))], "flood rounds', '[f, len(ch) - f, 1], "flood rounds'),
    ("SPEC-199a", "check_bundle.py", 'lc = ALOCS(lc, app[at - n0:n - n0]); got.append(lc); at = n', 'lc = ALOCS(hx(v["locs_prev"]), app[:n - n0]); got.append(lc); at = n'),
    ("SPEC-199b", "check_bundle.py", 'bad = ca != cb or not ca', 'bad = not ca'),
    ("SPEC-200a", "check_bundle.py", 'u[:c] + [dr[j] % n for j in range(c - len(u[:c]))]', 'u[:c] + [dr[j] % (1 << 24) for j in range(c - len(u[:c]))]'),
    ("SPEC-200b", "check_bundle.py", 'exp = [] if n == 0 else u[:c] + [dr[j] % n for', 'exp = u[:c] + [dr[j] % max(n, 1) for'),
    ("SPEC-201a", "check_bundle.py", 'if not 1 <= count <= 4: raise Reject("Count")', 'if not 1 <= count <= 16: raise Reject("Count")'),
    ("SPEC-201b", "check_bundle.py", 'if not 1 <= n <= 4: raise Reject("Arity")', 'if not 1 <= n <= 16: raise Reject("Arity")'),
    ("SPEC-201c", "check_bundle.py", "BUNDLE_DEPTH_MAX = 5  ", "BUNDLE_DEPTH_MAX = 3  "),
    ("SPEC-201d", "check_bundle.py", "BUNDLE_DEPTH_MAX = 5  ", "BUNDLE_DEPTH_MAX = 6  "),
    # Since 0.5.0 (SPEC-202 to SPEC-205): 0.4.9's host shares and bundle-mining rules misread.
    ("SPEC-202a", "check_vectors.py", "PROVER_PERMILLE, MINER_MIN_PERMILLE, PAY_FRAC_BITS = 600, 200, 16", "PROVER_PERMILLE, MINER_MIN_PERMILLE, PAY_FRAC_BITS = 500, 200, 16"),
    ("SPEC-202b", "check_vectors.py", "L, F = len(xs), sum(a[1] for a in xs)", "L, F = len(xs), sum(a[0] for a in xs)"),
    ("SPEC-202c", "check_vectors.py", "for r in recs: r[\"pay\"] = pot * r[\"u\"] // U if U else 0", "for r in recs: r[\"pay\"] = pot * r[\"u\"] // max(1, sum(x[\"u\"] for x in recs if x[\"script\"])) if U else 0"),
    ("SPEC-202d", "check_vectors.py", "eq(len(t[2]), 0 if t[0] == \"merge\" and k == 1 else nslots(k), \"record count of a node\")", "eq(len(t[2]), nslots(k), \"record count of a node\")"),
    ("SPEC-202g", "check_bundle.py", "range(0 if n == 1 else 3 if n == 2 else 4)]", "range(3 if n <= 2 else 4)]"),
    ("SPEC-202e", "check_bundle.py", "return H(0x83, HV(0x82, script) + le(0, 2)) if script else bytes(32)", "return H(0x83, HV(0x82, script) + le(0, 2))"),
    ("SPEC-203", "check_bundle.py", "    if not template_ok(sc): raise Reject(\"HostScript\")", "    pass"),
    ("SPEC-204a", "check_bundle.py", "for i, (o, r) in enumerate(zip(outputs[len(outputs) - len(run):], run)):", "for i, (o, r) in enumerate(zip(outputs[:len(run)], run)):"),
    ("SPEC-204b", "check_bundle.py", "    run = [[o[0].hex(), str(y)] for o, y in zip(owed, vals) if y > 0]", "    run = [[o[0].hex(), str(y)] for o, y in zip(owed, vals)]"),
    ("SPEC-204c", "check_bundle.py", "            if not r[\"script\"] or r[\"pay\"] == 0: continue", "            if not r[\"script\"]: continue"),
    ("SPEC-205", "check_bundle.py", "        if y > 0: cbw[o[2]] += 9 + len(o[0])", "        cbw[o[2]] += 9 + len(o[0])"),
    # Since 0.5.1 (SPEC-207 to SPEC-211): pay per proof misread.
    ("SPEC-207a", "check_bundle.py", "[dec_record(r) for _ in range(3 if count <= 2 else 4)]", "[dec_record(r) for _ in range(4)]"),
    ("SPEC-207b", "check_bundle.py", "[dec_record(r) for _ in range(3 if count <= 2 else 4)]", "[dec_record(r) for _ in range(3 if count <= 3 else 4)]"),
    ("SPEC-207c", "check_vectors.py", "U = sum(r[\"u\"] for r in recs)", "U = sum(r[\"u\"] for r in recs if r[\"slot\"] == 0)"),
    ("SPEC-208a", "check_bundle.py", "zip([0, 1, 3] if len(recs) == 3 else range(len(recs)), recs)", "zip(range(len(recs)), recs)"),
    ("SPEC-208b", "check_bundle.py", "def node_attr(recs): return H(0x8a, b\"\".join(node_cells(recs)))", "def node_attr(recs): return H(0x8a, b\"\".join(reversed(node_cells(recs))))"),
    ("SPEC-208c", "check_bundle.py", "def node_attr(recs): return H(0x8a, b\"\".join(node_cells(recs)))", "def node_attr(recs): return node_cells(recs)[0]"),
    ("SPEC-208d", "check_bundle.py", "H(0x8a, bytes(128)) + le(2, 4)), hx(v[\"bstmt\"]), \"canary bstmt\")", "H(0x83, HV(0x82, b\"\") + le(0, 2)) + le(2, 4)), hx(v[\"bstmt\"]), \"canary bstmt\")"),
    ("SPEC-209a", "check_vectors.py", "        if slot == 0: w = WORK_A[k - 1]", "        if slot == 0: w = WORK_A[3]"),
    ("SPEC-209b", "check_vectors.py", "        elif slot in (1, 2): w = WORK_BI_S if n[0] == \"sub\" else WORK_BI_M", "        elif slot in (1, 2): w = WORK_BI_S"),
    ("SPEC-209c", "check_vectors.py", "        else: w = WORK_BT_S if n[0] == \"sub\" else WORK_BT_M", "        else: w = WORK_BI_S if n[0] == \"sub\" else WORK_BT_M"),
    ("SPEC-209d", "check_vectors.py", "WORK_A = [4, 9, 13, 17] ", "WORK_A = [8, 10, 14, 16] "),
    ("SPEC-211a", "check_bundle.py", "    if len(run) > RECORD_RUN_MAX: return \"RecordsTooMany\"\n", ""),
    ("SPEC-211b", "check_bundle.py", "RECORD_RUN_MAX = 5460  ", "RECORD_RUN_MAX = 1365  "),
    # Since 0.5.1 (SPEC-213): the payee table misread.
    ("SPEC-213a", "check_bundle.py", "    if i > r.seen + 1: raise Reject(\"PayeeOrder\")\n", ""),
    ("SPEC-213b", "check_bundle.py", "    if r.seen != len(r.table): raise Reject(\"PayeeOrder\")\n", ""),
    ("SPEC-213c", "check_bundle.py", "        if sc in table: raise Reject(\"PayeeDuplicate\")\n", ""),
    ("SPEC-213d", "check_bundle.py", "        if l not in (23, 25, 35): raise Reject(\"HostScript\")", "        if l not in (0, 23, 25, 35): raise Reject(\"HostScript\")"),
    ("SPEC-213e", "check_bundle.py", "    if n > RECORD_RUN_MAX: raise Reject(\"PayeeCount\")\n", ""),
    ("SPEC-213f", "check_bundle.py", "    if i > len(r.table): raise Reject(\"PayeeIndex\")", "    if i > len(r.table): return b\"\""),
    ("SPEC-213g", "check_bundle.py", "return 232 * N + 2 + 36 * P + 2 * nodes + 2 * recs + 44 * P", "return 232 * N + 2 + 36 * P + 2 * nodes + recs + 44 * P"),
    ("SPEC-213h", "check_bundle.py", "first = list(dict.fromkeys(s_.hex() for r_ in prl(tree) for s_ in r_ if s_))", "first = sorted(set(s_.hex() for r_ in prl(tree) for s_ in r_ if s_))"),
    # 0.5.4: the bundle envelope (rule B1a) and the VB record (15.1, 15.5), each rule left out or read another way.
    ("0.5.4a", "check_bundle.py", "ha = resolve(anchors[0][0], h)", "ha = resolve(anchors[-1][0], h)"),
    ("0.5.4b", "check_bundle.py", 'if f["lock_time"] != 0: return "LockTime"\n                ha = resolve(anchors', 'ha = resolve(anchors'),
    ("0.5.4c", "check_bundle.py", 'if f["vin"] or f["vout"]: return "Transparent"', 'if f["vin"]: return "Transparent"'),
    ("0.5.4d", "check_bundle.py", 'l = r.compact("Vout")', 'l = r.compact("Vin")'),
    ("0.5.4e", "check_bundle.py", 'if v > MAX_MONEY or tot > MAX_MONEY: raise Reject("Vout")', 'if v > MAX_MONEY: raise Reject("Vout")'),
    ("0.5.4f", "check_bundle.py", "sc[33] in (0x51, 0x52) and sc[34] == 0xc2))\n        eq(ok_", "sc[33] in (0x51, 0x52) and sc[34] == 0xc2) or (len(sc) == 23 and sc[:2] == b\"\\xa9\\x14\" and sc[22] == 0x87))\n        eq(ok_"),
    ("0.5.4g", "check_bundle.py", 'outs.append({"transfer": i, "index": len(outs),', 'outs.append({"transfer": i, "index": sum(1 for o in outs if o["transfer"] == i),'),
]


def main():
    bad = 0
    for name, f, old, new in REVERTS:
        if os.path.exists(TMP):
            shutil.rmtree(TMP)
        os.makedirs(os.path.join(TMP, "spec"))
        os.symlink(os.path.join(ROOT, "vectors"), os.path.join(TMP, "vectors"))
        shutil.copy(os.path.join(ROOT, "spec", f), os.path.join(TMP, "spec", f))
        p = os.path.join(TMP, "spec", f)
        s = open(p).read()
        if s.count(old) != 1:
            print(f"{name:9} ERROR: text not found once in {f}"); bad += 1; continue
        open(p, "w").write(s.replace(old, new))
        r = subprocess.run([sys.executable, "-I", p], capture_output=True, text=True)
        out = (r.stdout + r.stderr).strip().splitlines()
        mism = [l for l in out if "MISMATCH" in l]
        last = (mism[0] if len(mism) == 1 else f"{len(mism)} MISMATCH lines, first: {mism[0] if mism else '-'}")[:200]
        ok = r.returncode != 0 and bool(mism)
        # Since 0.5.1: a misread record layout makes the decoder refuse a vector the file gives as
        # valid; the checker then stops on its own uncaught `Reject` (a verdict, not a crash of the
        # edit: a syntax or name error ends with another exception and is still NOT DETECTED).
        refused = r.returncode != 0 and not mism and bool(out) and out[-1].startswith("Reject: ")
        if refused:
            ok, last = True, f"the decoder refuses a valid vector ({out[-1]})"
        bad += not ok
        print(f"{name:9} {'fails with the rule reverted' if ok else 'NOT DETECTED'}: {last}")
    shutil.rmtree(TMP, ignore_errors=True)
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
