#!/usr/bin/env python3
"""Cross-checks the ML-KEM-1024 and ChaCha20-Poly1305 parts of the vectors of
specification version 0.4 (ML-KEM-1024 since SPEC-137) with
two implementations independent of the Rust crates: kyber-py (pure Python
ML-KEM, FIPS 203 internal functions) and the `cryptography` package's
ChaCha20Poly1305 (OpenSSL). Hashes follow §3 of the specification.

Setup (inside the repository, never the system Python):
  UV_CACHE_DIR=$PWD/.uv-cache uv venv .venv
  UV_CACHE_DIR=$PWD/.uv-cache uv pip install --python .venv/bin/python cryptography kyber-py
Run: .venv/bin/python -I spec/check_kem_aead.py
"""
import hashlib, json, os, sys
from kyber_py.ml_kem import ML_KEM_1024 as K
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

V = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "vectors")
def load(n): return json.load(open(os.path.join(V, n)))["vectors"]
def hx(s): return bytes.fromhex(s)
def H(i, body): return hashlib.shake_256(b"Yg\x00" + bytes([i]) + body).digest(32)   # pkg-key 0x52: 32-byte output
CT = 1568                                        # ML-KEM-1024 ciphertext
n = 0
def eq(a, b, what):
    global n
    n += 1
    if a != b: sys.exit(f"MISMATCH: {what}")

for v in load("keys.json"):
    if v.get("kind"): continue                   # seed-entropy and falcon-seed-scheme vectors: no ML-KEM part
    for a in v["addresses"]:
        if "ek_d" not in a or not a["ek_d"]: continue
        ek, dk = K._keygen_internal(hx(a["kem_d"]), hx(a["kem_z"]))
        eq(ek, hx(a["ek_d"]), "ek_d"); eq(dk, hx(a["dk_d"]), "dk_d")
for v in load("package.json"):
    if v.get("kind") == "transport-key-reject": continue      # the combiner's rule only (check_vectors.py)
    if v.get("kind") == "transport-key":         # §17.7: the ML-KEM-1024 part of the hybrid transport, against kyber-py
        K_ss, c = K._encaps_internal(hx(v["ek"]), hx(v["coins"]))
        eq(K_ss, hx(v["ss_m"]), "transport ss_M"); eq(c, hx(v["ct_m"]), "transport ct_M")
        continue
    if "coins" not in v:                         # ek-reject: kyber-py's own encapsulation-key check refuses it too
        try: K.encaps(hx(v["ek"])); refused = False
        except ValueError: refused = True
        eq(refused, True, "ek refused " + v["name"])
        continue
    ek, dk = K._keygen_internal(hx(v["kem_d"]), hx(v["kem_z"]))
    eq(ek, hx(v["ek"]), "package ek"); eq(dk, hx(v["dk"]), "package dk")
    K_ss, c = K._encaps_internal(ek, hx(v["coins"]))
    pkg = hx(v["package"])
    eq(len(ek), 1568, "ek length"); eq(len(dk), 3168, "dk length"); eq(c, pkg[:CT], "ciphertext")
    eq(K.decaps(dk, c), K_ss, "decaps")
    key = H(0x52, K_ss)
    body = ChaCha20Poly1305(key).encrypt(bytes(12), hx(v["plaintext"]), hx(v["associated_data"]))
    eq(body, pkg[CT:], "AEAD body")
    eq(ChaCha20Poly1305(key).decrypt(bytes(12), pkg[CT:], hx(v["associated_data"])), hx(v["plaintext"]), "AEAD open")
for v in load("address.json"):
    # §12.3: record = del_hash || AEAD(record_key, 0^12, ad = locator || del_hash, full address)
    rec = hx(v["record"])
    pt = ChaCha20Poly1305(hx(v["record_key"])).decrypt(bytes(12), rec[32:], hx(v["locator"]) + rec[:32])
    eq(pt, hx(v["full_address"]), "address record")

# §17.8 since 0.4.7 (SPEC-196): a real address answer that passed opens under §12.3, or is record-invalid
for v in load("host_index.json"):
    if v.get("kind") != "addr-answer": continue
    for a in v["answers"]:
        if not (a["real"] and a["passed"]): continue
        e, sa = hx(a["entry"]), hx(a["short"]); rec = e[34:34 + int.from_bytes(e[32:34], "little")]
        try: ChaCha20Poly1305(H(0x64, sa)).decrypt(bytes(12), rec[32:], H(0x63, sa) + rec[:32]); ok = True
        except Exception: ok = False
        eq(ok, a["opens"], "address answer opens under the record key " + v["name"])
print(f"ok: {n} ML-KEM and ChaCha20-Poly1305 values agree with kyber-py and cryptography")
