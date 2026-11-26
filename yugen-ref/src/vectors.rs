//! Test-vector generation (`vectors/*.json`). Everything is derived from
//! fixed labels, so the output is reproducible byte for byte.
//!
//! Falcon keys and signatures come from `yugen-falcon` scheme version 1
//! (deterministic key generation and signing), so they are normative.

use crate::address::{self, FullAddress};
use crate::exit;
use crate::falcon::{self, FalconSigner, FalconVerifier, Sig, Signer, SpecVerifier, YugenFalconVerifier};
use crate::hash::{self, hx, shake256, Dom, Mode, B32, B48, DOMAINS};
use crate::keys::{self, AddrId};
use crate::registry::{self, NonMember, Registry};
use crate::note::{self, Note};
use crate::package::{self, Plain};
use crate::params::*;
use crate::request;
use crate::statement::{self, check_statement, OutputWitness, Public, SpendWitness, Witness};
use crate::transfer::{self, Transfer};
use crate::tree::{self, Tree};
use crate::wallet::{BuildParams, Built, Output, Spend, Wallet};
use serde_json::{json, Value};
use std::collections::BTreeMap;

pub const N: u32 = 10;

/// Deterministic bytes for vector `n` under `label`.
pub fn bytes(label: &str, n: u32, len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    shake256(&[b"yugen-ref vector", &[label.len() as u8], label.as_bytes(), &n.to_le_bytes()], &mut out);
    out
}
pub fn b32(label: &str, n: u32) -> B32 {
    bytes(label, n, 32).try_into().unwrap()
}
pub fn b48(label: &str, n: u32) -> B48 {
    bytes(label, n, 48).try_into().unwrap()
}
pub fn u64v(label: &str, n: u32) -> u64 {
    u64::from_le_bytes(bytes(label, n, 8).try_into().unwrap())
}

// ---------------------------------------------------------------- scenario

pub struct Scenario {
    pub n: u32,
    pub a: Wallet,
    pub signer: Signer,
    pub b: Wallet,
    pub tree: Tree,
    /// A's notes: (address, note, position).
    pub notes: Vec<(AddrId, Note, u64)>,
    pub anchor_height: u32,
}

pub fn test_wallet(label: &str, n: u32, network: u8) -> (Wallet, Signer) {
    let seed = bytes(label, n, 32 + (n as usize % 33));
    let k = keys::derive_account(&seed, network, n % 3).unwrap();
    let signer = Signer::from_seed(&k.falcon_seed);
    (Wallet::new(k, signer.public_key()), signer)
}

pub fn scenario(n: u32) -> Scenario {
    let network = (n % 3) as u8;
    let (a, signer) = test_wallet("wallet-a", n, network);
    let (b, _) = test_wallet("wallet-b", n, network);
    let mut tree = Tree::new();
    let mut notes = Vec::new();
    let fill = |tree: &mut Tree, k: u32, tag: u32| {
        for i in 0..k {
            tree.append(&b48("filler", n * 1000 + tag * 100 + i));
        }
    };
    fill(&mut tree, n * 3 % 7 + 1, 0);
    for (idx, d) in [AddrId::stat(0), AddrId::internal(1)].into_iter().enumerate() {
        let note = Note {
            asset: ASSET_YEC,
            v: 3_000_000_000 + 1_000_000_000 * idx as u64 + n as u64 * 12_345,
            auth: a.auth(d),
            nkc: a.address_keys(d).nkc_d,
            rho: b48("note-rho", n * 2 + idx as u32),
            rcm: b32("note-rcm", n * 2 + idx as u32),
        };
        let pos = tree.append(&note.cm());
        notes.push((d, note, pos));
        fill(&mut tree, n % 5 + 2, idx as u32 + 1);
    }
    Scenario { n, a, signer, b, tree, notes, anchor_height: ANCHOR_GRID * (1000 + n * 37) }
}

fn sample_vout(n: u32, value: u64) -> Vec<u8> {
    let mut v = vec![0x01];
    v.extend_from_slice(&value.to_le_bytes());
    v.push(25);
    v.extend_from_slice(&[0x76, 0xa9, 0x14]);
    v.extend_from_slice(&bytes("pkh20", n, 20));
    v.extend_from_slice(&[0x88, 0xac]);
    v
}

impl Scenario {
    pub fn spend(&self, i: usize) -> Spend {
        let (d, note, pos) = &self.notes[i];
        Spend::Note { d: *d, note: note.clone(), pos: *pos, path: Box::new(self.tree.path(*pos)) }
    }
    /// The request day of the scenario's anchor.
    pub fn day(&self) -> u32 {
        self.anchor_height / DAY_BLOCKS
    }
    /// A registry holding tags unrelated to the scenario's addresses.
    pub fn other_registry(&self) -> Registry {
        let mut r = Registry::default();
        for i in 0..(self.n % 6) {
            r.insert(b32("reg-other", self.n * 10 + i));
        }
        r
    }
    pub fn params(&self, fee_class: u8, value_balance: i64, auth_mode: u8) -> BuildParams {
        BuildParams {
            branch_id: BRANCH_ID,
            fee_class,
            anchor_height: self.anchor_height,
            anchor_root: self.tree.root(),
            anchor_block_hash: b32("anchor-block-hash", self.anchor_height),
            value_balance,
            vout: if value_balance != 0 { sample_vout(self.n, value_balance.unsigned_abs()) } else { vec![] },
            otag_counter: [2 * self.n, 2 * self.n + 1],
            auth_mode,
            registry: if auth_mode == 1 { self.other_registry() } else { Registry::default() },
        }
    }
    /// Ten transfer shapes; see `spec/yugen-protocol.md` §14.
    pub fn build(&mut self, shape: u32) -> Built {
        let (spends, outputs, bp) = self.shape_inputs(shape);
        self.a.build(&mut self.signer, &spends, &outputs, &bp)
    }
    /// The spends, outputs and parameters of transfer shape `shape`.
    pub fn shape_inputs(&self, shape: u32) -> ([Spend; 2], [Output; 2], BuildParams) {
        let n = self.n;
        let day = self.day();
        let (v0, v1) = (self.notes[0].1.v, self.notes[1].1.v);
        let f = |c: u8| BASE_FEE << c;
        let pay = 1_000_000 + n as u64;
        let memo = bytes("memo", n, MEMO_LEN);
        let b_addr = self.b.full_address(0, 0, vec![b"mailbox-1.example".to_vec(), b"mailbox-2.example".to_vec()]);
        let (spends, outputs, bp) = match shape {
            0 => (
                [self.spend(0), Spend::Dummy { c: 0 }],
                [Output::Request { req: self.b.request(day, n as u16), v: pay }, Output::Change { n: 2, v: v0 - pay - f(0) }],
                self.params(0, 0, 0),
            ),
            1 => (
                [self.spend(0), self.spend(1)],
                [Output::Static { addr: b_addr, v: pay, memo: vec![] }, Output::Change { n: 0, v: v0 + v1 - pay - f(0) }],
                self.params(0, 0, 0),
            ),
            2 => (
                [self.spend(0), self.spend(1)],
                [Output::Static { addr: b_addr, v: pay, memo }, Output::Change { n: 0, v: v0 + v1 - pay - f(0) }],
                self.params(0, 0, 0),
            ),
            3 => {
                let dep = 7_000_000_000u64 + n as u64;
                (
                    [Spend::Dummy { c: 0 }, Spend::Dummy { c: 1 }],
                    [Output::Change { n: 0, v: dep - f(0) - 1000 }, Output::Change { n: 1, v: 1000 }],
                    self.params(0, -(dep as i64), 0),
                )
            }
            4 => {
                let w = 2_000_000_000u64;
                (
                    [self.spend(0), Spend::Dummy { c: 9 }],
                    [Output::Change { n: 0, v: v0 - w - f(0) }, Output::Change { n: 1, v: 0 }],
                    self.params(0, w as i64, 0),
                )
            }
            5 => (
                [Spend::Dummy { c: 5 }, self.spend(1)],
                [
                    Output::Request { req: self.b.request(day, n as u16), v: pay },
                    Output::Request { req: self.b.request(day - 6, n as u16 + 1), v: v1 - pay - f(0) },
                ],
                self.params(0, 0, 0),
            ),
            6 => (
                [self.spend(0), self.spend(1)],
                [Output::Request { req: self.b.request(day, 0), v: pay }, Output::Change { n: 0, v: v0 + v1 - pay - f(0) }],
                self.params(0, 0, 1),
            ),
            7 => {
                let own = self.a.full_address(3, ADDR_FLAG_ONCHAIN, vec![]);
                (
                    [self.spend(1), self.spend(0)],
                    [Output::Static { addr: b_addr, v: pay, memo }, Output::Static { addr: own, v: v0 + v1 - pay - f(3), memo: vec![] }],
                    self.params(3, 0, 0),
                )
            }
            8 => (
                [self.spend(0), Spend::Dummy { c: 77 }],
                [Output::Change { n: 5, v: v0 - pay - f(1) }, Output::Request { req: self.b.request(day - 1, 3), v: pay }],
                self.params(1, 0, 0),
            ),
            _ => (
                [self.spend(0), self.spend(1)],
                [Output::Change { n: 0, v: 0 }, Output::Change { n: 1, v: 0 }],
                self.params(2, (v0 + v1 - f(2)) as i64, 0),
            ),
        };
        (spends, outputs, bp)
    }
}

// ------------------------------------------------------------ JSON helpers

fn path_hex(p: &tree::Path) -> String {
    let mut v = Vec::with_capacity(2880);
    for l in p {
        for s in l {
            v.extend_from_slice(s);
        }
    }
    hx(&v)
}
fn path_from_hex(s: &str) -> tree::Path {
    let b = hex::decode(s).unwrap();
    let mut p = [[[0u8; 48]; 3]; TREE_DEPTH];
    for (i, c) in b.chunks(48).enumerate() {
        p[i / 3][i % 3] = c.try_into().unwrap();
    }
    p
}
fn s2_hex(s2: &[i16]) -> String {
    hx(&s2.iter().flat_map(|c| c.to_le_bytes()).collect::<Vec<u8>>())
}
fn g32(v: &Value, k: &str) -> B32 {
    hex::decode(v[k].as_str().unwrap()).unwrap().try_into().unwrap()
}
fn g48(v: &Value, k: &str) -> B48 {
    hex::decode(v[k].as_str().unwrap()).unwrap().try_into().unwrap()
}
fn gnum<T: std::str::FromStr>(v: &Value, k: &str) -> T
where
    T::Err: std::fmt::Debug,
{
    v[k].as_str().unwrap().parse().unwrap()
}

pub fn public_json(p: &Public) -> Value {
    json!({
        "anchor_root": hx(&p.anchor_root), "nf_1": hx(&p.nf[0]), "nf_2": hx(&p.nf[1]),
        "cm_1": hx(&p.cm[0]), "cm_2": hx(&p.cm[1]), "fee": p.fee.to_string(),
        "vb_in": p.vb_in.to_string(), "vb_out": p.vb_out.to_string(),
        "sig_digest": hx(&p.sig_digest), "auth_mode": p.auth_mode, "reg_root": hx(&p.reg_root),
    })
}
pub fn public_from_json(v: &Value) -> Public {
    Public {
        anchor_root: g48(v, "anchor_root"),
        nf: [g32(v, "nf_1"), g32(v, "nf_2")],
        cm: [g48(v, "cm_1"), g48(v, "cm_2")],
        fee: gnum(v, "fee"),
        vb_in: gnum(v, "vb_in"),
        vb_out: gnum(v, "vb_out"),
        sig_digest: hex::decode(v["sig_digest"].as_str().unwrap()).unwrap().try_into().unwrap(),
        auth_mode: v["auth_mode"].as_u64().unwrap() as u8,
        reg_root: g48(v, "reg_root"),
    }
}
pub fn witness_json(w: &Witness) -> Value {
    let sp = |s: &SpendWitness| {
        json!({
            "is_dummy": s.is_dummy, "dx": hx(&s.dx),
            "v": s.v.to_string(), "nk_d": hx(&s.nk_d), "rho": hx(&s.rho), "rcm": hx(&s.rcm),
            "pos": s.pos.to_string(), "path": s.path_b.as_ref().map(|pb| hx(&pb.concat())).unwrap_or_else(|| path_hex(&s.path)), "salt": hx(&s.salt),
            "rkh": hx(&s.rkh), "rk": hx(&s.rk),
            "reg_lo": hx(&s.reg.lo), "reg_hi": hx(&s.reg.hi), "reg_pos": s.reg.pos.to_string(),
            "reg_path": hx(&s.reg.path.concat()),
        })
    };
    let ou = |o: &OutputWitness| json!({ "v": o.v.to_string(), "auth": hx(&o.auth), "nkc": hx(&o.nkc), "rcm": hx(&o.rcm) });
    json!({
        "spend_1": sp(&w.spends[0]), "spend_2": sp(&w.spends[1]),
        "output_1": ou(&w.outputs[0]), "output_2": ou(&w.outputs[1]),
        "pk": hx(&falcon::pk_encode(&w.pk_h)),
        "sig_nonce": hx(&w.sig.nonce), "sig_s2_le16": s2_hex(&w.sig.s2),
    })
}
pub fn witness_from_json(v: &Value) -> Witness {
    let sp = |s: &Value| SpendWitness {
        is_dummy: s["is_dummy"].as_u64().unwrap() as u8,
        dx: g32(s, "dx"),
        reg: NonMember {
            lo: g32(s, "reg_lo"),
            hi: g32(s, "reg_hi"),
            pos: gnum(s, "reg_pos"),
            path: {
                let b = hex::decode(s["reg_path"].as_str().unwrap()).unwrap();
                let mut p = [[0u8; 48]; REG_DEPTH];
                for (i, c) in b.chunks(48).enumerate() {
                    p[i] = c.try_into().unwrap();
                }
                p
            },
        },
        v: gnum(s, "v"),
        nk_d: g32(s, "nk_d"),
        rho: g48(s, "rho"),
        rcm: g32(s, "rcm"),
        pos: gnum(s, "pos"),
        path: if s["path"].as_str().unwrap().len() == 2 * 2880 { path_from_hex(s["path"].as_str().unwrap()) } else { [[[0u8; 48]; 3]; TREE_DEPTH] },
        path_b: (s["path"].as_str().unwrap().len() == 2 * 48 * TREE_DEPTH_T1B).then(|| {
            let b = hex::decode(s["path"].as_str().unwrap()).unwrap();
            let mut p = [[0u8; 48]; TREE_DEPTH_T1B];
            for (i, c) in b.chunks(48).enumerate() {
                p[i] = c.try_into().unwrap();
            }
            Box::new(p)
        }),
        salt: g32(s, "salt"),
        rkh: g32(s, "rkh"),
        rk: g32(s, "rk"),
    };
    let ou = |o: &Value| OutputWitness { v: gnum(o, "v"), auth: g32(o, "auth"), nkc: g48(o, "nkc"), rcm: g32(o, "rcm") };
    let s2b = hex::decode(v["sig_s2_le16"].as_str().unwrap()).unwrap();
    Witness {
        spends: [sp(&v["spend_1"]), sp(&v["spend_2"])],
        outputs: [ou(&v["output_1"]), ou(&v["output_2"])],
        pk_h: falcon::pk_decode_raw(&hex::decode(v["pk"].as_str().unwrap()).unwrap()).unwrap(),
        sig: Sig {
            nonce: hex::decode(v["sig_nonce"].as_str().unwrap()).unwrap().try_into().unwrap(),
            s2: s2b.chunks(2).map(|c| i16::from_le_bytes([c[0], c[1]])).collect(),
        },
    }
}

/// A vector file. `spec_version` is the specification version that last changed
/// the file's content (SPEC-126). Version 0.4 changes the encodings and digests
/// of every file but the ones it names with `file_at` (§14).
pub(crate) fn file(construction: &str, section: &str, vectors: Vec<Value>) -> Value {
    file_at("0.4", construction, section, vectors)
}

pub(crate) fn file_at(version: &str, construction: &str, section: &str, vectors: Vec<Value>) -> Value {
    json!({ "construction": construction, "spec_section": section, "spec_version": version, "vectors": vectors })
}

// ----------------------------------------------------------------- vectors

fn v_hash() -> Value {
    let mut out = Vec::new();
    for (i, (dom, id, label, mode, len, out_len)) in DOMAINS.iter().enumerate() {
        let i = i as u32;
        match mode {
            Mode::Fixed => {
                let body = bytes("hash-body", i, *len);
                out.push(json!({"domain": label, "id": id, "mode": "fixed", "out_len": out_len, "body": hx(&body), "out": hx(&hash::h_any(*dom, &[&body]))}));
            }
            Mode::Prf => {
                let key = b32("hash-key", i);
                let body = bytes("hash-body", i, *len - 32);
                out.push(json!({"domain": label, "id": id, "mode": "prf", "out_len": out_len, "key": hx(&key), "msg": hx(&body), "out": hx(&hash::prf(*dom, &key, &[&body]))}));
            }
            Mode::Node => {
                let k = if *len == 228 { 4 } else { 2 };
                let kids: Vec<B48> = (0..k).map(|k| b48("hash-child", i * 10 + k as u32)).collect();
                for level in [1u8, 20, 32] {
                    let refs: Vec<&B48> = kids.iter().collect();
                    out.push(json!({"domain": label, "id": id, "mode": "node", "out_len": out_len, "level": level,
                        "children": kids.iter().map(|x| hx(x)).collect::<Vec<_>>(), "body": hx(&hash::node_body(level, &refs)),
                        "out": hx(&hash::hnode(*dom, level, &refs))}));
                }
            }
            Mode::Var => {
                for l in [0usize, 1, 135, 136, 1000] {
                    let body = bytes("hash-body", i * 10_000 + l as u32, l);
                    out.push(json!({"domain": label, "id": id, "mode": "var", "out_len": out_len, "data": hx(&body), "out": hx(&hash::hvar(*dom, &body))}));
                }
            }
        }
    }
    // The 0.3 tree-node call (SHA3-256 over 32-byte children, SPEC-61), kept so
    // that a circuit can show it computes the 0.4 call and not the 0.3 one.
    let c3 = [b32("hash-0.3-node", 0), b32("hash-0.3-node", 1), b32("hash-0.3-node", 2), b32("hash-0.3-node", 3)];
    out.push(json!({"kind": "node-0.3-retired", "level": 1, "children": c3.iter().map(|x| hx(x)).collect::<Vec<_>>(),
        "out": hx(&tree::node_hash_0_3(1, &c3))}));
    // Lengths refused at 32 where 48 is registered (SPEC-133): a body of the
    // 0.3 length, and the 32-byte output of a 48-byte identifier, are not calls.
    for (dom, _, label, mode, len, out_len) in DOMAINS.iter() {
        if *out_len == 48 && *mode == Mode::Fixed && *len > 0 {
            let body = bytes("hash-48-body", *dom as u32, *len);
            let full = hash::h_any(*dom, &[&body]);
            out.push(json!({"kind": "binding-48", "domain": label, "body": hx(&body), "out": hx(&full),
                "out_first_32": hx(&full[..32]), "accept_32": false}));
        }
    }
    file("hash framing: every domain of the registry", "3", out)
}

fn v_keys() -> Value {
    let mut out = Vec::new();
    for n in 0..N {
        let seed = bytes("seed", n, 32 + (n as usize * 7) % 33);
        let network = (n % 3) as u8;
        let account = if n == 9 { u32::MAX } else { n * n };
        let k = keys::derive_account(&seed, network, account).unwrap();
        let addrs: Vec<Value> = [AddrId::stat(n), AddrId::req(n * 1000 + 1, n as u16 * 7), AddrId::internal(u32::MAX - n)]
            .iter()
            .map(|&d| {
                let a = keys::derive_address(&k, d);
                let (dk, ek) = keys::kem_keypair(&a.kem_d, &a.kem_z);
                json!({
                    "d": hx(&d.to_bytes()), "kind": d.kind, "a": d.a, "b": d.b, "del_token": hx(&a.del_token), "nk_d": hx(&a.nk_d), "nkc_d": hx(&a.nkc_d), "rk_d": hx(&a.rk_d), "rkh_d": hx(&a.rkh_d),
                    "salt_d": hx(&a.salt_d), "kem_d": hx(&a.kem_d), "kem_z": hx(&a.kem_z), "ek_d": hx(&ek), "dk_d": hx(&dk),
                })
            })
            .collect();
        out.push(json!({
            "seed": hx(&seed), "network": network, "account": account,
            "sk_m": hx(&keys::master_key(&seed).unwrap()), "sk_a": hx(&k.sk_a),
            "nk": hx(&k.nk), "ovk_view": hx(&k.ovk_view), "rsk": hx(&k.rsk), "ivk_req": hx(&k.ivk_req),
            "dkm": hx(&k.dkm), "rkm": hx(&k.rkm), "saltm": hx(&k.saltm), "delm": hx(&k.delm), "falcon_seed": hx(&k.falcon_seed),
            "addresses": addrs,
        }));
    }
    // Seed-entropy rule (§4.1, SPEC-138): sources, lengths and the verdict.
    for (source, name, bits_arg, len, generated, label) in [
        (keys::SeedSource::Random, "random", 0u32, 32usize, true, false),
        (keys::SeedSource::Random, "random", 0, 64, true, false),
        (keys::SeedSource::Mnemonic(24), "mnemonic", 24, 32, true, false),
        (keys::SeedSource::Mnemonic(24), "mnemonic", 24, 64, false, false),
        (keys::SeedSource::Mnemonic(12), "mnemonic", 12, 64, true, false),
        (keys::SeedSource::Mnemonic(12), "mnemonic", 12, 64, true, true),
        (keys::SeedSource::Mnemonic(12), "mnemonic", 12, 64, false, false),
        (keys::SeedSource::Mnemonic(12), "mnemonic", 12, 64, false, true),
        (keys::SeedSource::Mnemonic(18), "mnemonic", 18, 64, false, true),
        (keys::SeedSource::Declared(255), "declared", 255, 32, false, false),
        (keys::SeedSource::Declared(256), "declared", 256, 32, false, false),
        (keys::SeedSource::Random, "random", 0, 31, true, false),
    ] {
        let verdict = match keys::seed_verdict(source, len, generated, label) {
            keys::SeedVerdict::Full => "full",
            keys::SeedVerdict::LabelledCategory1 => "labelled-category-1",
            keys::SeedVerdict::Refused => "refused",
        };
        out.push(json!({"kind": "seed-entropy", "source": name, "words_or_bits": bits_arg, "seed_len": len,
            "entropy_bits": source.entropy_bits(len), "generated": generated, "accept_label": label, "verdict": verdict}));
    }
    // The Falcon seed of scheme 0x02 (§4.2, SPEC-139).
    for n in 0..3u32 {
        let seed = bytes("seed", n, 32);
        for group in [0u32, 1, 0x0102_0304] {
            out.push(json!({"kind": "falcon-seed-scheme", "seed": hx(&seed), "network": n as u8 % 3, "account": n, "scheme": SCHEME_FALCON1024, "group": group,
                "falcon_seed_s": hx(&keys::falcon_seed_scheme(&seed, n as u8 % 3, n, SCHEME_FALCON1024, group).unwrap())}));
        }
    }
    file("seed to keys, per-address keys, ML-KEM-1024 key pairs, seed-entropy rule", "4", out)
}

fn v_auth() -> Value {
    let mut out = Vec::new();
    for n in 0..N {
        let (w, _) = test_wallet("auth-wallet", n, NET_MAIN);
        let (salt, rk) = (b32("auth-salt", n), b32("auth-rk", n));
        let rkh = hash::h(Dom::Rkh, &[&rk]);
        let sigd = keys::sigd(&w.pk, &salt);
        out.push(json!({"scheme": SCHEME_FALCON512, "falcon_seed": hx(&w.keys.falcon_seed), "pk": hx(&w.pk), "salt_d": hx(&salt), "rk_d": hx(&rk),
            "rkh_d": hx(&rkh), "sig_d": hx(&sigd), "auth_d": hx(&keys::auth(&rkh, &sigd))}));
    }
    // Scheme 0x02, Falcon-1024 (SPEC-139): specified, not enabled. The key hash
    // over the 1,793-byte key, and the same salt under scheme 0x01's identifier
    // is a different call (another id, another length).
    for n in 0..3u32 {
        let fs = b32("auth-falcon-seed-1024", n);
        let pk = falcon::public_key_1024(&fs);
        let (salt, rk) = (b32("auth-salt", n), b32("auth-rk", n));
        let rkh = hash::h(Dom::Rkh, &[&rk]);
        let sigd = keys::sigd_1024(&pk, &salt);
        out.push(json!({"scheme": SCHEME_FALCON1024, "falcon_seed": hx(&fs), "pk": hx(&pk), "salt_d": hx(&salt), "rk_d": hx(&rk),
            "rkh_d": hx(&rkh), "sig_d": hx(&sigd), "auth_d": hx(&keys::auth(&rkh, &sigd)), "enabled": SCHEME_FALCON1024_ENABLED}));
    }
    file("Falcon key from its seed, sig_d and auth_d", "4.4, 5.1", out)
}

fn v_note() -> Value {
    let mut out = Vec::new();
    for n in 0..N {
        let v = match n { 0 => 0, 1 => u64::MAX, 2 => 1, _ => u64v("note-v", n) };
        let (auth, nkc, rho, rcm, nk_d) = (b32("n-auth", n), b48("n-nkc", n), b48("n-rho", n), b32("n-rcm", n), b32("n-nkd", n));
        let cm = note::commitment(ASSET_YEC, v, &auth, &nkc, &rho, &rcm);
        let nf = note::nullifier(&nk_d, &rho, &cm);
        let (k, rsk) = (b32("n-k", n), b32("n-rsk", n));
        let memo = if n % 2 == 0 { vec![] } else { bytes("n-memo", n, MEMO_LEN) };
        let rid = note::rid(&auth, &nkc);
        let mh = note::memo_hash(&memo);
        let j = (n % 2) as u8 + 1;
        let rseed = note::rseed(&rsk, &nf, j, v, &rid, &mh);
        let (nk, dh, dc) = (b32("n-nk", n), 16 * (n * 999 + 1), n * 3);
        let dx = note::dummy_preimage(&rsk, &nk, dh, dc);
        out.push(json!({
            "asset": ASSET_YEC, "v": v.to_string(), "auth_d": hx(&auth), "nkc_d": hx(&nkc), "rho": hx(&rho), "rcm": hx(&rcm),
            "cm": hx(&cm), "nk_d": hx(&nk_d), "nf": hx(&nf),
            "rho_out": {"nf_1": hx(&nf), "rho_1": hx(&note::rho_out(&nf, 1)), "rho_2": hx(&note::rho_out(&nf, 2))},
            "rcm_request": {"k": hx(&k), "nf_1": hx(&nf), "j": j, "asset": ASSET_YEC, "rcm": hx(&note::rcm_request(&k, ASSET_YEC, &nf, j))},
            "rcm_static": {"rsk": hx(&rsk), "nf_1": hx(&nf), "j": j, "v": v.to_string(), "rid": hx(&rid), "memo": hx(&memo),
                "memo_hash": hx(&mh), "rseed": hx(&rseed), "rcm": hx(&note::rcm_static(&rseed))},
            "dummy": {"rsk": hx(&rsk), "nk": hx(&nk), "anchor_height": dh, "c": dc, "dx": hx(&dx), "nf": hx(&note::nullifier_dummy(&dx))},
        }));
    }
    file("commitment, nullifier, rho_j, both rcm derivations, dummy spends", "5", out)
}

fn v_tree() -> Value {
    let e = tree::empty_roots();
    let mut out = vec![json!({"kind": "empty_roots", "E": e.iter().map(|x| hx(x)).collect::<Vec<_>>()})];
    for n in 0..N {
        let cm = b48("t-cm", n);
        out.push(json!({"kind": "leaf", "cm": hx(&cm), "leaf": hx(&tree::leaf_hash(&cm))}));
        let c = [b48("t-c0", n), b48("t-c1", n), b48("t-c2", n), b48("t-c3", n)];
        let level = (n * 2 + 1) as u8;
        out.push(json!({"kind": "node", "level": level, "children": c.iter().map(|x| hx(x)).collect::<Vec<_>>(), "node": hx(&tree::node_hash(level, &c))}));
    }
    for (n, size) in [1u32, 2, 3, 4, 5, 16, 17, 21, 64, 100].into_iter().enumerate() {
        let mut t = Tree::new();
        let cms: Vec<B48> = (0..size).map(|i| b48("t-tree", n as u32 * 1000 + i)).collect();
        for c in &cms {
            t.append(c);
        }
        let pos = (size as u64 * 7 / 9).min(size as u64 - 1);
        let path = t.path(pos);
        assert_eq!(tree::root_from_path(&tree::leaf_hash(&cms[pos as usize]), pos, &path), t.root());
        out.push(json!({"kind": "tree", "commitments": cms.iter().map(|x| hx(x)).collect::<Vec<_>>(), "root": hx(&t.root()),
            "pos": pos.to_string(), "path": path_hex(&path)}));
    }
    // Tree hash T1b (SPEC-134), the same leaves.
    let eb = tree::empty_roots_b();
    out.push(json!({"kind": "t1b-empty_roots", "E": eb.iter().map(|x| hx(x)).collect::<Vec<_>>()}));
    for n in 0..N {
        let c = [b48("t-b0", n), b48("t-b1", n)];
        let level = (n * 4 + 1) as u8;
        out.push(json!({"kind": "t1b-node", "level": level, "children": c.iter().map(|x| hx(x)).collect::<Vec<_>>(), "node": hx(&tree::node_hash_b(level, &c[0], &c[1]))}));
    }
    for (n, size) in [1u32, 2, 3, 4, 5, 16, 17, 21, 64, 100].into_iter().enumerate() {
        let mut t = tree::TreeB::new();
        let cms: Vec<B48> = (0..size).map(|i| b48("t-tree", n as u32 * 1000 + i)).collect();
        for c in &cms {
            t.append(c);
        }
        let pos = (size as u64 * 7 / 9).min(size as u64 - 1);
        let path = t.path(pos);
        assert_eq!(tree::root_from_path_b(&tree::leaf_hash(&cms[pos as usize]), pos, &path), t.root());
        out.push(json!({"kind": "t1b-tree", "commitments": cms.iter().map(|x| hx(x)).collect::<Vec<_>>(), "root": hx(&t.root()),
            "pos": pos.to_string(), "path": hx(&path.concat())}));
    }
    file("note tree: empty roots, leaf and node hashes, roots and paths, under T1 and T1b", "6", out)
}

/// Tree hash T1b (SPEC-134): the ten transfer shapes proven against the T1b root
/// of the same leaves, and the membership negatives. Specified beside T1; the
/// choice between them is open (task F-2), so a circuit team can build either.
fn v_statement_t1b() -> Value {
    let mut sv = Vec::new();
    let mut base = Vec::new();
    for n in 0..N {
        let mut sc = scenario(n);
        let tb = tree::TreeB::from_leaves(sc.tree.leaves());
        let mut b = sc.build(n);
        // Rebuild with the T1b root as the anchor root, so that the signature
        // covers it, then give each real spend its T1b path.
        let (spends, outputs, mut bp) = sc.shape_inputs(n);
        bp.anchor_root = tb.root();
        b = sc.a.build(&mut sc.signer, &spends, &outputs, &bp);
        for (i, s) in spends.iter().enumerate() {
            if let Spend::Note { pos, .. } = s {
                b.witness.spends[i].path_b = Some(Box::new(tb.path(*pos)));
            }
        }
        assert_eq!(check_statement(&b.public, &b.witness), Ok(()), "T1b shape {n}");
        sv.push(json!({"name": format!("t1b-valid-shape-{n}"), "expect": "ok", "public": public_json(&b.public), "witness": witness_json(&b.witness)}));
        base.push(b);
    }
    let mut bad = |name: &str, b: &Built, f: &dyn Fn(&mut Public, &mut Witness)| {
        let (mut p, mut w) = (b.public.clone(), b.witness.clone());
        f(&mut p, &mut w);
        let code = check_statement(&p, &w).expect_err(name).code();
        sv.push(json!({"name": name, "expect": code, "public": public_json(&p), "witness": witness_json(&w)}));
    };
    let b1 = &base[1];
    for i in 0..2usize {
        let k = i + 1;
        for l in [0usize, 19, 39] {
            bad(&format!("t1b-spend-{k}-path-level-{}", l + 1), b1, &|_, w| w.spends[i].path_b.as_mut().unwrap()[l][7] ^= 1);
        }
        // M1 (SPEC-146): bytes 32 and 47 of a sibling at levels 1, 20 and 40.
        for l in [0usize, 19, 39] {
            for b in [32usize, 47] {
                bad(&format!("t1b-spend-{k}-path-level-{}-byte-{b}", l + 1), b1, &|_, w| w.spends[i].path_b.as_mut().unwrap()[l][b] ^= 1);
            }
        }
        bad(&format!("t1b-spend-{k}-pos"), b1, &|_, w| w.spends[i].pos ^= 1);
        bad(&format!("t1b-spend-{k}-pos-bit-39"), b1, &|_, w| w.spends[i].pos ^= 1 << 39);
    }
    for b in [32usize, 47] {
        bad(&format!("t1b-anchor-root-byte-{b}"), b1, &|p, _| p.anchor_root[b] ^= 1);
    }
    // A T1 path offered against the T1b root, and T1b paths against the T1 root.
    let sc1 = scenario(1);
    bad("t1-path-against-t1b-root", b1, &|_, w| {
        for s in w.spends.iter_mut() {
            s.path_b = None;
        }
    });
    bad("t1b-paths-against-t1-root", b1, &|p, _| p.anchor_root = sc1.tree.root());
    file("wallet statement under tree hash T1b (binary, depth 40): valid instances and membership violations", "6, 11", sv)
}

fn v_canary() -> Value {
    let (nk_d, note) = tree::canary_note();
    let cm = note.cm();
    let mut t = Tree::new();
    t.append(&cm);
    file("canary root and funded canary note (constants)", "13.2", vec![json!({
        "canary_root": hx(&tree::canary_root()), "nk_d": hx(&nk_d), "nkc_d": hx(&note.nkc), "auth_d": hx(&note.auth),
        "rho": hx(&note.rho), "rcm": hx(&note.rcm), "asset": note.asset, "v": note.v.to_string(), "cm": hx(&cm),
        "nf": hx(&note::nullifier(&nk_d, &note.rho, &cm)), "pos": "0", "root_after_insertion": hx(&t.root()),
    }), canary_single_json()])
}

fn canary_single_json() -> Value {
    let [a, b, r] = tree::canary_roots_single();
    json!({"canary_a_root": hx(&a), "canary_b_root": hx(&b), "canary_r_root": hx(&r)})
}

fn transfer_json(t: &Transfer) -> Value {
    json!({
        "fee_class": t.fee_class, "anchor_slot": t.anchor_slot, "flags": t.flags(),
        "nf": [hx(&t.nf[0]), hx(&t.nf[1])], "cm": [hx(&t.cm[0]), hx(&t.cm[1])],
        "otag": [hx(&t.otag[0]), hx(&t.otag[1])], "orec": [hx(&t.orec[0]), hx(&t.orec[1])],
        "itag": [hx(&t.itag[0]), hx(&t.itag[1])], "iamt": [hx(&t.iamt[0]), hx(&t.iamt[1])],
        "value_balance": t.value_balance.to_string(), "canary": t.canary,
        "pkg": [t.pkg[0].as_ref().map(|p| hx(p)), t.pkg[1].as_ref().map(|p| hx(p))],
    })
}

/// Root and sibling lists of a sparse `arity`-ary Merkle tree of `depth` levels
/// over `leaves`, with node function `node(level, children)` and empty leaf `e0`.
/// Used to build membership proofs under the version-0 node framing (SPEC-61 negatives).
fn merkle_with(leaves: &[B48], arity: usize, depth: usize, e0: B48, node: &dyn Fn(u8, &[B48]) -> B48, pos: u64) -> (B48, Vec<Vec<B48>>) {
    let mut e = vec![e0];
    for l in 1..=depth {
        e.push(node(l as u8, &vec![e[l - 1]; arity]));
    }
    let mut cur = leaves.to_vec();
    let mut sibs = Vec::new();
    let mut idx = pos as usize;
    for l in 1..=depth {
        let get = |i: usize| cur.get(i).copied().unwrap_or(e[l - 1]);
        let first = idx / arity * arity;
        sibs.push((first..first + arity).filter(|&i| i != idx).map(get).collect());
        let n = cur.len().div_ceil(arity).max(1);
        cur = (0..n).map(|p| node(l as u8, &(p * arity..p * arity + arity).map(get).collect::<Vec<_>>())).collect();
        idx /= arity;
    }
    (cur[0], sibs)
}

/// Root and path of a sparse tree: `leaves` at arbitrary positions, every
/// other leaf empty. `arity` is 4 (note tree) or 2 (exit registry).
fn sparse_node(arity: u64, empties: &[B48], node: &dyn Fn(u8, &[B48]) -> B48, leaves: &[(u64, B48)], level: u32, index: u64) -> B48 {
    let bits = arity.trailing_zeros() * level;
    let (lo, hi) = (index << bits, (index + 1) << bits);
    let mut inside = leaves.iter().filter(|(p, _)| *p >= lo && *p < hi);
    match inside.next() {
        None => return empties[level as usize],
        Some(&(_, l)) if level == 0 => return l,
        _ => {}
    }
    let kids: Vec<B48> = (0..arity).map(|c| sparse_node(arity, empties, node, leaves, level - 1, index * arity + c)).collect();
    node(level as u8, &kids)
}
fn sparse_path(arity: u64, depth: u32, empties: &[B48], node: &dyn Fn(u8, &[B48]) -> B48, leaves: &[(u64, B48)], pos: u64) -> (B48, Vec<Vec<B48>>) {
    let b = arity.trailing_zeros();
    let sibs = (1..=depth)
        .map(|l| {
            let (parent, g) = (pos >> (b * l), (pos >> (b * (l - 1))) & (arity - 1));
            (0..arity).filter(|&c| c != g).map(|c| sparse_node(arity, empties, node, leaves, l - 1, parent * arity + c)).collect()
        })
        .collect();
    (sparse_node(arity, empties, node, leaves, depth, 0), sibs)
}
fn note_node(l: u8, c: &[B48]) -> B48 {
    tree::node_hash(l, &[c[0], c[1], c[2], c[3]])
}
fn reg_node2(l: u8, c: &[B48]) -> B48 {
    registry::reg_node(l, &c[0], &c[1])
}

fn v_transfer_and_statement() -> (Value, Value, Value) {
    let mut tv = Vec::new();
    let mut sv = Vec::new();
    let mut base: Vec<Built> = Vec::new();
    for n in 0..N {
        let mut sc = scenario(n);
        let b = sc.build(n);
        let enc = b.transfer.encode();
        assert_eq!(Transfer::decode(&enc).unwrap(), b.transfer);
        tv.push(json!({
            "kind": "transfer", "shape": n, "fields": transfer_json(&b.transfer), "encoding": hx(&enc), "length": enc.len(),
            "context": {"branch_id": b.ctx.branch_id, "network": b.ctx.network, "anchor_height": b.ctx.anchor_height,
                "anchor_root": hx(&b.ctx.anchor_root), "anchor_block_hash": hx(&b.ctx.anchor_block_hash), "vout": hx(&b.ctx.vout)},
            "fee": b.transfer.fee().to_string(), "transfer_hash": hx(&b.transfer_hash), "sig_digest": hx(&b.public.sig_digest),
        }));
        assert_eq!(check_statement(&b.public, &b.witness), Ok(()));
        sv.push(json!({"name": format!("valid-shape-{n}"), "expect": "ok", "public": public_json(&b.public), "witness": witness_json(&b.witness)}));
        base.push(b);
    }
    // SPEC-135: canary claims hash 32 zero bytes in place of the anchor block
    // hash, so their statements stay precomputable; the context carries a
    // non-zero block hash that the hash must not cover.
    for (k, flag) in [(0u32, transfer::FLAG_CANARY), (1, transfer::FLAG_CANARY_A), (2, transfer::FLAG_CANARY_B)] {
        let b = &base[4];
        let mut t = b.transfer.clone();
        if flag == transfer::FLAG_CANARY { t.canary = true } else { t.aux_flags |= flag }
        t.aux_flags |= transfer::FLAG_LEAFFEE;
        let mut ctx = b.ctx.clone();
        ctx.anchor_root = if flag == transfer::FLAG_CANARY { tree::canary_root() } else { tree::canary_roots_single()[k as usize - 1] };
        let th = transfer::transfer_hash(&t, &ctx);
        let mut zero = ctx.clone();
        zero.anchor_block_hash = [0; 32];
        assert_eq!(th, transfer::transfer_hash(&t, &zero));
        let enc = t.encode();
        tv.push(json!({
            "kind": "canary-transfer-hash", "fields": transfer_json(&t), "encoding": hx(&enc), "length": enc.len(),
            "context": {"branch_id": ctx.branch_id, "network": ctx.network, "anchor_height": ctx.anchor_height,
                "anchor_root": hx(&ctx.anchor_root), "anchor_block_hash": hx(&ctx.anchor_block_hash), "vout": hx(&ctx.vout)},
            "transfer_hash": hx(&th), "sig_digest": hx(&falcon::sig_digest(&th)),
        }));
    }
    // M1 (SPEC-146): the transfer hash is bound on all 48 bytes: bytes 32 and 47
    // flipped in turn give another signed digest `m` (P7).
    for b in [32usize, 47] {
        let th = base[1].transfer_hash;
        let mut alt = th;
        alt[b] ^= 1;
        assert_ne!(falcon::sig_digest(&alt), base[1].public.sig_digest);
        tv.push(json!({"kind": "transfer-hash-binds-48", "name": format!("transfer-hash-byte-{b}"), "transfer_hash": hx(&th), "altered": hx(&alt),
            "sig_digest": hx(&base[1].public.sig_digest), "sig_digest_of_altered": hx(&falcon::sig_digest(&alt))}));
    }
    // Decoding negatives.
    let enc = base[1].transfer.encode();
    let mut neg = |name: &str, f: &dyn Fn(&mut Vec<u8>)| {
        let mut e = enc.clone();
        f(&mut e);
        let err = format!("{:?}", Transfer::decode(&e).unwrap_err());
        tv.push(json!({"kind": "decode-reject", "name": name, "encoding": hx(&e), "error": err}));
    };
    neg("fee-class-4", &|e| e[0] = 4);
    neg("unknown-flag", &|e| e[3] |= 0x04);
    // SPEC-139: bit 9 names scheme 0x02, which is not enabled.
    neg("scheme-2-flag-before-enabled", &|e| e[3] |= 0x02);
    // SPEC-133: the 0.3 layout, commitments at 32 bytes, is not a transfer.
    neg("commitments-at-32-bytes", &|e| { e.drain(68 + 32..68 + 48); e.drain(68 + 48 + 32 - 16..68 + 48 + 48 - 16); });
    neg("unknown-flag-high-byte", &|e| e[3] |= 0x80);
    neg("two-canary-flags", &|e| { e[2] |= 0x20 | 0x80; });
    neg("memo-flag-without-package", &|e| e[2] = 0x08 | (e[2] & !0x02));
    neg("truncated", &|e| e.truncate(transfer::FIXED_LEN - 1));
    neg("trailing-byte", &|e| e.push(0));
    neg("package-truncated", &|e| { e.pop(); });
    neg("package-bucket-above-its-width", &|e| e[transfer::FIXED_LEN + 1] = 1);
    neg("equal-nullifiers", &|e| { let a = e[4..36].to_vec(); e[36..68].copy_from_slice(&a); });
    // SPEC-52: the money range is checked at decoding, as signed integers.
    let with_vb = |e: &mut Vec<u8>, vb: i64| { e[2] |= 0x10; let mut t = e.split_off(transfer::FIXED_LEN); e.extend_from_slice(&vb.to_le_bytes()); e.append(&mut t); };
    neg("value-balance-i64-min", &|e| with_vb(e, i64::MIN));
    neg("value-balance-below-minus-max-money", &|e| with_vb(e, -(MAX_MONEY as i64) - 1));
    neg("value-balance-above-max-money", &|e| with_vb(e, MAX_MONEY as i64 + 1));
    neg("vb-flag-zero-value", &|e| { e[2] |= 0x10; let mut t = e.split_off(transfer::FIXED_LEN); e.extend_from_slice(&[0u8; 8]); e.append(&mut t); });

    // Statement negatives: one field changed in a valid instance.
    let mut bad = |name: String, base: &Built, f: &dyn Fn(&mut Public, &mut Witness)| {
        let (mut p, mut w) = (base.public.clone(), base.witness.clone());
        f(&mut p, &mut w);
        let code = check_statement(&p, &w).expect_err(&name).code();
        sv.push(json!({"name": name, "expect": code, "public": public_json(&p), "witness": witness_json(&w)}));
    };
    let b1 = &base[1]; // two real spends, Falcon mode
    let b6 = &base[6]; // two real spends, recovery mode
    bad("anchor-root".into(), b1, &|p, _| p.anchor_root[0] ^= 1);
    bad("fee-plus-one".into(), b1, &|p, _| p.fee += 1);
    bad("vb-in-plus-one".into(), b1, &|p, _| p.vb_in += 1);
    bad("vb-out-plus-one".into(), b1, &|p, _| p.vb_out += 1);
    bad("sig-digest".into(), b1, &|p, _| p.sig_digest[63] ^= 0x80);
    bad("auth-mode-2".into(), b1, &|p, _| p.auth_mode = 2);
    bad("auth-mode-1-without-recovery-keys".into(), b1, &|p, _| p.auth_mode = 1);
    for i in 0..2usize {
        let k = i + 1;
        bad(format!("public-nf-{k}"), b1, &|p, _| p.nf[i][5] ^= 4);
        bad(format!("public-cm-{k}"), b1, &|p, _| p.cm[i][5] ^= 4);
        bad(format!("spend-{k}-v-plus-one"), b1, &|_, w| w.spends[i].v += 1);
        bad(format!("spend-{k}-v-plus-2^64"), b1, &|_, w| w.spends[i].v += 1 << 64);
        bad(format!("spend-{k}-nk_d"), b1, &|_, w| w.spends[i].nk_d[0] ^= 1);
        bad(format!("spend-{k}-rho"), b1, &|_, w| w.spends[i].rho[0] ^= 1);
        bad(format!("spend-{k}-rcm"), b1, &|_, w| w.spends[i].rcm[0] ^= 1);
        bad(format!("spend-{k}-salt"), b1, &|_, w| w.spends[i].salt[0] ^= 1);
        bad(format!("spend-{k}-rkh"), b1, &|_, w| w.spends[i].rkh[0] ^= 1);
        bad(format!("spend-{k}-pos"), b1, &|_, w| w.spends[i].pos ^= 1);
        bad(format!("spend-{k}-pos-2^40"), b1, &|_, w| w.spends[i].pos += 1 << 40);
        for l in [0usize, 9, 19] {
            bad(format!("spend-{k}-path-level-{}", l + 1), b1, &|_, w| w.spends[i].path[l][1][7] ^= 1);
        }
        bad(format!("spend-{k}-is-dummy-2"), b1, &|_, w| w.spends[i].is_dummy = 2);
        // R-1: a real note's nullifier cannot be emitted through the dummy domain.
        bad(format!("spend-{k}-real-note-declared-dummy"), b1, &|_, w| w.spends[i].is_dummy = 1);
        bad(format!("spend-{k}-real-nullifier-via-dummy-zero-value"), b1, &|_, w| { w.spends[i].is_dummy = 1; w.spends[i].v = 0; });
        bad(format!("output-{k}-v-plus-one"), b1, &|_, w| w.outputs[i].v += 1);
        bad(format!("output-{k}-v-plus-2^64"), b1, &|_, w| w.outputs[i].v += 1 << 64);
        bad(format!("output-{k}-auth"), b1, &|_, w| w.outputs[i].auth[0] ^= 1);
        bad(format!("output-{k}-nkc"), b1, &|_, w| w.outputs[i].nkc[0] ^= 1);
        bad(format!("output-{k}-rcm"), b1, &|_, w| w.outputs[i].rcm[0] ^= 1);
        // Recovery mode.
        bad(format!("recovery-rk-{k}"), b6, &|_, w| w.spends[i].rk[0] ^= 1);
        bad(format!("recovery-reg-path-{k}"), b6, &|_, w| w.spends[i].reg.path[3][0] ^= 1);
        bad(format!("recovery-reg-lo-above-tag-{k}"), b6, &|_, w| w.spends[i].reg.lo = [0xff; 32]);
        bad(format!("recovery-reg-hi-below-tag-{k}"), b6, &|_, w| w.spends[i].reg.hi = [0x00; 32]);
        bad(format!("recovery-reg-pos-2^40-{k}"), b6, &|_, w| w.spends[i].reg.pos += 1 << 40);
    }
    bad("recovery-reg-root".into(), b6, &|p, _| p.reg_root[9] ^= 1);
    // M1 (0.4, SPEC-146): every 48-byte public input and every 48-byte value a
    // constraint compares is bound on all 48 bytes. Bytes 32 and 47 flipped in
    // turn; an evaluator that compares (or hashes) the first 32 bytes only
    // accepts every one of these.
    for b in [32usize, 47] {
        bad(format!("anchor-root-byte-{b}"), b1, &|p, _| p.anchor_root[b] ^= 1);
        bad(format!("recovery-reg-root-byte-{b}"), b6, &|p, _| p.reg_root[b] ^= 1);
        for i in 0..2usize {
            let k = i + 1;
            bad(format!("public-cm-{k}-byte-{b}"), b1, &|p, _| p.cm[i][b] ^= 1);
            bad(format!("spend-{k}-rho-byte-{b}"), b1, &|_, w| w.spends[i].rho[b] ^= 1);
            bad(format!("output-{k}-nkc-byte-{b}"), b1, &|_, w| w.outputs[i].nkc[b] ^= 1);
            for l in [0usize, 19] {
                bad(format!("spend-{k}-path-level-{}-byte-{b}", l + 1), b1, &|_, w| w.spends[i].path[l][0][b] ^= 1);
            }
            for l in [0usize, 39] {
                bad(format!("recovery-reg-path-{k}-level-{}-byte-{b}", l + 1), b6, &|_, w| w.spends[i].reg.path[l][b] ^= 1);
            }
        }
    }
    bad("spends-swapped".into(), b1, &|_, w| w.spends.swap(0, 1));
    bad("outputs-swapped".into(), b1, &|_, w| w.outputs.swap(0, 1));
    bad("pk-coefficient".into(), b1, &|_, w| w.pk_h[3] = (w.pk_h[3] + 1) % FALCON_Q as u16);
    bad("sig-nonce".into(), b1, &|_, w| w.sig.nonce[0] ^= 1);
    bad("sig-s2-plus-one".into(), b1, &|_, w| w.sig.s2[100] += 1);
    bad("sig-s2-out-of-range".into(), b1, &|_, w| w.sig.s2[0] = 2048);
    bad("sig-from-other-transfer".into(), b1, &|_, w| w.sig = base[2].witness.sig.clone());
    // Dummy rules (R-1). base[0] spends a note and a dummy.
    let b0 = &base[0];
    bad("dummy-with-value".into(), b0, &|_, w| w.spends[1].v = 1);
    bad("dummy-preimage".into(), b0, &|_, w| w.spends[1].dx[0] ^= 1);
    bad("dummy-declared-real".into(), b0, &|_, w| w.spends[1].is_dummy = 0);
    bad("dummy-emitting-a-real-notes-nullifier".into(), b0, &|p, _| p.nf[1] = base[1].public.nf[1]);
    {
        // The funded canary's published key: its nullifier through the dummy
        // domain, and as a real spend of the canary note without its auth.
        let (cnk, cnote) = tree::canary_note();
        let cnf = note::nullifier(&cnk, &cnote.rho, &cnote.cm());
        bad("dummy-emitting-the-canary-nullifier".into(), b0, &|p, _| p.nf[1] = cnf);
        bad("canary-note-as-real-spend-without-auth".into(), b0, &|p, w| {
            p.nf[1] = cnf;
            let s = &mut w.spends[1];
            s.is_dummy = 0;
            s.v = cnote.v as u128;
            s.nk_d = cnk;
            s.rho = cnote.rho;
            s.rcm = cnote.rcm;
        });
    }
    // A real spend needs a path even at zero value.
    bad("zero-value-real-note-not-in-tree".into(), b1, &|p, w| {
        let pk = falcon::pk_encode(&w.pk_h);
        let s = &mut w.spends[1];
        s.v = 0;
        let nkc = note::nkc(&s.nk_d);
        let auth = keys::auth(&s.rkh, &keys::sigd(&pk, &s.salt));
        p.nf[1] = note::nullifier(&s.nk_d, &s.rho, &note::commitment(ASSET_YEC, 0, &auth, &nkc, &s.rho, &s.rcm));
    });
    // Canary root (R-2): an all-dummy transfer cannot be a claim, because a
    // claim withdraws at least CANARY_CLAIM_MIN and dummies carry no value;
    // a real spend against the canary root has no path.
    bad("canary-claim-with-two-dummies".into(), &base[3], &|p, _| {
        p.anchor_root = tree::canary_root();
        p.vb_in = 0;
        p.vb_out = CANARY_CLAIM_MIN;
    });
    bad("canary-claim-with-a-real-note".into(), &base[4], &|p, _| p.anchor_root = tree::canary_root());
    // SPEC-38 (model finding T-1): one note opened at both spends. Every
    // constraint but C0 holds, and the outputs carry twice the note's value.
    for (name, b) in [("same-note-spent-twice", b1), ("same-note-spent-twice-recovery", b6)] {
        let (mut p, mut w) = (b.public.clone(), b.witness.clone());
        w.spends[1] = w.spends[0].clone();
        p.nf[1] = p.nf[0];
        let total = 2 * w.spends[0].v - w.outputs[0].v - p.fee as u128;
        w.outputs[1].v = total;
        let o = &w.outputs[1];
        p.cm[1] = note::commitment(ASSET_YEC, total as u64, &o.auth, &o.nkc, &note::rho_out(&p.nf[0], 2), &o.rcm);
        assert_eq!(statement::check_c1_to_c11(&p, &w), Ok(()), "{name}: passes C1..C11");
        let code = check_statement(&p, &w).expect_err(name).code();
        sv.push(json!({"name": name, "expect": code, "public": public_json(&p), "witness": witness_json(&w)}));
    }
    // SPEC-134: membership proofs built with the framed node call but without
    // its alignment padding (`Yg 00 id l || children`, the children straight
    // after the level byte) do not satisfy C5 or C11.
    {
        let sc = scenario(1);
        let v0node = |l: u8, c: &[B48]| {
            let mut b = vec![b'Y', b'g', 0x00, 0x21, l];
            for x in &c[..4] {
                b.extend_from_slice(x);
            }
            let mut out = [0u8; 48];
            hash::shake256(&[&b], &mut out);
            out
        };
        let (p, mut w) = (b1.public.clone(), b1.witness.clone());
        let mut p = p;
        assert_eq!(p.anchor_root, sc.tree.root(), "base[1] is scenario(1)");
        for i in 0..2 {
            let (root, sibs) = merkle_with(sc.tree.leaves(), 4, TREE_DEPTH, tree::empty_leaf(), &v0node, w.spends[i].pos);
            p.anchor_root = root;
            for (l, s3) in sibs.iter().enumerate() {
                w.spends[i].path[l] = [s3[0], s3[1], s3[2]];
            }
        }
        let code = check_statement(&p, &w).expect_err("v0 node framing").code();
        assert_eq!(code, "C5.1");
        sv.push(json!({"name": "note-path-under-unpadded-node-framing", "expect": code, "public": public_json(&p), "witness": witness_json(&w)}));

        let sc6 = scenario(6);
        let bp = sc6.params(0, 0, 1);
        let v0reg = |l: u8, c: &[B48]| {
            let mut b = vec![b'Y', b'g', 0x00, 0x74, l];
            b.extend_from_slice(&c[0]);
            b.extend_from_slice(&c[1]);
            let mut out = [0u8; 48];
            hash::shake256(&[&b], &mut out);
            out
        };
        let leaves: Vec<B48> = bp.registry.leaves().iter().map(|(a, b)| registry::reg_leaf(a, b)).collect();
        let (mut p, mut w) = (b6.public.clone(), b6.witness.clone());
        assert_eq!(p.reg_root, bp.registry.root(), "base[6] is scenario(6) with its other registry");
        for i in 0..2 {
            let (root, sibs) = merkle_with(&leaves, 2, REG_DEPTH, hash::h48(Dom::RegEmpty, &[]), &v0reg, w.spends[i].reg.pos);
            p.reg_root = root;
            for (l, s1) in sibs.iter().enumerate() {
                w.spends[i].reg.path[l] = s1[0];
            }
        }
        let code = check_statement(&p, &w).expect_err("v0 reg-node framing").code();
        assert_eq!(code, "C11.1");
        sv.push(json!({"name": "registry-path-under-unpadded-node-framing", "expect": code, "public": public_json(&p), "witness": witness_json(&w)}));
    }
    // Unused witness values of a dummy are free: a positive vector.
    {
        let (p, mut w) = (b0.public.clone(), b0.witness.clone());
        w.spends[1].path[4][2] = [0xaa; 48];
        w.spends[1].pos = 12345;
        w.spends[1].nk_d = [0x55; 32];
        assert_eq!(check_statement(&p, &w), Ok(()));
        sv.push(json!({"name": "dummy-unused-witness-is-free", "expect": "ok", "public": public_json(&p), "witness": witness_json(&w)}));
    }
    // Recovery mode with a registered address (R-3): no non-membership witness exists.
    {
        let mut sc = scenario(6);
        let d = sc.notes[0].0;
        let a = sc.a.address_keys(d);
        let mut bp = sc.params(0, 0, 1);
        let t = registry::exit_tag(&a.nkc_d, &a.rk_d);
        bp.registry.insert(t);
        let (v0, v1) = (sc.notes[0].1.v, sc.notes[1].1.v);
        let spends = [sc.spend(0), sc.spend(1)];
        let b = sc.a.build(&mut sc.signer, &spends, &[Output::Change { n: 0, v: v0 + v1 - BASE_FEE }, Output::Change { n: 1, v: 0 }], &bp);
        let code = check_statement(&b.public, &b.witness).expect_err("registered").code();
        sv.push(json!({"name": "recovery-address-in-exit-registry", "expect": code, "public": public_json(&b.public), "witness": witness_json(&b.witness)}));
        // A neighbouring range leaf is in the tree but does not contain the tag.
        let mut near = t;
        near[31] ^= 1;
        let (p, mut w) = (b.public.clone(), b.witness.clone());
        w.spends[0].reg = bp.registry.non_member(&near).unwrap();
        let code = check_statement(&p, &w).expect_err("neighbour leaf").code();
        sv.push(json!({"name": "recovery-registered-address-with-neighbour-leaf", "expect": code, "public": public_json(&p), "witness": witness_json(&w)}));
    }
    // C8: notes bound to a non-canonical encoding of the public key.
    {
        let mut sc = scenario(40);
        let mut hraw = falcon::pk_decode(&sc.a.pk).unwrap();
        let idx = hraw.iter().position(|&c| (c as u32) < 16384 - FALCON_Q).unwrap();
        hraw[idx] += FALCON_Q as u16;
        sc.a.pk = falcon::pk_encode(&hraw);
        let mut t = Tree::new();
        let a = &sc.a;
        for (d, note, pos) in sc.notes.iter_mut() {
            note.auth = a.auth(*d);
            *pos = t.append(&note.cm());
        }
        sc.tree = t;
        let b = sc.build(6);
        let code = check_statement(&b.public, &b.witness).expect_err("non-canonical pk").code();
        sv.push(json!({"name": "pk-non-canonical-coefficient", "expect": code, "public": public_json(&b.public), "witness": witness_json(&b.witness)}));
    }
    // ---- 0.2.2 additions (SPEC-64 to SPEC-70): appended, existing vectors unchanged.
    let push = |sv: &mut Vec<Value>, name: &str, p: &Public, w: &Witness, expect: Option<&str>| {
        let got = match check_statement(p, w) {
            Ok(()) => "ok".to_string(),
            Err(e) => e.code(),
        };
        if let Some(x) = expect {
            assert_eq!(got, x, "{name}");
        }
        sv.push(json!({"name": name, "expect": got, "public": public_json(p), "witness": witness_json(w)}));
    };
    {
        // The sparse-tree helper agrees with the tree on a dense scenario.
        let sc = scenario(1);
        let lv: Vec<(u64, B48)> = sc.tree.leaves().iter().enumerate().map(|(i, l)| (i as u64, *l)).collect();
        let (r, sib) = sparse_path(4, TREE_DEPTH as u32, &tree::empty_roots(), &note_node, &lv, sc.notes[0].2);
        assert_eq!(r, sc.tree.root());
        assert_eq!(sib, sc.tree.path(sc.notes[0].2).iter().map(|x| x.to_vec()).collect::<Vec<_>>());
    }
    // SPEC-64: in mode 0 the registry values are not part of the witness.
    {
        let (p, mut w) = (b1.public.clone(), b1.witness.clone());
        for s in w.spends.iter_mut() {
            s.reg.pos = 1 << REG_DEPTH;
            s.reg.lo = [0xff; 32];
            s.reg.hi = [0x00; 32];
            s.reg.path[0] = [0x33; 48];
            s.rk = [0x44; 32];
        }
        push(&mut sv, "mode-0-registry-values-are-not-witness", &p, &w, Some("ok"));
    }
    // SPEC-65: C8 in mode 0, at the smallest and the largest 14-bit value above q - 1.
    for (n, val) in [(41u32, FALCON_Q as u16), (42, 0x3fff)] {
        let mut sc = scenario(n);
        let mut hraw = falcon::pk_decode(&sc.a.pk).unwrap();
        hraw[n as usize] = val;
        sc.a.pk = falcon::pk_encode(&hraw);
        let mut t = Tree::new();
        let a = &sc.a;
        for (d, note, pos) in sc.notes.iter_mut() {
            note.auth = a.auth(*d);
            *pos = t.append(&note.cm());
        }
        sc.tree = t;
        let b = sc.build(1);
        assert_eq!(b.public.auth_mode, 0);
        push(&mut sv, &format!("pk-non-canonical-coefficient-{val}-mode-0"), &b.public, &b.witness, Some("C8"));
    }
    // SPEC-66: encodable s2 values at the F3 boundary.
    for (name, val, code) in [("sig-s2-2047", 2047i16, "C9.F5"), ("sig-s2-minus-2047", -2047, "C9.F5"), ("sig-s2-minus-2048", -2048, "C9.F3")] {
        let (p, mut w) = (b1.public.clone(), b1.witness.clone());
        w.sig.s2[0] = val;
        push(&mut sv, name, &p, &w, Some(code));
    }
    // SPEC-66: the largest values and positions, and C7 over the integers.
    let mut boundary = Vec::new();
    for which in 0..2usize {
        let mut sc = scenario(20 + which as u32);
        let max_pos = (1u64 << (2 * TREE_DEPTH)) - 1;
        let mut lv = Vec::new();
        for (idx, (_, note, pos)) in sc.notes.iter_mut().enumerate() {
            let top = idx == which;
            note.v = if top { u64::MAX } else { 0 };
            *pos = if top { max_pos } else { 0 };
            lv.push((*pos, tree::leaf_hash(&note.cm())));
        }
        let e = tree::empty_roots();
        let mut spends = Vec::new();
        let mut root = [0u8; 48];
        for (d, note, pos) in &sc.notes {
            let (r, sib) = sparse_path(4, TREE_DEPTH as u32, &e, &note_node, &lv, *pos);
            root = r;
            let mut path = [[[0u8; 48]; 3]; TREE_DEPTH];
            for (l, s3) in sib.iter().enumerate() {
                path[l] = [s3[0], s3[1], s3[2]];
            }
            spends.push(Spend::Note { d: *d, note: note.clone(), pos: *pos, path: Box::new(path) });
        }
        let mut bp = sc.params(0, -(BASE_FEE as i64), 0);
        bp.anchor_root = root;
        let v = |j: usize| if j == which { u64::MAX } else { 0 };
        let b = sc.a.build(&mut sc.signer, &[spends[0].clone(), spends[1].clone()], &[Output::Change { n: 0, v: v(0) }, Output::Change { n: 1, v: v(1) }], &bp);
        assert_eq!((b.public.vb_in, b.public.fee), (BASE_FEE, BASE_FEE));
        push(&mut sv, &format!("boundary-max-value-and-positions-{}", which + 1), &b.public, &b.witness, Some("ok"));
        boundary.push(b);
    }
    {
        // v_1 + vb_in = 2^64 + fee and w_1 + w_2 + fee = fee: equal modulo 2^64 only.
        let (mut p, mut w) = (boundary[0].public.clone(), boundary[0].witness.clone());
        p.vb_in = p.fee + 1;
        w.outputs[0].v = 0;
        let o = &w.outputs[0];
        p.cm[0] = note::commitment(ASSET_YEC, 0, &o.auth, &o.nkc, &note::rho_out(&p.nf[0], 1), &o.rcm);
        push(&mut sv, "boundary-balance-wraps-mod-2^64", &p, &w, Some("C7"));
    }
    // SPEC-65: a dummy at spend 1 in mode 0 (base[5] is dummy + note).
    {
        let b5 = &base[5];
        let (p, mut w) = (b5.public.clone(), b5.witness.clone());
        w.spends[0].v = 1;
        push(&mut sv, "dummy-1-with-value", &p, &w, Some("C3.1"));
        let (p, mut w) = (b5.public.clone(), b5.witness.clone());
        w.spends[0].is_dummy = 0;
        push(&mut sv, "dummy-1-declared-real", &p, &w, Some("C4.1"));
    }
    // SPEC-65: mode 1 with a dummy spend, and every constraint of mode 1.
    let mode1 = |dummy_at: usize| {
        let mut sc = scenario(6);
        let (v0, v1) = (sc.notes[0].1.v, sc.notes[1].1.v);
        let bp = sc.params(0, 0, 1);
        let (spends, v) = if dummy_at == 1 { ([sc.spend(0), Spend::Dummy { c: 3 }], v0) } else { ([Spend::Dummy { c: 4 }, sc.spend(1)], v1) };
        sc.a.build(&mut sc.signer, &spends, &[Output::Change { n: 0, v: v - BASE_FEE }, Output::Change { n: 1, v: 0 }], &bp)
    };
    let (m1d2, m1d1) = (mode1(1), mode1(0));
    push(&mut sv, "recovery-valid-note-and-dummy", &m1d2.public, &m1d2.witness, Some("ok"));
    push(&mut sv, "recovery-valid-dummy-and-note", &m1d1.public, &m1d1.witness, Some("ok"));
    let mut bad1 = |name: String, base: &Built, expect: &str, f: &dyn Fn(&mut Public, &mut Witness)| {
        let (mut p, mut w) = (base.public.clone(), base.witness.clone());
        f(&mut p, &mut w);
        push(&mut sv, &name, &p, &w, Some(expect));
    };
    for i in 0..2usize {
        let k = i + 1;
        let (dummy_base, real) = if i == 0 { (&m1d1, 1usize) } else { (&m1d2, 0usize) };
        let _ = real;
        bad1(format!("recovery-spend-{k}-is-dummy-2"), b6, "C1", &|_, w| w.spends[i].is_dummy = 2);
        bad1(format!("recovery-spend-{k}-v-plus-2^64"), b6, "C2", &|_, w| w.spends[i].v += 1 << 64);
        bad1(format!("recovery-spend-{k}-real-note-declared-dummy"), b6, &format!("C3.{k}"), &|_, w| w.spends[i].is_dummy = 1);
        bad1(format!("recovery-dummy-{k}-with-value"), dummy_base, &format!("C3.{k}"), &|_, w| w.spends[i].v = 1);
        bad1(format!("recovery-dummy-{k}-declared-real"), dummy_base, &format!("C4.{k}"), &|_, w| w.spends[i].is_dummy = 0);
        bad1(format!("recovery-spend-{k}-nk_d"), b6, &format!("C4.{k}"), &|_, w| w.spends[i].nk_d[0] ^= 1);
        bad1(format!("recovery-spend-{k}-pos"), b6, &format!("C5.{k}"), &|_, w| w.spends[i].pos ^= 1);
        bad1(format!("recovery-output-{k}-rcm"), b6, &format!("C6.{k}"), &|_, w| w.outputs[i].rcm[0] ^= 1);
        // Registry values of a dummy spend in mode 1: C2 only.
        bad1(format!("recovery-dummy-{k}-unused-registry-is-free"), dummy_base, "ok", &|_, w| {
            let s = &mut w.spends[i];
            s.reg.pos = (1 << REG_DEPTH) - 1;
            s.reg.lo = [0xff; 32];
            s.reg.path[7] = [0x77; 48];
            s.rk = [0x11; 32];
        });
        bad1(format!("recovery-dummy-{k}-reg-pos-2^40"), dummy_base, "C2", &|_, w| w.spends[i].reg.pos = 1 << REG_DEPTH);
    }
    bad1("recovery-fee-plus-one".into(), b6, "C7", &|p, _| p.fee += 1);
    // SPEC-66: the registry positions 2^40 - 1 and 0 (a statement-level tree with
    // the full range at both ends; the statement does not read the tree's order).
    bad1("boundary-mode-1-registry-positions".into(), b6, "ok", &|p, w| {
        let leaf = registry::reg_leaf(&registry::REG_MIN, &registry::REG_MAX);
        let top = (1u64 << REG_DEPTH) - 1;
        let lv = [(0u64, leaf), (top, leaf)];
        let e = registry::reg_empty_roots();
        for (i, pos) in [(0usize, top), (1, 0)] {
            let (r, sib) = sparse_path(2, REG_DEPTH as u32, &e, &reg_node2, &lv, pos);
            p.reg_root = r;
            let s = &mut w.spends[i];
            s.reg.lo = registry::REG_MIN;
            s.reg.hi = registry::REG_MAX;
            s.reg.pos = pos;
            for (l, x) in sib.iter().enumerate() {
                s.reg.path[l] = x[0];
            }
        }
    });
    // ---- 0.3.3 additions (SPEC-112): mode 1 over an exit registry with entries,
    // appended, existing vectors unchanged. Every earlier valid mode-1 vector uses
    // the empty registry, whose one range leaf (00..00, ff..ff) is the same under
    // either byte order; here each real spend's tag lies strictly between two
    // entries that compare the other way round when read little-endian, and the
    // negatives are refused by the big-endian comparison of C11 or by RegRoot.
    registry_vectors(&mut sv);

    // SPEC-66 and SPEC-67: what a vector tests. `representation`: a value with no
    // encoding in at least one minimal witness representation (§14);
    // `precheck`: refused by the verifier's public-input prechecks (§11.1.1).
    let sib = |v: &[&str]| -> Value { json!(v) };
    for x in sv.iter_mut() {
        let name = x["name"].as_str().unwrap().to_string();
        let (layer, siblings): (&str, Value) = match name.as_str() {
            "auth-mode-2" | "same-note-spent-twice" | "same-note-spent-twice-recovery" => ("precheck", Value::Null),
            n if n.ends_with("-v-plus-2^64") => ("representation", sib(&["boundary-max-value-and-positions-1", "boundary-max-value-and-positions-2", "boundary-balance-wraps-mod-2^64"])),
            n if n.ends_with("-pos-2^40") && !n.contains("reg") => ("representation", sib(&["boundary-max-value-and-positions-1", "boundary-max-value-and-positions-2"])),
            n if n.contains("reg-pos-2^40") => ("representation", sib(&["boundary-mode-1-registry-positions"])),
            "spend-1-is-dummy-2" => ("representation", sib(&["spend-1-real-note-declared-dummy", "dummy-1-declared-real"])),
            "spend-2-is-dummy-2" => ("representation", sib(&["spend-2-real-note-declared-dummy", "dummy-declared-real"])),
            "recovery-spend-1-is-dummy-2" => ("representation", sib(&["recovery-spend-1-real-note-declared-dummy", "recovery-dummy-1-declared-real"])),
            "recovery-spend-2-is-dummy-2" => ("representation", sib(&["recovery-spend-2-real-note-declared-dummy", "recovery-dummy-2-declared-real"])),
            "sig-s2-out-of-range" | "sig-s2-minus-2048" => ("representation", sib(&["sig-s2-2047", "sig-s2-minus-2047"])),
            _ => continue,
        };
        x["layer"] = json!(layer);
        if !siblings.is_null() {
            x["encodable_siblings"] = siblings;
        }
    }
    let names: std::collections::BTreeSet<String> = sv.iter().map(|x| x["name"].as_str().unwrap().to_string()).collect();
    for x in &sv {
        for s in x["encodable_siblings"].as_array().into_iter().flatten() {
            assert!(names.contains(s.as_str().unwrap()), "sibling {s}");
        }
    }
    let prechecks = v_prechecks(&sv);

    (
        file("transfer encoding and transfer hash; decoding rejections", "7", tv),
        file_at("0.4", "wallet statement: valid instances and single-field violations", "11", sv),
        prechecks,
    )
}

/// `a < b` as 256-bit little-endian integers: the order C11 does NOT use. Only
/// for the assertions that the 0.3.3 registry vectors separate the two orders.
fn lt_le(a: &B32, b: &B32) -> bool {
    let (mut x, mut y) = (*a, *b);
    x.reverse();
    y.reverse();
    x < y
}

/// §13.1.4, C11 (SPEC-112): mode-1 statement vectors over an exit registry
/// with entries. Scenario 6 (two real spends of two addresses, tags `t_1`,
/// `t_2`); the registry holds four unrelated entries and, around each `t_i`,
///
/// ```text
/// lo_i = t_i with byte 0 lowered by 1 and byte 31 set to ff   (BE: lo_i < t_i; LE: lo_i > t_i)
/// hi_i = t_i with byte 0 raised by 1 and byte 31 set to 00    (BE: hi_i > t_i; LE: hi_i < t_i)
/// ```
///
/// so the valid vector passes only a big-endian comparison. Negatives, per
/// spend `k`: the tag equal to an entry (as `hi`, then as `lo`, the leaf in the
/// tree); the first and the last range leaf of the registry (the tag beyond
/// either end of the leaf); a wrong neighbour pair (`lo` one entry further
/// down: the range holds, the leaf is not in the tree); and a leaf of the tree
/// around the tag in little-endian order only.
fn registry_vectors(sv: &mut Vec<Value>) {
    let mut sc = scenario(6);
    let tags: Vec<B32> = (0..2)
        .map(|i| {
            let a = sc.a.address_keys(sc.notes[i].0);
            registry::exit_tag(&a.nkc_d, &a.rk_d)
        })
        .collect();
    for t in &tags {
        assert!(t[0] > 1 && t[0] < 0xfd && t[31] > 0 && t[31] < 0xff, "tag bytes leave room for the neighbours");
    }
    let neighbours = |t: &B32| {
        let (mut lo, mut hi) = (*t, *t);
        lo[0] -= 1;
        lo[31] = 0xff;
        hi[0] += 1;
        hi[31] = 0x00;
        assert!(lo < *t && *t < hi && lt_le(t, &lo) && lt_le(&hi, t));
        (lo, hi)
    };
    let mut base = Registry::default();
    // Two unrelated entries below every tag and two above (byte 0 fixed since
    // 0.4, so that the registry brackets the tags whatever their values).
    for k in 0..4 {
        let mut x = b32("reg-multi", k);
        x[0] = [0x00, 0x01, 0xfe, 0xff][k as usize];
        x[31] |= 0x01;
        x[31] &= 0xfe | (k as u8 & 1);
        base.insert(x);
    }
    let mut reg = base.clone();
    for t in &tags {
        let (lo, hi) = neighbours(t);
        reg.insert(lo);
        reg.insert(hi);
    }
    let (v0, v1) = (sc.notes[0].1.v, sc.notes[1].1.v);
    let mut build = |r: &Registry| {
        let mut bp = sc.params(0, 0, 1);
        bp.registry = r.clone();
        let spends = [sc.spend(0), sc.spend(1)];
        sc.a.build(&mut sc.signer, &spends, &[Output::Change { n: 0, v: v0 + v1 - BASE_FEE }, Output::Change { n: 1, v: 0 }], &bp)
    };
    let push = |sv: &mut Vec<Value>, name: String, p: &Public, w: &Witness, expect: &str| {
        let got = match check_statement(p, w) {
            Ok(()) => "ok".to_string(),
            Err(e) => e.code(),
        };
        assert_eq!(got, expect, "{name}");
        sv.push(json!({"name": name, "expect": got, "public": public_json(p), "witness": witness_json(w)}));
    };
    // The leaf of `r` that contains `probe` (strictly), with its position and path.
    let leaf = |r: &Registry, probe: &B32, lo: &B32, hi: &B32| {
        let nm = r.non_member(probe).expect("probe is not an entry");
        assert_eq!((&nm.lo, &nm.hi), (lo, hi), "the leaf around the probe");
        nm
    };
    let entries: Vec<B32> = reg.leaves().iter().skip(1).map(|(a, _)| *a).collect();
    assert_eq!(entries.len(), 8, "eight entries");

    let valid = build(&reg);
    for (i, t) in tags.iter().enumerate() {
        let (lo, hi) = neighbours(t);
        assert_eq!((valid.witness.spends[i].reg.lo, valid.witness.spends[i].reg.hi), (lo, hi), "neighbours adjacent");
        assert!(valid.witness.spends[i].reg.pos > 0 && valid.witness.spends[i].reg.pos < 8, "an inner leaf");
    }
    assert_ne!(valid.witness.spends[0].reg.pos, valid.witness.spends[1].reg.pos);
    push(sv, "recovery-registry-tags-between-entries".into(), &valid.public, &valid.witness, "ok");

    for (i, t) in tags.iter().enumerate() {
        let k = i + 1;
        let code = format!("C11.{k}");
        let (lo, hi) = neighbours(t);
        let (mut below, mut above) = (*t, *t);
        below[31] -= 1;
        above[31] += 1;
        // The tag is an entry: the leaves (lo, t) and (t, hi) are in the tree.
        let mut with_t = reg.clone();
        with_t.insert(*t);
        let b = build(&with_t);
        let mut w = b.witness.clone();
        w.spends[i].reg = leaf(&with_t, &below, &lo, t);
        push(sv, format!("recovery-registry-tag-equals-entry-as-hi-{k}"), &b.public, &w, &code);
        let mut w = b.witness.clone();
        w.spends[i].reg = leaf(&with_t, &above, t, &hi);
        push(sv, format!("recovery-registry-tag-equals-entry-as-lo-{k}"), &b.public, &w, &code);
        // Outside the ends: the registry's first leaf (00..00, e_0) lies wholly
        // below the tag, its last leaf (e_7, ff..ff) wholly above it.
        let (first, last) = (entries[0], entries[7]);
        assert!(first < lo && hi < last, "the tag is inside the registry's range");
        let mut w = valid.witness.clone();
        let mut bottom = [0x00; 32];
        bottom[31] = 0x01;
        w.spends[i].reg = leaf(&reg, &bottom, &registry::REG_MIN, &first);
        push(sv, format!("recovery-registry-first-leaf-below-tag-{k}"), &valid.public, &w, &code);
        let mut w = valid.witness.clone();
        let mut top = [0xff; 32];
        top[31] = 0xfe;
        w.spends[i].reg = leaf(&reg, &top, &last, &registry::REG_MAX);
        push(sv, format!("recovery-registry-last-leaf-above-tag-{k}"), &valid.public, &w, &code);
        // Wrong neighbour pair: lo replaced by the entry below it. lo' < t < hi
        // holds; (lo', hi) is no leaf of the tree, at the true leaf's path.
        let at = entries.iter().position(|e| *e == lo).unwrap();
        let lower = if at == 0 { registry::REG_MIN } else { entries[at - 1] };
        let mut w = valid.witness.clone();
        w.spends[i].reg.lo = lower;
        assert!(lower < *t && *t < hi);
        push(sv, format!("recovery-registry-wrong-neighbour-pair-{k}"), &valid.public, &w, &code);
        // Byte order: a leaf (a, b) of the tree with a < t < b read
        // little-endian and t < a < b read big-endian.
        let (mut a, mut bb) = (*t, *t);
        a[0] += 1;
        a[31] = 0x00;
        bb[0] += 2;
        bb[31] = 0xff;
        assert!(lt_le(&a, t) && lt_le(t, &bb) && *t < a && a < bb);
        let mut swapped = base.clone();
        let (olo, ohi) = neighbours(&tags[1 - i]);
        swapped.insert(olo);
        swapped.insert(ohi);
        swapped.insert(a);
        swapped.insert(bb);
        let b = build(&swapped);
        let mut w = b.witness.clone();
        let mut probe = a;
        probe[31] = 0x01;
        w.spends[i].reg = leaf(&swapped, &probe, &a, &bb);
        push(sv, format!("recovery-registry-bounds-hold-little-endian-only-{k}"), &b.public, &w, &code);
    }
}

/// §11.1.1: the public-input prechecks every verifier of a leaf proof makes,
/// a bundle circuit included. Each entry names a statement vector, carries its
/// public inputs and the consensus `auth_mode`, whether the leaf constraints
/// C1 to C11 hold for that vector's witness, and the precheck verdict.
fn v_prechecks(sv: &[Value]) -> Value {
    let by_name = |n: &str| sv.iter().find(|x| x["name"] == n).unwrap_or_else(|| panic!("{n}"));
    let mut out = Vec::new();
    let mut entry2 = |name: &str, sname: &str, modes: [Option<u8>; 2], scheme: u8, expect: &str| {
        let x = by_name(sname);
        let (p, w) = (public_from_json(&x["public"]), witness_from_json(&x["witness"]));
        let leaf = statement::check_c1_to_c11(&p, &w).is_ok();
        let got = match statement::precheck_scheme(&p, modes, scheme) {
            Ok(()) => "accept".to_string(),
            Err(e) => e.to_string(),
        };
        assert_eq!(got, expect, "{name}");
        if scheme == 1 && modes[1].is_none() {
            assert_eq!(statement::precheck(&p, modes[0].unwrap()).map_err(|e| e.to_string()).err().unwrap_or("accept".into()), got);
        }
        out.push(json!({"name": name, "statement_vector": sname, "consensus_auth_mode": modes[0], "scheme": scheme, "consensus_auth_modes": modes,
            "public": x["public"].clone(), "leaf_constraints_hold": leaf, "expect": got}));
    };
    let mut entry = |name: &str, sname: &str, consensus: u8, expect: &str| entry2(name, sname, [Some(consensus), None], 1, expect);
    for n in 0..N {
        entry(&format!("valid-shape-{n}"), &format!("valid-shape-{n}"), if n == 6 { 1 } else { 0 }, "accept");
    }
    entry("same-note-spent-twice", "same-note-spent-twice", 0, "C0");
    entry("same-note-spent-twice-recovery", "same-note-spent-twice-recovery", 1, "C0");
    entry("mode-0-proof-where-consensus-is-mode-1", "valid-shape-1", 1, "P8");
    entry("mode-1-proof-where-consensus-is-mode-0", "valid-shape-6", 0, "P8");
    entry("auth-mode-2", "auth-mode-2", 0, "P8");
    drop(entry);
    // S1 (SPEC-150): one consensus mode per scheme once scheme 0x02 is enabled
    // (`[auth_mode[1], auth_mode[2]]`); P8 = auth_mode[scheme] + 2(scheme - 1).
    // A scheme-1 proof is never accepted as a scheme-2 one and the reverse.
    entry2("scheme-2-not-enabled", "auth-mode-2", [Some(0), None], 2, "P8");
    entry2("both-schemes-live-scheme-1-mode-0", "valid-shape-1", [Some(0), Some(0)], 1, "accept");
    entry2("scheme-1-proof-replayed-as-scheme-2", "valid-shape-1", [Some(0), Some(0)], 2, "P8");
    entry2("scheme-1-mode-1-proof-replayed-as-scheme-2", "valid-shape-6", [Some(1), Some(1)], 2, "P8");
    entry2("scheme-2-mode-byte-replayed-as-scheme-1", "auth-mode-2", [Some(0), Some(0)], 1, "P8");
    entry2("scheme-2-mode-0-byte-under-scheme-2", "auth-mode-2", [Some(0), Some(0)], 2, "accept");
    entry2("after-d2-scheme-1-mode-1-stays-live", "valid-shape-6", [Some(1), Some(0)], 1, "accept");
    entry2("after-d2-scheme-1-mode-0-refused", "valid-shape-1", [Some(1), Some(0)], 1, "P8");
    file("public-input prechecks of every leaf-proof verifier, bundle circuits included", "11.1.1", out)
}

fn v_tags() -> Value {
    let mut out = Vec::new();
    for n in 0..N {
        let (ovk, k, rsk, cm, nf1) = (b32("g-ovk", n), b32("g-k", n), b32("g-rsk", n), b48("g-cm", n), b32("g-nf", n));
        let (epoch, c, v) = (n * 11, n * n, u64v("g-v", n));
        let info = if n % 2 == 0 { transfer::OREC_NOT_OWN } else { n };
        let j = (n % 2) as u8 + 1;
        let (fi, fa) = transfer::incoming_fill(&rsk, &nf1, j);
        out.push(json!({
            "ovk_view": hx(&ovk), "epoch": epoch, "c": c, "otag": hx(&transfer::otag(&ovk, epoch, c)),
            "cm": hx(&cm), "v": v.to_string(), "info": info,
            "orec": hx(&transfer::orec_xor(&ovk, &cm, &transfer::orec_plain(v, info))),
            "k": hx(&k), "nf_1": hx(&nf1), "j": j, "asset": ASSET_YEC, "n_j": hx(&transfer::nonce(&nf1, j)), "itag": hx(&transfer::itag(&k, ASSET_YEC, &nf1, j)),
            "iamt": hx(&transfer::iamt_xor(&k, ASSET_YEC, &nf1, j, &v.to_le_bytes())),
            "rsk": hx(&rsk), "fill_itag": hx(&fi), "fill_iamt": hx(&fa),
        }));
    }
    file_at("0.4.5", "outgoing tags and records, incoming tags (per payment since 0.4.4, keyed on n_j since 0.4.5) and amount fields, filler", "7.5, 7.6", out)
}

fn v_anchor() -> Value {
    let mut out = Vec::new();
    for h in [1u32, 16, 17, 96, 97, 112, 113, 1000, 4096, 4097, 65_536, 3_100_949] {
        let valid: Vec<u32> = (0..=h).filter(|&a| transfer::anchor_valid(a, h)).collect();
        let slots: Vec<Value> = valid.iter().map(|&a| json!({"anchor_height": a, "slot": transfer::anchor_slot(a), "expiry_height": transfer::expiry_height(a)})).collect();
        for &a in &valid {
            assert_eq!(transfer::resolve_anchor(transfer::anchor_slot(a), h), Some(a));
        }
        let bad_slot = transfer::anchor_slot(h / 16 * 16 + 16);
        out.push(json!({"block_height": h, "valid_anchors": slots, "unresolvable_slot": bad_slot,
            "resolve_unresolvable": transfer::resolve_anchor(bad_slot, h), "wallet_anchor_for_tip": transfer::wallet_anchor(h),
            "otag_epoch_of_wallet_anchor": transfer::otag_epoch(transfer::wallet_anchor(h))}));
    }
    // Since 0.4.1: the forging miner's window (A-1, SPEC-160) and the wallet's
    // dropped rule (A-2, SPEC-159), with the models' traces.
    for (w, d) in [(ANCHOR_WINDOW, 0u32), (ANCHOR_WINDOW, 1), (ANCHOR_WINDOW, REORG_DEPTH_MAX), (ANCHOR_WINDOW, REORG_DEPTH_MAX + 50), (3, 0), (3, 2)] {
        out.push(json!({"kind": "forgery-window", "anchor_window": w, "reorg_depth": d, "reorg_depth_max": REORG_DEPTH_MAX,
            "honest_blocks": transfer::forgery_window_honest_blocks(w, d)}));
    }
    // `yugen-models` `Withhold` (Wa 3, R 2): the attacker publishes h_a; honest blocks at
    // h_a + 1 to h_a + 4 (the window closes for everyone at h_a + 3); the attacker, forked
    // after h_a + 2, mines the forgery at h_a + 3 and two more blocks and releases them,
    // replacing two public blocks.
    out.push(json!({"kind": "forgery-window-trace", "name": "models-withhold-wa3-r2", "anchor": 0, "anchor_window": 3, "reorg_depth": 2,
        "honest_blocks_before_release": [1, 2, 3, 4], "fork_after": 2, "attacker_blocks": [3, 4, 5], "forgery_at": 3,
        "honest_blocks_of_time": 4, "honest_blocks_of_time_without_reorganisation": 2}));
    // The models' `Anchor` trace (A-2): a transfer anchored at height 160 on block `a`;
    // blocks 176 and 160 disconnected, 160 reconnected as `b`; a node without the mempool
    // rule still holds the transfer. The 0.4.1 wallet rule drops it; a wallet that read
    // "dropped" from that node's mempool would wait for good.
    let (ha, a, b) = (ACTIVATION_HEIGHT + 160, [0xaau8; 32], [0xbbu8; 32]);
    for (name, on_chain, at_anchor, tip, mempool_holds) in [("anchor-block-replaced-mempool-keeps-it", false, Some(b), ha + 1, true),
        ("anchor-block-kept", false, Some(a), ha + 3, true), ("expired", false, Some(a), ha + ANCHOR_WINDOW, false),
        ("on-chain", true, Some(a), ha + 3, false), ("chain-shorter-than-anchor", false, None, ha - 1, true),
        // Since 0.4.2 (A-3, SPEC-165): valid for the next block and in no mempool, so resubmitted.
        // The models' trace: evicted as expired when a block passed its window, then that block
        // disconnected (tip ha + ANCHOR_WINDOW - 1); and evicted by a disconnect whose block came back.
        ("valid-again-after-expiry-eviction", false, Some(a), ha + ANCHOR_WINDOW - 1, false),
        ("valid-after-disconnect-eviction-same-block-back", false, Some(a), ha + 3, false)] {
        // Since 0.4.2 (V-3) the `on-chain` vector carries the committed hash at the anchor height:
        // a transfer is on a chain only with its anchor block (§8.4); 0.4.1 gave it another hash.
        let dropped = crate::wallet::transfer_dropped(on_chain, at_anchor.as_ref(), &a, ha, tip);
        let resubmit = crate::wallet::transfer_resubmit(on_chain, at_anchor.as_ref(), &a, ha, tip, mempool_holds);
        out.push(json!({"kind": "wallet-dropped", "name": name, "anchor_height": ha, "committed_block_hash": hx(&a),
            "chain_block_hash_at_anchor": at_anchor.map(|x| hx(&x)), "tip": tip, "on_chain": on_chain, "mempool_holds_it": mempool_holds,
            "dropped": dropped, "dropped_by_mempool_reading": !on_chain && !mempool_holds, "resubmit": resubmit}));
    }
    // Since 0.4.2 (SPEC-165): the payment is made again only when every transfer made for it
    // is dropped. T1 on block `a` at ha, T2 on block `b` at ha + 16 (made after T1 was dropped
    // by a reorganisation that replaced block ha); the reorganisation reversed: T1 valid again.
    let ha2 = ha + 16;
    let (c, d) = ([0xccu8; 32], [0xddu8; 32]);
    for (name, t1_chain, t2_chain, tip) in [("earlier-version-valid-again", Some(a), Some(d), ha + 20),
        ("every-version-dropped", Some(b), Some(d), ha + 20), ("later-version-waiting", Some(b), Some(c), ha + 20),
        ("every-version-expired", Some(a), Some(c), ha2 + ANCHOR_WINDOW)] {
        let made = [crate::wallet::Made { on_chain: false, chain_hash_at_anchor: t1_chain.as_ref(), committed_block_hash: &a, anchor_height: ha },
            crate::wallet::Made { on_chain: false, chain_hash_at_anchor: t2_chain.as_ref(), committed_block_hash: &c, anchor_height: ha2 }];
        let each: Vec<bool> = made.iter().map(|t| crate::wallet::transfer_dropped(t.on_chain, t.chain_hash_at_anchor, t.committed_block_hash, t.anchor_height, tip)).collect();
        out.push(json!({"kind": "wallet-remake", "name": name, "tip": tip,
            "made": made.iter().map(|t| json!({"anchor_height": t.anchor_height, "committed_block_hash": hx(t.committed_block_hash),
                "chain_block_hash_at_anchor": t.chain_hash_at_anchor.map(|x| hx(x)), "on_chain": t.on_chain})).collect::<Vec<_>>(),
            "dropped": each, "remake": crate::wallet::payment_remake(&made, tip), "remake_if_any_dropped": each.iter().any(|&x| x)}));
    }
    // Since 0.4.3 (SPEC-173, finding A-4): a payment carried by two transfers (`nf_1` X and Y);
    // the wallet makes again each transfer whose every version is dropped, transfer by transfer.
    let (nx, ny) = ([0x11u8; 32], [0x22u8; 32]);
    for (name, x_chain, y1_chain, y2_chain, tip) in [
        ("one-transfer-on-chain-the-other-dropped", true, Some(b), None, ha + 20),
        ("one-transfer-on-chain-the-other-waiting", true, Some(a), None, ha + 20),
        ("second-transfer-two-versions-one-valid-again", false, Some(a), Some(d), ha + 20),
        ("second-transfer-every-version-dropped", false, Some(b), Some(d), ha + 20)] {
        let x = crate::wallet::Made { on_chain: x_chain, chain_hash_at_anchor: Some(&a), committed_block_hash: &a, anchor_height: ha };
        let y1 = crate::wallet::Made { on_chain: false, chain_hash_at_anchor: y1_chain.as_ref(), committed_block_hash: &a, anchor_height: ha };
        let mut made = vec![(nx, x), (ny, y1)];
        if let Some(h2) = y2_chain.as_ref() {
            made.push((ny, crate::wallet::Made { on_chain: false, chain_hash_at_anchor: Some(h2), committed_block_hash: &c, anchor_height: ha2 }));
        }
        let remake = crate::wallet::transfers_to_remake(&made, tip);
        out.push(json!({"kind": "wallet-remake-transfers", "name": name, "tip": tip,
            "made": made.iter().map(|(nf, t)| json!({"nf_1": hx(nf), "anchor_height": t.anchor_height, "committed_block_hash": hx(t.committed_block_hash),
                "chain_block_hash_at_anchor": t.chain_hash_at_anchor.map(|x| hx(x)), "on_chain": t.on_chain})).collect::<Vec<_>>(),
            "remake": remake.iter().map(|x| hx(x)).collect::<Vec<_>>(),
            "remake_payment_reading": crate::wallet::payment_remake(&made.iter().map(|(_, t)| *t).collect::<Vec<_>>(), tip)}));
    }
    file_at("0.4.3", "anchor grid, slots, derived expiry, wallet anchor rule; the forging miner's window and the wallet's dropped rule (0.4.1); the wallet's resubmission and re-make rules (0.4.2), judged transfer by transfer (0.4.3)", "8", out)
}

fn v_request() -> Value {
    let mut out = Vec::new();
    for n in 0..N {
        let (w, _) = test_wallet("req-wallet", n, (n % 3) as u8);
        let (day, c) = (2000 + n * 3, n as u16 * 5);
        let mut req = w.request(day, c);
        req.single_payer = n % 4 != 3;
        let (nf1, v, j) = (b32("req-nf", n), u64v("req-v", n), (n % 2) as u8 + 1);
        let (note, itag, iamt) = req.pay(&nf1, j, v);
        let s = req.to_string();
        assert_eq!(request::PaymentRequest::parse(&s).unwrap(), req);
        // SPEC-62: the issue day follows the wallet anchor. A tip in the first
        // blocks of a day: the tip's own day would be refused by a payer at the same tip.
        let tip = (day + 1) * DAY_BLOCKS + n % 19;
        let mut at_tip = req.clone();
        at_tip.day = request::issue_day(tip);
        let mut tip_day = req.clone();
        tip_day.day = tip / DAY_BLOCKS;
        let pay_anchor = transfer::wallet_anchor(tip);
        assert!(at_tip.payable(pay_anchor));
        assert_eq!(tip_day.payable(pay_anchor), n % 19 >= ANCHOR_MIN_DEPTH);
        // SPEC-62: two conflicting transfers with the same nf_1 paying the request
        // different amounts at the same j reuse the pad: iamt XOR iamt' = v XOR v'.
        let v2 = v ^ u64v("req-v2", n) % 1_000_000;
        let (_, _, iamt2) = req.pay(&nf1, j, v2);
        // SPEC-176 (L-1): a second payment (another nf_1) carries an unrelated tag.
        let nf1b = b32("req-nf-second", n);
        let (note_b, itag_b, iamt_b) = req.pay(&nf1b, j, v2);
        assert_ne!(itag, itag_b);
        out.push(json!({
            "ivk_req": hx(&w.keys.ivk_req), "day": day, "c": c, "d": hx(&AddrId::req(day, c).to_bytes()), "k": hx(&req.k), "network": req.network,
            "asset": req.asset, "single_payer": req.single_payer, "first_payable_anchor_height": day * DAY_BLOCKS,
            "last_payable_anchor_height": (day + REQ_LIFETIME_DAYS) * DAY_BLOCKS - 16,
            "auth_d": hx(&req.auth), "nkc_d": hx(&req.nkc), "bytes": hx(&req.to_bytes()), "string": s,
            "payment": {"nf_1": hx(&nf1), "j": j, "v": v.to_string(), "rho": hx(&note.rho), "rcm": hx(&note.rcm),
                "cm": hx(&note.cm()), "n_j": hx(&transfer::nonce(&nf1, j)), "itag": hx(&itag), "iamt": hx(&iamt)},
            "issue": {"tip": tip, "day": at_tip.day, "payer_anchor": pay_anchor, "payable": at_tip.payable(pay_anchor),
                "tip_day": tip_day.day, "tip_day_payable": tip_day.payable(pay_anchor)},
            "conflicting_payment": {"v": v2.to_string(), "iamt": hx(&iamt2), "v_xor": (v ^ v2).to_string()},
            "second_payment": {"nf_1": hx(&nf1b), "j": j, "n_j": hx(&transfer::nonce(&nf1b, j)), "v": v2.to_string(), "cm": hx(&note_b.cm()), "itag": hx(&itag_b), "iamt": hx(&iamt_b)},
        }));
    }
    file_at("0.4.5", "payment request: key, encoding, payment derivation; per-payment tags (0.4.4) keyed on n_j (0.4.5)", "9", out)
}

fn v_package() -> Value {
    let mut out = Vec::new();
    for n in 0..N {
        let (rsk, d, z, cm) = (b32("p-rsk", n), b32("p-d", n), b32("p-z", n), b48("p-cm", n));
        let (dk, ek) = keys::kem_keypair(&d, &z);
        let j = (n % 2) as u8 + 1;
        let network = (n % 3) as u8;
        let plain = Plain { v: u64v("p-v", n), rho: b48("p-rho", n), rseed: b32("p-rseed", n), memo: if n % 2 == 1 { bytes("p-memo", n, MEMO_LEN) } else { vec![] } };
        let ad = package::associated_data(&cm, j, BRANCH_ID, network);
        let pt = plain.encode();
        let coins = package::kem_coins(&rsk, &ad, &pt);
        let pkg = package::seal(&rsk, &ek, &cm, j, BRANCH_ID, network, &plain).unwrap();
        assert_eq!(package::open(&dk, &cm, j, BRANCH_ID, network, &pkg).unwrap(), plain);
        out.push(json!({
            "rsk": hx(&rsk), "kem_d": hx(&d), "kem_z": hx(&z), "ek": hx(&ek), "dk": hx(&dk),
            "cm": hx(&cm), "j": j, "branch_id": BRANCH_ID, "network": network,
            "v": plain.v.to_string(), "rho": hx(&plain.rho), "rseed": hx(&plain.rseed), "memo": hx(&plain.memo),
            "plaintext": hx(&pt), "associated_data": hx(&ad), "coins": hx(&coins),
            "package": hx(&pkg), "package_hash": hx(&hash::hvar(Dom::PkgHash, &pkg)),
        }));
    }
    // The hybrid transport key (§17.7, SPEC-151): ML-KEM-1024 against the
    // recipient's key with explicit coins, X25519 values as given bytes (the
    // combiner is what this vector fixes), and the all-zero X25519 secret refused.
    for n in 0..3u32 {
        let (_, ek) = keys::kem_keypair(&b32("t-d", n), &b32("t-z", n));
        let coins = b32("t-coins", n);
        let (ct_m, ss_m) = package::kem_encaps(&ek, &coins).unwrap();
        let (ss_x, ct_x, pk_x) = (b32("t-ss-x", n), b32("t-ct-x", n), b32("t-pk-x", n));
        let key = package::transport_key(&ss_m, &ss_x, &ct_m, &ct_x, &pk_x).unwrap();
        let mut body = ss_m.to_vec();
        for x in [&ss_x[..], &ct_m, &ct_x, &pk_x] {
            body.extend_from_slice(x);
        }
        out.push(json!({"kind": "transport-key", "ek": hx(&ek), "coins": hx(&coins), "ss_m": hx(&ss_m), "ct_m": hx(&ct_m),
            "ss_x": hx(&ss_x), "ct_x": hx(&ct_x), "pk_x": hx(&pk_x), "body": hx(&body), "key": hx(&key)}));
    }
    {
        let (_, ek) = keys::kem_keypair(&b32("t-d", 0), &b32("t-z", 0));
        let (ct_m, ss_m) = package::kem_encaps(&ek, &b32("t-coins", 0)).unwrap();
        assert!(package::transport_key(&ss_m, &[0u8; 32], &ct_m, &b32("t-ct-x", 0), &b32("t-pk-x", 0)).is_none());
        out.push(json!({"kind": "transport-key-reject", "name": "x25519-all-zero-secret", "ss_m": hx(&ss_m), "ss_x": hx(&[0u8; 32]),
            "ct_m": hx(&ct_m), "ct_x": hx(&b32("t-ct-x", 0)), "pk_x": hx(&b32("t-pk-x", 0))}));
    }
    // Encapsulation-key check rejections.
    let (_, ek) = keys::kem_keypair(&b32("p-d", 0), &b32("p-z", 0));
    let mut bad1 = ek.clone();
    bad1[0] = 0xff;
    bad1[1] |= 0x0f; // first coefficient = 4095
    let mut bad2 = ek.clone();
    bad2[1534] = 0xff;
    bad2[1535] = 0xff; // last coefficient (the 1,024th) = 4095
    for (name, e) in [("first-coefficient-4095", bad1), ("last-coefficient-4095", bad2), ("short", ek[..1567].to_vec())] {
        assert!(!package::ek_check(&e));
        out.push(json!({"kind": "ek-reject", "name": name, "ek": hx(&e)}));
    }
    file("note package: coins, ML-KEM-768 ciphertext, AEAD; key-check rejections", "10", out)
}

fn v_address() -> Value {
    let mut out = Vec::new();
    for n in 0..N {
        let (w, _) = test_wallet("addr-wallet", n, (n % 3) as u8);
        let hosts: Vec<Vec<u8>> = (0..n % 4).map(|i| format!("mailbox-{i}.host-{n}.example").into_bytes()).collect();
        let a: FullAddress = w.full_address(n, (n % 2) as u8, hosts);
        assert!(a.valid());
        let sa = a.short();
        let tok = w.address_keys(AddrId::stat(n)).del_token;
        let dh = address::del_hash(&tok);
        let (loc, blob) = address::record_seal(&a, &dh);
        assert!(address::host_accepts(None, &blob, None) && address::host_accepts(Some(&blob), &blob, None));
        assert_eq!(address::record_open(a.network, a.flags, &sa, &blob).unwrap(), a);
        let s = a.short_string();
        assert_eq!(address::parse_short(&s).unwrap(), (a.network, a.flags, sa));
        let epoch = n * 13;
        out.push(json!({
            "network": a.network, "flags": a.flags, "ek_d": hx(&a.ek), "auth_d": hx(&a.auth), "nkc_d": hx(&a.nkc),
            "hosts": a.hosts.iter().map(|x| String::from_utf8(x.clone()).unwrap()).collect::<Vec<_>>(),
            "full_address": hx(&a.to_bytes()), "ek_hash": hx(&a.ek_hash()), "short_address": hx(&sa), "string": s,
            "locator": hx(&loc), "record_key": hx(&address::record_key(&sa)), "del_token": hx(&tok), "del_hash": hx(&dh), "record": hx(&blob),
            "bucket_epoch": epoch, "bucket": address::bucket(&a.ek, epoch),
        }));
    }
    file("full address, short address, locator, record key, record, bucket", "12", out)
}

fn v_exit() -> Value {
    let mut out = Vec::new();
    for n in 0..N {
        let sc = scenario(100 + n);
        let (d, note, pos) = &sc.notes[(n % 2) as usize];
        let payout = sample_vout(n, 0)[10..].to_vec();
        let r = sc.a.exit_reveal(*d, note, *pos, &sc.tree.path(*pos), sc.anchor_height, &payout);
        let enc = r.encode();
        assert_eq!(exit::Reveal::decode(&enc).unwrap(), r);
        assert_eq!(r.cm(), note.cm());
        out.push(json!({
            "asset": r.asset, "v": r.v.to_string(), "sig_d": hx(&r.sigd), "nkc_d": hx(&r.nkc()), "exit_tag": hx(&r.tag()), "rk_d": hx(&r.rk), "nk_d": hx(&r.nk_d),
            "rho": hx(&r.rho), "rcm": hx(&r.rcm), "pos": r.pos.to_string(), "anchor_height": r.anchor_height,
            "anchor_root": hx(&sc.tree.root()), "path": path_hex(&r.path), "payout_script": hx(&payout),
            "cm": hx(&r.cm()), "nf": hx(&r.nf()), "payout_hash": hx(&hash::hvar(Dom::Payout, &payout)),
            "xc": hx(&r.xc()), "commit_message": hx(&exit::commit_encode(&r.xc(), &r.tag())),
            "refresh_message": hx(&exit::refresh_encode(&r.xc())), "reveal_message": hx(&enc),
        }));
    }
    file("hash-only exit: commitment, exit tag, commit, refresh and reveal messages", "13.1", out)
}

/// Node-rule scenarios for §13.1 (X1..X8 with SPEC-55 to SPEC-58): sequences of
/// commits, refreshes, reveals and end-of-block releases with the outcome of each.
/// The expected outcomes are asserted here, so a change of rule fails generation.
fn v_exit_rules() -> Value {
    struct Run {
        st: exit::ExitState,
        steps: Vec<Value>,
        reveals: Vec<exit::Reveal>,
        root: B48,
        ah: u32,
    }
    impl Run {
        fn commit(&mut self, xc: B32, tag: B32, h: u32, i: u32) {
            self.st.commit(xc, tag, (h, i));
            self.steps.push(json!({"op": "commit", "xc": hx(&xc), "tag": hx(&tag), "height": h, "index": i}));
        }
        fn refresh(&mut self, xc: B32, h: u32, expect: &str) {
            let got = match self.st.refresh(&xc, h) { Ok(()) => "ok".to_string(), Err(e) => format!("{e:?}") };
            assert_eq!(got, expect, "refresh at {h}");
            self.steps.push(json!({"op": "refresh", "xc": hx(&xc), "height": h, "expect": got}));
        }
        fn reveal(&mut self, which: usize, h: u32, expect: &str) {
            let (root, ah) = (self.root, self.ah);
            let got = match self.st.reveal(&self.reveals[which], h, &move |x| (x == ah).then_some(root)) {
                Ok(o) => format!("{o:?}"),
                Err(e) => format!("{e:?}"),
            };
            assert_eq!(got, expect, "reveal {which} at {h}");
            self.steps.push(json!({"op": "reveal", "reveal": which, "height": h, "expect": got}));
        }
        fn registry(&mut self, tag: B32, expect: bool) {
            assert_eq!(self.st.registry.contains(&tag), expect);
            self.steps.push(json!({"op": "registry", "tag": hx(&tag), "expect": expect}));
        }
        fn window_cap(&mut self, k: Option<u64>) {
            self.st.window_cap = k;
            self.steps.push(json!({"op": "window-cap", "k": k.map(|x| x.to_string())}));
        }
        fn prune(&mut self, h: u32) {
            self.st.prune(h);
            self.steps.push(json!({"op": "expire", "height": h}));
        }
        fn release(&mut self, h: u32, expect: &[B32]) {
            let got = self.st.release(h);
            let mut want = expect.to_vec();
            want.sort();
            assert_eq!(got, want, "release at {h}");
            self.steps.push(json!({"op": "release", "height": h, "expect": got.iter().map(|x| hx(x)).collect::<Vec<_>>()}));
        }
    }
    let names = [
        "twin-with-wrong-tag-mined-first",
        "twin-only-cannot-be-revealed",
        "other-tag-earlier-commit-does-not-hold",
        "same-tag-earlier-commit-holds-then-supersedes",
        "refresh-only-in-lead-window",
        "reveal-minimum-112-in-both-eras",
        "expired-commit-keeps-tag-recommit-and-exit",
        "public-tag-commit-after-the-registry-entry-does-not-hold",
        "reveal-above-the-window-cap-in-normal-mode",
        "no-window-cap-in-frozen-mode",
        "registry-position-lowered-by-an-earlier-commit-of-the-same-payout",
    ];
    let mut out = Vec::new();
    for n in 0..2u32 {
        for (k, name) in names.iter().enumerate() {
            let sc = scenario(300 + n * 10 + k as u32);
            let (d, note, pos) = &sc.notes[0];
            let honest = sc.a.exit_reveal(*d, note, *pos, &sc.tree.path(*pos), sc.anchor_height, &bytes("rules-honest", n, 25));
            let mut thief = honest.clone();
            thief.payout_script = bytes("rules-thief", n, 23);
            let nf = honest.nf();
            let (xc, t) = (honest.xc(), honest.tag());
            let junk = b32("rules-junk-tag", n * 10 + k as u32);
            let hc = sc.anchor_height + 10;
            let mut r = Run { st: exit::ExitState::default(), steps: vec![], reveals: vec![honest.clone(), thief.clone()], root: sc.tree.root(), ah: sc.anchor_height };
            if k == 7 {
                // X-4 (SPEC-103): a second note n2 of the same address. After n1's reveal the
                // tag is public; a junk commit under it, mined just before n2's commit, is later
                // than the registry entry and holds nothing. Under 0.3 it holds n2's claim.
                let mut tree = crate::tree::Tree::new();
                tree.append(&b48("rules-x4-filler", n));
                let p1 = tree.append(&note.cm());
                let n2 = Note { rho: b48("rules-x4-rho", n), rcm: b32("rules-x4-rcm", n), ..note.clone() };
                let p2 = tree.append(&n2.cm());
                let pay = bytes("rules-honest", n, 25);
                let r1 = sc.a.exit_reveal(*d, note, p1, &tree.path(p1), sc.anchor_height, &pay);
                let r2 = sc.a.exit_reveal(*d, &n2, p2, &tree.path(p2), sc.anchor_height, &pay);
                r.reveals = vec![r1.clone(), r2.clone()];
                r.root = tree.root();
                r.commit(r1.xc(), t, hc, 0);
                r.reveal(0, hc + EXIT_REVEAL_MIN, "Opened");
                r.release(hc + EXIT_REVEAL_MIN, &[r1.nf()]);
                let h2 = hc + EXIT_REVEAL_MIN + 1;
                r.commit(b32("rules-x4-junk-xc", n), t, h2, 0);
                r.commit(r2.xc(), t, h2, 1);
                r.reveal(1, h2 + EXIT_REVEAL_MIN, "Opened");
                r.release(h2 + EXIT_REVEAL_MIN, &[r2.nf()]);
            }
            if k == 8 {
                // B-4 with O-1 (SPEC-99): in normal mode a reveal above the window's K is
                // refused; in frozen mode no cap applies.
                r.commit(xc, t, hc, 0);
                r.window_cap(Some(honest.v - 1));
                r.reveal(0, hc + EXIT_REVEAL_MIN, "AboveWindowCap");
                r.window_cap(Some(honest.v));
                r.reveal(0, hc + EXIT_REVEAL_MIN, "Opened");
                r.release(hc + EXIT_REVEAL_MIN, &[nf]);
            }
            if k == 10 {
                // SPEC-103: the entry's position is the earliest commit of a reveal with the
                // registered payout; a pending commit later than it holds nothing.
                let mut tree = crate::tree::Tree::new();
                tree.append(&b48("rules-e-filler", n));
                let pay = bytes("rules-honest", n, 25);
                let mut rs = Vec::new();
                for i in 0..3u32 {
                    let ni = Note { rho: b48("rules-e-rho", n * 3 + i), rcm: b32("rules-e-rcm", n * 3 + i), ..note.clone() };
                    let pi = tree.append(&ni.cm());
                    rs.push((ni, pi));
                }
                let rv: Vec<exit::Reveal> = rs.iter().map(|(ni, pi)| sc.a.exit_reveal(*d, ni, *pi, &tree.path(*pi), sc.anchor_height, &pay)).collect();
                r.reveals = rv.clone();
                r.root = tree.root();
                r.commit(rv[1].xc(), t, hc, 0);
                r.commit(rv[2].xc(), t, hc, 1);
                r.commit(rv[0].xc(), t, hc, 2);
                r.reveal(0, hc + EXIT_REVEAL_MIN + 2, "Opened");
                r.release(hc + EXIT_REVEAL_MIN + 2, &[]);
                r.reveal(1, hc + EXIT_REVEAL_MIN + 3, "Opened");
                r.release(hc + EXIT_REVEAL_MIN + 3, &[rv[0].nf(), rv[1].nf()]);
            }
            if k == 9 {
                r.commit(xc, t, hc, 0);
                r.window_cap(None);
                r.reveal(0, hc + EXIT_REVEAL_MIN, "Opened");
            }
            match k {
                7..=10 => {}
                0 => {
                    r.commit(xc, junk, hc, 0);
                    r.commit(xc, t, hc, 1);
                    r.reveal(0, hc + EXIT_REVEAL_MIN, "Opened");
                    r.release(hc + EXIT_REVEAL_MIN, &[nf]);
                }
                1 => {
                    r.commit(xc, junk, hc, 0);
                    r.reveal(0, hc + EXIT_REVEAL_MIN, "NoCommit");
                    r.release(hc + EXIT_REVEAL_MIN, &[]);
                }
                2 => {
                    r.commit(b32("rules-junk-xc", n), junk, hc - 5, 0);
                    r.commit(xc, t, hc, 0);
                    r.reveal(0, hc + EXIT_REVEAL_MIN, "Opened");
                    r.release(hc + EXIT_REVEAL_MIN, &[nf]);
                }
                3 => {
                    r.commit(xc, t, hc, 0);
                    r.commit(thief.xc(), thief.tag(), hc + 3, 0);
                    r.reveal(1, hc + 3 + EXIT_REVEAL_MIN, "Opened");
                    r.release(hc + 3 + EXIT_REVEAL_MIN, &[]);
                    r.reveal(0, hc + 4 + EXIT_REVEAL_MIN, "Superseded");
                    r.release(hc + 4 + EXIT_REVEAL_MIN, &[nf]);
                }
                4 => {
                    r.commit(xc, t, hc, 0);
                    r.refresh(xc, hc + 1, "RefreshRefused");
                    r.refresh(xc, hc + EXIT_REVEAL_MAX - EXIT_REFRESH_LEAD - 1, "RefreshRefused");
                    r.refresh(xc, hc + EXIT_REVEAL_MAX - EXIT_REFRESH_LEAD, "ok");
                    r.refresh(xc, hc + EXIT_REVEAL_MAX, "RefreshRefused");
                    r.reveal(0, hc + 2 * EXIT_REVEAL_MAX - EXIT_REFRESH_LEAD, "Opened");
                }
                6 => {
                    // SPEC-63: expiry removes the commit, never the tag; junk tags stay too.
                    r.commit(xc, t, hc, 0);
                    r.commit(b32("rules-junk-xc", n), junk, hc, 1);
                    let he = hc + EXIT_REVEAL_MAX + 1;
                    r.prune(he);
                    r.registry(t, true);
                    r.registry(junk, true);
                    r.reveal(0, he + EXIT_REVEAL_MIN, "NoCommit");
                    r.commit(xc, t, he + EXIT_REVEAL_MIN, 0);
                    r.reveal(0, he + 2 * EXIT_REVEAL_MIN - 1, "CommitTooRecent");
                    r.reveal(0, he + 2 * EXIT_REVEAL_MIN, "Opened");
                    r.release(he + 2 * EXIT_REVEAL_MIN, &[nf]);
                    r.registry(t, true);
                }
                _ => {
                    r.commit(xc, t, hc, 0);
                    r.reveal(0, hc + 16, "CommitTooRecent");
                    r.reveal(0, hc + 100, "CommitTooRecent");
                    r.reveal(0, hc + EXIT_REVEAL_MIN - 1, "CommitTooRecent");
                    r.reveal(0, hc + EXIT_REVEAL_MIN, "Opened");
                }
            }
            out.push(json!({
                "name": name, "anchor_height": sc.anchor_height, "anchor_root": hx(&r.root),
                "reveals": r.reveals.iter().map(|x| hx(&x.encode())).collect::<Vec<_>>(),
                "steps": r.steps,
            }));
        }
    }
    file("hash-only exit node rules: commit, refresh, reveal and release sequences with outcomes", "13.1.1-13.1.3", out)
}

fn v_registry() -> Value {
    let mut out = Vec::new();
    let e = registry::reg_empty_roots();
    out.push(json!({"kind": "empty_roots", "E": e.iter().map(|x| hx(x)).collect::<Vec<_>>()}));
    for (n, size) in [0u32, 1, 2, 3, 4, 5, 8, 13, 33, 100].into_iter().enumerate() {
        let n = n as u32;
        let mut r = Registry::default();
        let tags: Vec<B32> = (0..size).map(|i| b32("reg-tag", n * 1000 + i)).collect();
        for t in &tags {
            r.insert(*t);
        }
        let q = b32("reg-query", n);
        let nm = r.non_member(&q).unwrap();
        assert!(nm.verify(&q, &r.root()));
        if let Some(t) = tags.first() {
            assert!(r.non_member(t).is_none() && !nm.verify(t, &r.root()));
        }
        out.push(json!({"kind": "registry", "tags": tags.iter().map(|x| hx(x)).collect::<Vec<_>>(), "root": hx(&r.root()),
            "query": hx(&q), "lo": hx(&nm.lo), "hi": hx(&nm.hi), "pos": nm.pos.to_string(), "path": hx(&nm.path.concat())}));
        let (nkc, rk) = (b48("reg-nkc", n), b32("reg-rk", n));
        out.push(json!({"kind": "exit_tag", "nkc_d": hx(&nkc), "rk_d": hx(&rk), "tag": hx(&registry::exit_tag(&nkc, &rk))}));
    }
    file("exit registry: exit tags, sorted tree roots, non-membership witnesses", "13.1.4", out)
}

/// SPEC-51: a hash-to-point input `r || m` can equal the input of a variable-mode
/// call on a 92-byte string, so the first 32 output bytes coincide. The
/// specification no longer claims otherwise; nothing compares the two.
fn framing_coincidence(n: u32) -> Value {
    let m: [u8; 64] = bytes("coincidence-m", n, 64).try_into().unwrap();
    let mut r = vec![0x59, 0x67, 0x00, 0x71];
    r.extend_from_slice(&92u64.to_le_bytes());
    r.extend_from_slice(&bytes("coincidence-r", n, 28));
    let mut x = r[12..].to_vec();
    x.extend_from_slice(&m);
    let mut z = [0u8; 32];
    shake256(&[&r, &m], &mut z);
    assert_eq!(z, hash::hvar(Dom::Payout, &x));
    json!({"kind": "framing-coincidence", "nonce": hx(&r), "sig_digest": hx(&m), "payout_script": hx(&x),
        "hash_to_point_stream_32": hx(&z), "hvar_payout": hx(&hash::hvar(Dom::Payout, &x))})
}

fn v_falcon() -> Value {
    let mut out = Vec::new();
    for n in 0..N {
        let (w, mut signer) = test_wallet("falcon-wallet", n, NET_MAIN);
        let th = b48("falcon-th", n);
        let msg = falcon::sig_digest(&th);
        assert_eq!(msg, yugen_falcon::message_digest(&th, falcon::TRANSFER_CONTEXT).unwrap());
        let sig = signer.sign_digest(&msg);
        let dec = falcon::sig_decode(&sig).unwrap();
        assert_eq!(falcon::sig_encode(&dec).unwrap(), sig);
        let h = falcon::pk_decode(&w.pk).unwrap();
        assert_eq!(falcon::pk_encode(&h), w.pk);
        let c = falcon::hash_to_point(&dec.nonce, &msg).unwrap();
        assert!(SpecVerifier.verify(&w.pk, &msg, &sig) && YugenFalconVerifier.verify(&w.pk, &msg, &sig));
        out.push(json!({
            "kind": "accept", "pk": hx(&w.pk), "transfer_hash": hx(&th), "sig_digest": hx(&msg), "signature": hx(&sig),
            "nonce": hx(&dec.nonce), "s2_le16": s2_hex(&dec.s2),
            "hash_to_point_le16": hx(&c.iter().flat_map(|x| x.to_le_bytes()).collect::<Vec<u8>>()),
        }));
        let mut reject = |name: &str, pk: &[u8], m: &[u8; 64], s: &[u8]| {
            assert!(!SpecVerifier.verify(pk, m, s) && !YugenFalconVerifier.verify(pk, m, s));
            out.push(json!({"kind": "reject", "name": name, "pk": hx(pk), "sig_digest": hx(m), "signature": hx(s)}));
        };
        match n % 5 {
            0 => { let mut m = msg; m[63] ^= 1; reject("message-bit", &w.pk, &m, &sig) }
            1 => { let mut s = sig.clone(); s[1] ^= 1; reject("nonce-bit", &w.pk, &msg, &s) }
            2 => { let mut s = sig.clone(); s[0] = 0x3a; reject("header", &w.pk, &msg, &s) }
            3 => { let mut p = w.pk.clone(); p[500] ^= 0x10; reject("public-key-bit", &p, &msg, &sig) }
            _ => { let mut s = sig.clone(); s[665] |= 1; reject("nonzero-padding", &w.pk, &msg, &s) }
        }
    }
    out.push(framing_coincidence(0));
    file("Falcon-512 verification as the statement consumes it", "11.3", out)
}

/// Every vector file: name -> JSON document.
/// 13.3.3 since 0.5.1 (SPEC-202, SPEC-204, SPEC-207, SPEC-209): the provers' pay per proof, HF-1 to HF-10.
fn host_fee_vectors(out: &mut Vec<Value>) {
    use crate::bundle::{decode_tree, encode_tree, Node};
    use crate::safety::*;
    use crate::vectors_bundle::{p2pkh, pqpkh, records_json, tree_json};
    let sub = |count: u8, script: Vec<u8>| Node::sub(count, script);
    let mrg = |kids: Vec<Node>, script: Vec<u8>| Node::merge_with(kids, script);
    let c = |class: u8| Some((BASE_FEE << class, BASE_FEE << class));
    let leaf = |class: u8| Some(((BASE_FEE << class) + LEAF_PROOF_FEE, BASE_FEE << class));
    let applied_json = |a: &[Option<(u64, u64)>]| json!(a.iter().map(|x| x.map(|(f, cf)| json!([f.to_string(), cf.to_string()])).unwrap_or(Value::Null)).collect::<Vec<_>>());
    let mut one = |name: &str, tree: Node, applied: Vec<Option<(u64, u64)>>| -> BundlePay {
        let r = bundle_pay(&tree, &applied);
        let paid: u64 = r.records.iter().map(|x| x.pay).sum();
        out.push(json!({"kind": "host-fees", "name": name, "tree": tree_json(&tree), "applied": applied_json(&applied),
            "fees": r.fees.to_string(), "pot": r.pot.to_string(), "u_total": r.u_total.to_string(), "records": records_json(&r),
            "owed": r.owed().to_string(), "residue": (r.pot - paid).to_string()}));
        r
    };
    // HF-1: S(2) classes 1, 1 and S(3) classes 0, 1, 3 under M(2), a prover per proof; POT 900,000.
    // The Internal proofs of the second sub-bundle are paid 131,999 where the exact rational gives 132,000.
    let pq = |t: u32| pqpkh(t, 2);
    let hf1 = Node::Merge { kids: vec![Node::Sub { count: 2, recs: vec![pq(1), pq(2), pq(3)] }, Node::Sub { count: 3, recs: vec![pq(4), pq(5), pq(6), pq(7)] }], recs: vec![pq(8), pq(9), pq(10)] };
    let r = one("HF-1-rounding", hf1, vec![c(1), c(1), c(0), c(1), c(3)]);
    assert_eq!((r.pot, r.u_total), (900_000, 5_734_399_999_998));
    assert_eq!(r.records.iter().map(|x| (x.slot, x.w)).collect::<Vec<_>>(), vec![(0, 9), (1, 41), (3, 41), (0, 9), (1, 35), (3, 37), (0, 13), (1, 35), (2, 35), (3, 37)]);
    assert_eq!((r.records[7].pay, r.records[8].pay), (131_999, 131_999));
    assert_eq!(r.pot - r.records.iter().map(|x| x.pay).sum::<u64>(), 5);
    // HF-2: one class; pay follows the weights 17:41:41:41 (the merge) and 17:35:35:37 (each sub-bundle).
    let r = one("HF-2-uniform", mrg(vec![sub(4, p2pkh(4)), sub(4, p2pkh(5)), sub(4, p2pkh(6)), sub(4, p2pkh(7))], p2pkh(8)), vec![c(0); 16]);
    assert_eq!(r.records.iter().map(|x| x.w).collect::<Vec<_>>(), [vec![17, 41, 41, 41], [17, 35, 35, 37].repeat(4)].concat());
    assert_eq!(r.records.iter().map(|x| x.pay).collect::<Vec<_>>(), [vec![25_660, 61_886, 61_886, 61_886], [25_660, 52_830, 52_830, 55_849].repeat(4)].concat());
    let r = one("HF-3-every-transfer-skipped", mrg(vec![sub(2, p2pkh(9)), sub(1, p2pkh(10))], p2pkh(11)), vec![None; 3]);
    assert!(r.u_total == 0 && r.records.iter().all(|x| x.pay == 0));
    let r = one("HF-4-one-sub-bundle-skipped", mrg(vec![sub(2, p2pkh(12)), sub(2, p2pkh(13))], p2pkh(14)), vec![None, None, c(1), c(1)]);
    assert!(r.records[3..6].iter().all(|x| x.u == 0 && x.pay == 0) && r.records[6].pay > 0);
    let r = one("HF-5-leaffee-in-pot-not-in-density", mrg(vec![sub(1, p2pkh(15)), sub(1, p2pkh(16))], vec![]), vec![leaf(0), c(0)]);
    assert_eq!((r.fees, r.records[3].f), (2 * BASE_FEE + LEAF_PROOF_FEE, BASE_FEE));
    let r = one("HF-6-unclaimed-node", mrg(vec![sub(2, vec![]), sub(2, p2pkh(17))], p2pkh(18)), vec![c(0), c(0), c(3), c(3)]);
    assert!(r.records[3].u > 0 && r.owed() < r.pot - 2);
    // HF-7: a merge of one child carries no record list and weighs nothing.
    let r = one("HF-7-merge-of-one-unclaimed", mrg(vec![mrg(vec![sub(2, p2pkh(19))], vec![]), sub(1, p2pkh(20))], p2pkh(21)), vec![c(0), c(0), c(0)]);
    assert_eq!(r.records.len(), 9);
    // HF-9 (0.5.1): single slots claimed. Only the System A proofs are claimed; then only the
    // Top proofs; an unclaimed slot's pay stays with the includer.
    let only = |slot: usize, t: u32| -> Node {
        let rl = |n: usize, t: u32| -> Vec<Vec<u8>> { (0..n).map(|i| if (if n == 3 && i == 2 { 3 } else { i }) == slot { p2pkh(t) } else { vec![] }).collect() };
        Node::Merge { kids: vec![Node::Sub { count: 4, recs: rl(4, t + 1) }, Node::Sub { count: 2, recs: rl(3, t + 2) }], recs: rl(3, t) }
    };
    let ra = one("HF-9-only-system-a-claimed", only(0, 30), vec![c(0); 6]);
    let rt = one("HF-9-only-top-proofs-claimed", only(3, 40), vec![c(0); 6]);
    assert_eq!(ra.records.iter().map(|x| x.pay).collect::<Vec<_>>(), rt.records.iter().map(|x| x.pay).collect::<Vec<_>>());
    assert!(ra.owed() < rt.owed() && rt.owed() < rt.pot / 2);
    // HF-10 (0.5.1): the weight bound. A full sub-bundle of class 3: u of a merge-kind weight
    // would be 41 * 800,000 * 2^16; here the largest u in a tree (a Top proof over class 3).
    let r = one("HF-10-largest-density", mrg(vec![sub(4, p2pkh(50)), sub(4, p2pkh(51))], p2pkh(52)), vec![c(3); 8]);
    assert_eq!(r.records[2].u, 41u128 * 800_000 << 16);
    let bad = Node::Merge { kids: vec![sub(2, p2pkh(19))], recs: vec![p2pkh(22)] };
    out.push(json!({"kind": "host-fees", "name": "HF-7-merge-of-one-with-record-refused", "tree": tree_json(&bad), "tree_encoding": hx(&encode_tree(&bad)),
        "result": format!("{:?}", decode_tree(&encode_tree(&bad)).unwrap_err())}));
    // HF-8: the block's budget binds (p < x): values scaled, zeros dropped from the run.
    let (k, _) = outflow_caps(RATCHET_C0);
    let bundles = vec![
        (mrg(vec![sub(4, pqpkh(23, 2)), sub(1, pqpkh(24, 1))], pqpkh(25, 2)), vec![c(3), c(3), c(3), c(3), c(0)]),
        (mrg(vec![sub(1, pqpkh(23, 2)), sub(1, p2pkh(26))], vec![]), vec![c(3), c(0)]),
    ];
    let pays: Vec<BundlePay> = bundles.iter().map(|(t, a)| bundle_pay(t, a)).collect();
    let fees: u64 = pays.iter().map(|p| p.fees).sum();
    let owed = block_owed(&pays);
    let x = fees - fees * CANARY_RESERVE_PERMILLE / 1000;
    // p just under x / min P_s: the smallest P_s scales to 0, the largest does not.
    let kf_block = (x - 1) / owed.iter().map(|o| o.1).min().unwrap();
    let mut g = 0u64;
    let split = fee_outflow(fees, &owed.iter().map(|o| o.1).collect::<Vec<_>>(), kf_block, 0, k, &mut g);
    let run = record_run(&owed, &split.hosts);
    assert!(split.paid < split.income && run.len() < owed.len());
    out.push(json!({"kind": "host-fees", "name": "HF-8-budget-binds", "k": k.to_string(), "kf_block": kf_block.to_string(), "af_block": "0",
        "bundles": bundles.iter().map(|(t, a)| json!({"tree": tree_json(t), "applied": applied_json(a)})).collect::<Vec<_>>(),
        "fees": fees.to_string(), "income": split.income.to_string(), "paid": split.paid.to_string(),
        "owed": owed.iter().map(|o| json!([hx(&o.0), o.1.to_string(), o.2])).collect::<Vec<_>>(),
        "values": split.hosts.iter().map(|v| v.to_string()).collect::<Vec<_>>(), "miner": split.miner.to_string(),
        "run": run.iter().map(|(s, v)| json!([hx(s), v.to_string()])).collect::<Vec<_>>()}));
}

fn v_safety() -> Value {
    use crate::safety::*;
    let mut out = Vec::new();
    // Ratchet (S-7): period boundaries, between them, the ceiling, a freeze.
    let (c0, p, cmax) = (RATCHET_C0, RATCHET_P, RATCHET_CMAX);
    let h0 = 1_000_000u32;
    let mut heights = vec![0u32, h0, h0 + 1, h0 + 7, h0 + p / 2, h0 + p - 1, h0 + p, h0 + p + 1, h0 + 3 * p + 12_345, h0 + 6 * p - 1, h0 + 6 * p, h0 + 9 * p];
    heights.sort_unstable();
    for &h in &heights {
        out.push(json!({"kind": "ratchet", "h": h, "h0": h0, "c0": c0.to_string(), "p": p, "cmax": cmax.to_string(), "frozen_at": null,
            "cap": ratchet_cap(h, h0, c0, p, cmax, None).to_string()}));
    }
    // Small scale, where the float formula and the step formula both differ.
    for h in [0u32, 5, 16, 17, 23, 31, 32, 47, 90] {
        out.push(json!({"kind": "ratchet", "h": h, "h0": 0, "c0": "7", "p": 16, "cmax": "10000", "frozen_at": null,
            "cap": ratchet_cap(h, 0, 7, 16, 10_000, None).to_string()}));
    }
    for h in [h0 + p + 5, h0 + 2 * p] {
        out.push(json!({"kind": "ratchet", "h": h, "h0": h0, "c0": c0.to_string(), "p": p, "cmax": cmax.to_string(), "frozen_at": h0 + p,
            "cap": ratchet_cap(h, h0, c0, p, cmax, Some(h0 + p)).to_string()}));
    }
    // Outflow caps as fractions of the value cap (S-5, SPEC-83): K and Ks of the
    // window that holds h, from cap at the window's first height.
    for &h in &[h0, h0 + 1, h0 + OUTFLOW_WINDOW - 1, h0 + OUTFLOW_WINDOW, h0 + p / 2 + 17, h0 + p, h0 + 3 * p + 12_345, h0 + 6 * p, h0 + 9 * p] {
        let ws = window_start(h, h0);
        let capv = ratchet_cap(ws, h0, c0, p, cmax, None);
        let (k, ks) = outflow_caps(capv);
        out.push(json!({"kind": "outflow-caps", "h": h, "h0": h0, "window_start": ws, "cap_at_window_start": capv.to_string(), "k": k.to_string(), "ks": ks.to_string()}));
    }
    for capv in [0u64, 1, 7, 8, 31, 32, 999, 1000, u64::MAX] {
        let (k, ks) = outflow_caps(capv);
        out.push(json!({"kind": "outflow-caps", "cap_at_window_start": capv.to_string(), "k": k.to_string(), "ks": ks.to_string()}));
    }
    // Outflow classification (S-5), at the activation window's K and Ks.
    let (k, ks) = outflow_caps(RATCHET_C0);
    let tau = SMALL_WITHDRAWAL_MAX;
    for (amount, gross, imm) in [(tau, 0, 0), (tau + 1, 0, 0), (tau, ks - tau + 1, ks - tau + 1), (tau, ks, ks - tau), (1, k - 1, 0), (2, k - 1, 0), (k, 0, 0), (k + 1, 0, 0), (tau / 2, k - tau / 2, ks)] {
        out.push(json!({"kind": "outflow", "amount": amount.to_string(), "gross": gross.to_string(), "immediate": imm.to_string(),
            "k": k.to_string(), "ks": ks.to_string(), "tau": tau.to_string(), "result": format!("{:?}", classify_withdrawal(amount, gross, imm, k, ks, tau))}));
    }
    for (g, b) in [(0u64, 1_000u64), (50, 1_000), (51, 1_000), (u64::MAX, u64::MAX)] {
        out.push(json!({"kind": "maturity", "trailing_gross": g.to_string(), "pool_balance": b.to_string(), "blocks": maturity_blocks(g, b)}));
    }
    // Pause (R-8, P-1): a signal history and the resulting pause state.
    {
        let tags: Vec<u32> = (0..3000u32).map(|h| if (100..1300).contains(&h) || (2600..2700).contains(&h) { HALT_SIGNAL_NEED } else { 0 }).collect();
        let mut st = Pause::default();
        let mut paused = Vec::new();
        for (h, &t) in tags.iter().enumerate() {
            st.step(h as u32, t);
            paused.push(st.paused(h as u32));
        }
        let ranges: Vec<[u32; 2]> = {
            let mut r = Vec::new();
            let mut start = None;
            for (h, &p) in paused.iter().chain([false].iter()).enumerate() {
                match (p, start) { (true, None) => start = Some(h as u32), (false, Some(s)) => { r.push([s, h as u32]); start = None } _ => {} }
            }
            r
        };
        let pz = |h: u32| paused.get(h as usize).copied().unwrap_or(false);
        out.push(json!({"kind": "pause", "signal_from_to": [[100, 1300], [2600, 2700]], "paused_ranges": ranges,
            "maturity_examples": [[50, EXIT_MATURITY, mature_at(50, EXIT_MATURITY, &pz)], [2000, EXIT_MATURITY, mature_at(2000, EXIT_MATURITY, &pz)]]}));
    }
    // Provers' pay (13.3.3; per proof since 0.5.1, SPEC-209): HF-1 to HF-10.
    host_fee_vectors(&mut out);
    // Bounties as a share of the pool (R-15, SPEC-84); since 0.3.1 only the claim's
    // own outputs, at most BOUNTY_AT_CLAIM, are paid at the claim (SPEC-105).
    for (pool, permille) in [(0u64, BOUNTY_FREEZE_PERMILLE), (BOUNTY_MIN * 10 - 1, BOUNTY_FREEZE_PERMILLE), (BOUNTY_MIN * 10, BOUNTY_FREEZE_PERMILLE), (BOUNTY_MIN * 10 + 10, BOUNTY_FREEZE_PERMILLE),
        (RATCHET_CMAX, BOUNTY_FREEZE_PERMILLE), (RATCHET_CMAX, BOUNTY_SYSTEM_PERMILLE), (MAX_MONEY, BOUNTY_RECURSION_PERMILLE), (u64::MAX, 1000)] {
        let e = bounty_entitlement(pool, permille, BOUNTY_MIN);
        for at_claim in [BOUNTY_AT_CLAIM, CANARY_CLAIM_MIN, CANARY_VALUE, 0] {
            let (now, later) = bounty_split(e, at_claim);
            out.push(json!({"kind": "bounty", "pool_balance": pool.to_string(), "permille": permille, "min": BOUNTY_MIN.to_string(), "entitlement": e.to_string(),
                "at_claim": at_claim.to_string(), "paid_now": now.to_string(), "bounty_claim": later.to_string()}));
        }
    }
    // Netting by lambda times the over-claim (SPEC-105): "lambda-1-would-pay" cases pay
    // more under the 0.3 rule (lambda = 1).
    for (claims, over, lambda, avail) in [(vec![5u64, 7], 0u128, BOUNTY_NET_LAMBDA, 100u128), (vec![5, 7], 0, BOUNTY_NET_LAMBDA, 8), (vec![5, 7], 4, BOUNTY_NET_LAMBDA, 100),
        (vec![5, 7], 6, BOUNTY_NET_LAMBDA, 100), (vec![5, 7], 7, BOUNTY_NET_LAMBDA, 100), (vec![], 0, BOUNTY_NET_LAMBDA, 9), (vec![9], 3, BOUNTY_NET_LAMBDA, 2), (vec![5, 7], 4, 1, 100)] {
        out.push(json!({"kind": "bounty-shares", "claims": claims.iter().map(|x| x.to_string()).collect::<Vec<_>>(), "over_claim": over.to_string(), "lambda": lambda,
            "available": avail.to_string(), "paid": bounty_shares(&claims, over, lambda, avail).iter().map(|x| x.to_string()).collect::<Vec<_>>()}));
    }
    // The incentive (I-1): a finder who took T before firing, with the over-claim measured
    // as T less the honest value never claimed (L). Firing at once pays E.
    {
        let e = bounty_entitlement(RATCHET_C0, BOUNTY_FREEZE_PERMILLE, BOUNTY_MIN);
        let now = BOUNTY_AT_CLAIM;
        let gap = (e - now) as u128;
        for (name, t, l) in [("no-theft", 0u128, 0u128), ("small-theft", 1_000_000_000, 0), ("theft-half-the-deferred-part", gap / 2, 0),
            ("theft-just-below-the-deferred-part", gap - 1, 0), ("theft-equal-to-the-deferred-part", gap, 0), ("theft-above-the-deferred-part", gap + 1_000_000_000, 0),
            ("theft-masked-by-unclaimed-honest-value", 1_000_000_000, 1_000_000_000), ("theft-partly-masked", 4_000_000_000, 1_000_000_000)] {
            let m = t.saturating_sub(l);
            let pay = finder_payoff(t, m, e, now, BOUNTY_NET_LAMBDA, (e - now) as u128);
            let pay_v03 = t + now as u128 + ((e - now) as u128).saturating_sub(m);
            out.push(json!({"kind": "bounty-incentive", "name": name, "entitlement": e.to_string(), "at_claim": now.to_string(), "lambda": BOUNTY_NET_LAMBDA,
                "stolen": t.to_string(), "unclaimed_honest": l.to_string(), "measured_over_claim": m.to_string(), "payoff": pay.to_string(),
                "payoff_lambda_1": pay_v03.to_string(), "fire_at_once": e.to_string(), "firing_at_once_strictly_better": t == 0 || pay < e as u128}));
        }
    }
    // The funded note's exempt withdrawal is exactly BOUNTY_AT_CLAIM (SPEC-107); 0.3 accepted
    // every value from CANARY_VALUE up, the pool's whole balance included.
    for vb_out in [BOUNTY_AT_CLAIM - 1, BOUNTY_AT_CLAIM, BOUNTY_AT_CLAIM + 1, CANARY_VALUE, RATCHET_C0] {
        out.push(json!({"kind": "funded-note-withdrawal", "vb_out": vb_out.to_string(), "at_claim": BOUNTY_AT_CLAIM.to_string(), "valid": funded_note_withdrawal_ok(vb_out)}));
    }
    // The canary reserve (SPEC-106): accrual, payment at the claim, deferred payment from the free part.
    {
        let mut r = CanaryReserve::default();
        let mut steps = Vec::new();
        let mut rec = |r: &CanaryReserve, op: &str, arg: u64, got: Value| {
            steps.push(json!({"op": op, "amount": arg.to_string(), "result": got, "balance": r.balance.to_string(), "unfired": r.unfired, "free": r.free().to_string()}));
        };
        rec(&r, "init", 0, json!(null));
        let x = r.accrue(1_234_567_891);
        rec(&r, "accrue", 1_234_567_891, json!(x.to_string()));
        let x = r.pay_claim(BOUNTY_AT_CLAIM + 1).map(|v| v.to_string()).unwrap_or_else(|e| format!("{e:?}"));
        rec(&r, "claim", BOUNTY_AT_CLAIM + 1, json!(x));
        let x = r.pay_claim(CANARY_CLAIM_MIN - 1).map(|v| v.to_string()).unwrap_or_else(|e| format!("{e:?}"));
        rec(&r, "claim", CANARY_CLAIM_MIN - 1, json!(x));
        let x = r.pay_claim(BOUNTY_AT_CLAIM).map(|v| v.to_string()).unwrap_or_else(|e| format!("{e:?}"));
        rec(&r, "claim", BOUNTY_AT_CLAIM, json!(x));
        let x = r.pay_deferred(u64::MAX);
        rec(&r, "deferred", u64::MAX, json!(x.to_string()));
        for _ in 0..3 {
            let x = r.pay_claim(BOUNTY_AT_CLAIM).map(|v| v.to_string()).unwrap_or_else(|e| format!("{e:?}"));
            rec(&r, "claim", BOUNTY_AT_CLAIM, json!(x));
        }
        let x = r.pay_claim(BOUNTY_AT_CLAIM).map(|v| v.to_string()).unwrap_or_else(|e| format!("{e:?}"));
        rec(&r, "claim", BOUNTY_AT_CLAIM, json!(x));
        let x = r.accrue(5_000_000_000);
        rec(&r, "accrue", 5_000_000_000, json!(x.to_string()));
        let x = r.pay_deferred(50_000_000);
        rec(&r, "deferred", 50_000_000, json!(x.to_string()));
        out.push(json!({"kind": "canary-reserve", "init": CANARY_RESERVE_INIT.to_string(), "permille": CANARY_RESERVE_PERMILLE, "at_claim": BOUNTY_AT_CLAIM.to_string(), "steps": steps}));
    }
    // Single-system canaries (K-1, SPEC-102): the claim against the other system while
    // the first break stands freezes the pool.
    for (name, ops) in [("a-then-b-freezes", vec![("A", true), ("B", true)]), ("b-then-a-freezes", vec![("B", true), ("A", true)]),
        ("a-released-then-b-pauses", vec![("A", true), ("releaseA", true), ("B", true)]), ("a-twice-is-invalid", vec![("A", true), ("A", true)]),
        ("b-released-then-a-pauses", vec![("B", true), ("releaseB", true), ("A", true)])] {
        let mut st = SystemCanaries::default();
        let steps: Vec<Value> = ops.iter().map(|(op, _)| {
            let got = match *op {
                "A" => st.accept(0).map(|e| format!("{e:?}")).unwrap_or("Invalid".into()),
                "B" => st.accept(1).map(|e| format!("{e:?}")).unwrap_or("Invalid".into()),
                "releaseA" => { st.release(0); "ok".into() }
                _ => { st.release(1); "ok".into() }
            };
            json!({"op": op, "result": got})
        }).collect();
        out.push(json!({"kind": "system-canaries", "name": name, "steps": steps}));
    }
    // The S-5 extraction bound per window (O-2), since 0.3.4 over the windows of
    // [a, E + 1) with the exempt withdrawal (O-3, SPEC-128): under a rising cap the 0.3
    // form with the break window's K and Ks is smaller than what the rules allow, and the
    // 0.3.3 form misses the freezing block.
    {
        for (a, e, phi, fired) in [(10u32, 3 * OUTFLOW_WINDOW + 10, 0u64, false), (OUTFLOW_WINDOW - 1, 2 * OUTFLOW_WINDOW, 1_000_000, false),
            (RATCHET_P - 5, RATCHET_P + 4 * OUTFLOW_WINDOW, 0, false), (500, 400, 0, false)] {
            extraction_bound_vector(&mut out, a, e, phi, fired);
        }
    }
    // Frozen-mode settlement (E-6) and the bounty after it (SPEC-105).
    let cl = |v: u64, c: u32, late: bool| FrozenClaim { value: v, created: c, late };
    for (name, bal, cut, claims, bounty_claims, outside) in [
        ("solvent-all-paid", 10u64, 5u32, vec![cl(2, 0, false), cl(2, 1, false), cl(3, 7, false)], vec![2u64], 0u64),
        ("oldest-first-junior-pro-rata", 6, 5, vec![cl(2, 0, false), cl(2, 1, false), cl(3, 5, false), cl(3, 9, false)], vec![2], 0),
        ("over-claim-cancels-bounty", 4, 5, vec![cl(2, 0, false), cl(2, 0, false), cl(6, 3, false)], vec![2], 0),
        ("late-paid-from-the-rest", 9, 5, vec![cl(2, 0, true), cl(4, 2, false), cl(2, 8, false)], vec![3], 0),
        ("pro-rata-floor", 10, 100, vec![cl(3, 1, false), cl(3, 1, false), cl(5, 1, false)], vec![1], 0),
        ("empty-pool", 0, 5, vec![cl(1, 0, false)], vec![5], 0),
        ("bounty-from-outside-the-pool", 7, 5, vec![cl(3, 0, false), cl(4, 2, false)], vec![6], 10),
        ("over-claim-netted-twice", 7, 5, vec![cl(3, 0, false), cl(6, 2, false)], vec![10], 20),
        ("two-bounty-claims-in-firing-order", 5, 5, vec![cl(5, 1, false)], vec![4, 9], 11),
    ] {
        let (paid, rest, over) = settle_frozen(bal, cut, &claims);
        assert!(paid.iter().zip(&claims).all(|(p, c)| *p <= c.value));
        assert!(paid.iter().sum::<u64>() + rest <= bal);
        let bounty = bounty_shares(&bounty_claims, over, BOUNTY_NET_LAMBDA, outside as u128 + rest as u128);
        out.push(json!({"kind": "settlement", "name": name, "balance": bal.to_string(), "cutoff": cut,
            "claims": claims.iter().map(|c| json!([c.value.to_string(), c.created, c.late])).collect::<Vec<_>>(),
            "bounty_claims": bounty_claims.iter().map(|x| x.to_string()).collect::<Vec<_>>(), "outside": outside.to_string(), "lambda": BOUNTY_NET_LAMBDA,
            "paid": paid.iter().map(|x| x.to_string()).collect::<Vec<_>>(), "rest": rest.to_string(), "over_claim": over.to_string(),
            "bounty": bounty.iter().map(|x| x.to_string()).collect::<Vec<_>>()}));
    }
    safety_vectors_0_3_4(&mut out);
    fee_outflow_vectors(&mut out);
    safety_vectors_0_4_1(&mut out);
    safety_vectors_0_4_2(&mut out);
    safety_vectors_0_4_3(&mut out);
    file_at("0.5.1", "consensus safety rules: ratchet, outflow, maturity, pause, provers' pay per proof (0.5.1), frozen settlement", "13.3", out)
}

/// A `BRANCH_ID` for a later network upgrade, for the 0.4.2 traces only: hypothetical,
/// not a parameter (each upgrade fixes its own; §13.2.1, SPEC-163).
pub const NEXT_BRANCH_ID_EXAMPLE: u32 = 0x5947_4e31;

/// The 0.4.2 vectors (SPEC-163, SPEC-164; model finding R-1), appended after the
/// vectors 0.4.1 had: the canaries across network upgrades under the release rule
/// (`Branch`) and under the two rules the models showed insufficient (the release
/// rule not followed; an anchor-height floor), in the models' units and at the
/// provisional values; the re-armed canary of a cleared system; the canary
/// reserve re-armed at a clear.
fn safety_vectors_0_4_2(out: &mut Vec<Value>) {
    use crate::safety::*;
    // One step of a trace: ("claim", system, anchor, branch the claim was computed under, `None`
    // for a fresh claim computed under the branch in effect at the block)
    // in a block at height h, or ("upgrade", clear A, clear B, the new branch) at height h.
    #[derive(Clone, Copy)]
    enum Op { Claim(usize, u32, Option<u32>), Upgrade(bool, bool, u32) }
    fn op_fresh(op: Op) -> bool { matches!(op, Op::Claim(_, _, None)) }
    let b0 = BRANCH_ID;
    let b1 = NEXT_BRANCH_ID_EXAMPLE;
    let traces: Vec<(&str, bool, u32, u32, Vec<(u32, Op)>)> = vec![
        // The models' trace (1) (`ReleaseRule`, WA 2, P 1): the attacker holds system A claims
        // anchored at 0 and 2, computed before the release; the first fires at block 1, the
        // release replaces A at 2, the second fires at 3.
        ("models-r1-held-claims", true, 2, 1, vec![(1, Op::Claim(0, 0, Some(b0))), (2, Op::Upgrade(true, false, b1)), (3, Op::Claim(0, 2, Some(b0)))]),
        // The models' trace (3): A fires at 1, the release at 2; at block 2 a genuine B claim
        // (computed under the branch in effect) and a replay of the public A claim.
        ("models-r1-stale-replay-freeze", true, 2, 1, vec![(1, Op::Claim(0, 0, Some(b0))), (2, Op::Upgrade(true, false, b1)), (2, Op::Claim(1, 1, None)), (2, Op::Claim(0, 0, Some(b0)))]),
        // The anchor-height floor's failure: a claim held from before the release carries an
        // anchor height at the release (2), so the floor admits it; with a genuine B claim it freezes.
        ("held-claim-future-anchor-freeze", true, 2, 1, vec![(1, Op::Claim(0, 0, Some(b0))), (2, Op::Upgrade(true, false, b1)), (3, Op::Claim(1, 2, None)), (3, Op::Claim(0, 2, Some(b0)))]),
        // At the provisional values: A fires at 1,000 (anchor 992); an upgrade at 1,100 replaces
        // A; a held claim anchored at 1,088 under the old branch is fired at 1,104; a claim
        // against the replacing system, computed under the new branch, at 1,200 (anchor 1,184):
        // the canary was re-armed by the clear.
        ("upgrade-at-provisional-values", false, ANCHOR_WINDOW, PAUSE_BLOCKS, vec![(1_000, Op::Claim(0, 992, Some(b0))), (1_100, Op::Upgrade(true, false, b1)),
            (1_104, Op::Claim(0, 1_088, Some(b0))), (1_200, Op::Claim(0, 1_184, None))]),
        // An upgrade that clears no record still changes the branch: every held claim dies.
        ("upgrade-without-clear-kills-held-claims", false, ANCHOR_WINDOW, PAUSE_BLOCKS, vec![(1_100, Op::Upgrade(false, false, b1)), (1_104, Op::Claim(0, 1_088, Some(b0))),
            (1_105, Op::Claim(1, 1_088, None))]),
    ];
    for (name, units, wa, p, ops) in &traces {
        for (rule, rn) in [(ReleaseRule::Branch, "0.4.2"), (ReleaseRule::Unenforced, "release-rule-not-followed"), (ReleaseRule::AnchorFloor, "anchor-height-floor")] {
            let mut st = CanaryUpgrades::new(b0, *wa, *p, rule);
            let sys = |s: usize| if s == 0 { "A" } else { "B" };
            let steps: Vec<Value> = ops.iter().map(|&(h, op)| {
                let (desc, result) = match op {
                    Op::Claim(s, a, br) => {
                        let br = br.unwrap_or(st.branch);
                        (json!({"op": "claim", "system": sys(s), "anchor": a, "claim_branch": br, "fresh": op_fresh(op)}),
                        match st.claim(h, s, a, br) { Ok(e) => format!("{e:?}"), Err(e) => format!("Invalid({e:?})") })
                    }
                    Op::Upgrade(ca, cb, br) => {
                        let re = st.upgrade(h, br, [ca, cb]);
                        (json!({"op": "upgrade", "clear": [ca, cb], "new_branch": br}), format!("rearmed {:?}", re))
                    }
                };
                let mut d = desc;
                let m = d.as_object_mut().unwrap();
                m.insert("h".into(), json!(h));
                m.insert("result".into(), json!(result));
                m.insert("branch_after".into(), json!(st.branch));
                m.insert("standing_after".into(), json!(st.canaries.standing));
                m.insert("pause_end_after".into(), json!(st.pause_end));
                m.insert("frozen_after".into(), json!(st.frozen));
                d
            }).collect();
            out.push(json!({"kind": "canary-release-trace", "name": name, "rule": rn, "units": units, "window": wa, "pause_blocks": p,
                "initial_branch": b0, "steps": steps}));
        }
    }
    // SPEC-167 (option (v)): the fee excess counted to G.
    {
        let (k, _) = outflow_caps(RATCHET_C0);
        let kf = fee_budget(k);
        let kb = fee_budget_per_block(kf);
        let af = fee_excess_per_block(k);
        // Single blocks at the provisional values with G as the window has it before the fee outflow.
        for (name, fees, g0) in [("excess-at-af", 10_000_000_000u64, 0u64), ("excess-limited-by-gross-cap-room", 10_000_000_000, k - af / 2),
            ("excess-gross-cap-full", 10_000_000_000, k), ("excess-within-af", 120_000_000, 0)] {
            let mut g = g0;
            let r = fee_outflow(fees, &[], kb, af, k, &mut g);
            out.push(json!({"kind": "fee-outflow", "name": name, "k": k.to_string(), "kf": kf.to_string(), "kf_block": kb.to_string(), "fees": fees.to_string(),
                "owed": Vec::<String>::new(), "af_block": af.to_string(), "g_before": g0.to_string(),
                "base": r.base.to_string(), "excess": r.excess.to_string(), "g_after": g.to_string(),
                "reserve_share": r.reserve_share.to_string(), "income": r.income.to_string(), "paid": r.paid.to_string(),
                "hosts": Vec::<String>::new(), "miner": r.miner.to_string(), "over_budget": r.over_budget.to_string()}));
        }
        // Miner pay at 10, 50 and 100 % of §16.2's capacity (4,345 bundled transfers at BASE_FEE).
        for pct in [10u64, 50, 100] {
            let fees = 4_345 * BASE_FEE * pct / 100;
            let mut g = 0u64;
            let r = fee_outflow(fees, &[], kb, af, k, &mut g);
            let r041 = fee_outflow_0_4_1(fees, &[], kb);
            out.push(json!({"kind": "fee-fill", "fill_percent": pct, "fees": fees.to_string(), "income": r.income.to_string(),
                "kf_block": kb.to_string(), "af_block": af.to_string(), "paid": r.paid.to_string(), "paid_0_4_1": r041.paid.to_string(),
                "paid_permille_of_income": if r.income == 0 { 0 } else { r.paid as u128 * 1000 / r.income as u128 } as u64}));
        }
        // The cost, in the models' units (`FeeOptions` (v)): K 8, kf 1, af 2, a window of 2
        // blocks, no reserve share at these sizes. Block 0: honest withdrawals of 6, fee income 4;
        // block 1: a withdrawal of 1, fee income 3. Under (v) block 0's excess fills G and block
        // 1's withdrawal queues; under 0.4.1 it is served.
        for rule in ["0.4.2", "0.4.1"] {
            let (k_u, kb_u, af_u) = (8u64, 1u64, if rule == "0.4.2" { 2u64 } else { 0 });
            let mut g = 0u64;
            let mut steps = Vec::new();
            for (h, w, fees) in [(0u32, 6u64, 4u64), (1, 1, 3)] {
                let class = if g + w <= k_u { g += w; "counted" } else { "queued" };
                let r = fee_outflow(fees, &[], kb_u, af_u, k_u, &mut g);
                steps.push(json!({"h": h, "withdraw": w, "withdrawal": class, "income": r.income, "base": r.base, "excess": r.excess,
                    "paid": r.paid, "to_reserve": r.over_budget, "g_after": g}));
            }
            out.push(json!({"kind": "fee-excess-trace", "name": "models-v-units", "rule": rule, "k": k_u, "kf_block": kb_u, "af_block": af_u, "steps": steps}));
        }
    }
    // The clear re-arms the canary (SPEC-163): a claim of the replacing system after the clear pauses.
    {
        let mut st = SystemCanaries::default();
        let steps: Vec<Value> = ["A", "releaseA", "A", "B", "releaseB", "B"].iter().map(|&op| {
            let got = match op {
                "A" => st.accept(0).map(|e| format!("{e:?}")).unwrap_or("Invalid".into()),
                "B" => st.accept(1).map(|e| format!("{e:?}")).unwrap_or("Invalid".into()),
                "releaseA" => { st.release(0); "ok".into() }
                _ => { st.release(1); "ok".into() }
            };
            json!({"op": op, "result": got})
        }).collect();
        out.push(json!({"kind": "system-canaries", "name": "released-system-claimed-again", "steps": steps}));
    }
    // The reserve re-armed at each clear (SPEC-164): A fires, the release that confirms and
    // clears A re-arms it before paying the deferred bounty from the free part; B fires; the
    // release that clears B finds the reserve one claim short and its activation funding
    // brings it up to `unfired × BOUNTY_AT_CLAIM`.
    {
        let mut r = CanaryReserve::default();
        let mut steps = Vec::new();
        let mut rec = |r: &CanaryReserve, op: &str, arg: u64, got: Value| {
            steps.push(json!({"op": op, "amount": arg.to_string(), "result": got, "balance": r.balance.to_string(), "unfired": r.unfired, "free": r.free().to_string()}));
        };
        rec(&r, "init", 0, json!(null));
        for (op, arg) in [("claim", BOUNTY_AT_CLAIM), ("rearm", 0), ("deferred", u64::MAX), ("claim", BOUNTY_AT_CLAIM), ("rearm", 0), ("deferred", u64::MAX), ("claim", CANARY_CLAIM_MIN)] {
            let x = match op {
                "claim" => r.pay_claim(arg).map(|v| v.to_string()).unwrap_or_else(|e| format!("{e:?}")),
                "rearm" => r.rearm().to_string(),
                _ => r.pay_deferred(arg).to_string(),
            };
            rec(&r, op, arg, json!(x));
        }
        out.push(json!({"kind": "canary-reserve-rearm", "init": CANARY_RESERVE_INIT.to_string(), "at_claim": BOUNTY_AT_CLAIM.to_string(), "steps": steps}));
    }
}

/// The 0.4.3 vectors (SPEC-170, SPEC-171; model findings M-1, M-2), appended after
/// the vectors 0.4.2 had: the maturity-doubling trigger at its boundaries (the
/// output's own block, the block before, the far end of the trailing window, a
/// queued entry served in a later window) and with the fee excess (excluded since
/// 0.4.3; the 0.4.2 reading given beside it). Every block is listed as runs
/// `[from, to, counted, excess, debited]`: what it counted to `G` (the fee excess
/// included), of that the fee excess, and what it debited from `B`; `B` at the start
/// of a block is `b0` less what earlier blocks debited.
fn safety_vectors_0_4_3(out: &mut Vec<Value>) {
    use crate::safety::*;
    // (name, units, window, permille, exit maturity, b0, per-block (counted, excess, debited), outputs (h, created_by, queued_at))
    type Blocks = Vec<(u64, u64, u64)>;
    let mut traces: Vec<(&str, bool, u32, u64, u32, u64, Blocks, Vec<(u32, &str, Option<u32>)>)> = Vec::new();
    let yec = 100_000_000u64;
    let b0 = RATCHET_C0; // a full pool at activation (21,000 YEC)
    // M-2, the output's own block and the block before: a withdrawal of 1,100 YEC (above 5 % of
    // B) matures in block 10. A second output of block 10 does not see it; an output of block 11
    // does; the trailing window still holds block 10 at block 10 + OUTFLOW_WINDOW, not one later.
    {
        let mut bl: Blocks = vec![(0, 0, 0); 1_200];
        bl[10] = (1_100 * yec, 0, 1_100 * yec);
        let w = OUTFLOW_WINDOW;
        traces.push(("own-block-and-block-before", false, w, MATURITY_DOUBLE_PERMILLE, EXIT_MATURITY, b0, bl,
            vec![(10, "applied", None), (11, "applied", None), (10 + w, "applied", None), (11 + w, "applied", None)]));
    }
    // M-2, a queued entry served in a later window: 1,000 YEC matures at block 10; 2,000 YEC is
    // queued at block 1,000 (G + a > K) and debited then; 600 YEC matures at block 1,100; the
    // entry is served at block 1,152, the next window's first block, where its output is created.
    {
        let (k, _) = outflow_caps(RATCHET_C0);
        assert!(1_000 * yec + 2_000 * yec > k && 1_600 * yec <= k);
        let mut bl: Blocks = vec![(0, 0, 0); 1_160];
        bl[10] = (1_000 * yec, 0, 1_000 * yec);
        bl[1_000] = (0, 0, 2_000 * yec);
        bl[1_100] = (600 * yec, 0, 600 * yec);
        bl[OUTFLOW_WINDOW as usize] = (2_000 * yec, 0, 0);
        traces.push(("queued-entry-served-in-a-later-window", false, OUTFLOW_WINDOW, MATURITY_DOUBLE_PERMILLE, EXIT_MATURITY, b0, bl,
            vec![(OUTFLOW_WINDOW, "served", Some(1_000))]));
    }
    // M-1 at the provisional values: a window of full blocks (§16.2's capacity, 4,345 bundled
    // transfers at BASE_FEE) with no withdrawal; the excess is af a block, counted to G. An
    // output of the next window's first block: 0.4.2 doubled its maturity, 0.4.3 does not.
    {
        let (k, _) = outflow_caps(RATCHET_C0);
        let kb = fee_budget_per_block(fee_budget(k));
        let af = fee_excess_per_block(k);
        let fees = 4_345 * BASE_FEE;
        let mut g = 0u64;
        let mut bl: Blocks = Vec::new();
        for _ in 0..OUTFLOW_WINDOW {
            let r = fee_outflow(fees, &[], kb, af, k, &mut g);
            bl.push((r.excess, r.excess, fees));
        }
        bl.push((0, 0, 0));
        traces.push(("fee-excess-full-window", false, OUTFLOW_WINDOW, MATURITY_DOUBLE_PERMILLE, EXIT_MATURITY, b0, bl,
            vec![(OUTFLOW_WINDOW - 1, "applied", None), (OUTFLOW_WINDOW, "applied", None)]));
    }
    // M-1, the models' trace (`FeeQueue`, units: window 2, permille 50, M 1, B 60): block 0
    // paused; block 1 an honest withdrawal of 1 and fee income 3 (base 1, excess 2); block 2 a
    // withdrawal of 7. Its withdrawals alone (1) are below 50 permille of B = 56.
    traces.push(("models-m1-units", true, 2, 50, 1, 60, vec![(0, 0, 0), (3, 2, 4), (7, 0, 7)], vec![(2, "applied", None)]));

    for (name, units, w, permille, m, b0, bl, outs) in traces {
        let blocks: Vec<BlockOutflow> = bl.iter().map(|&(c, e, _)| BlockOutflow { counted: c, excess: e }).collect();
        let b_at = |h: u32| b0 - bl[..h as usize].iter().map(|x| x.2).sum::<u64>();
        // Runs of equal blocks.
        let mut runs: Vec<Value> = Vec::new();
        let mut i = 0usize;
        while i < bl.len() {
            let mut j = i;
            while j + 1 < bl.len() && bl[j + 1] == bl[i] { j += 1; }
            if bl[i] != (0, 0, 0) {
                runs.push(json!([i, j, bl[i].0.to_string(), bl[i].1.to_string(), bl[i].2.to_string()]));
            }
            i = j + 1;
        }
        let outputs: Vec<Value> = outs.iter().map(|&(h, by, q)| {
            let t = trigger_outflow(&blocks, 0, h, w);
            let t42 = trigger_outflow_0_4_2(&blocks, 0, h, w);
            let to = trigger_outflow_own_block(&blocks, 0, h, w);
            let b = b_at(h);
            let mut o = json!({"h": h, "created_by": by, "b_start": b.to_string(),
                "trigger": t.to_string(), "blocks": maturity_blocks_with(t, b, permille, m),
                "trigger_0_4_2": t42.to_string(), "blocks_0_4_2": maturity_blocks_with(t42, b, permille, m),
                "trigger_own_block": to.to_string(), "blocks_own_block": maturity_blocks_with(to, b, permille, m)});
            if let Some(qh) = q {
                let tq = trigger_outflow(&blocks, 0, qh, w);
                let bq = b_at(qh);
                let mm = o.as_object_mut().unwrap();
                mm.insert("queued_at".into(), json!(qh));
                mm.insert("b_start_when_queued".into(), json!(bq.to_string()));
                mm.insert("trigger_if_created_when_queued".into(), json!(tq.to_string()));
                mm.insert("blocks_if_created_when_queued".into(), json!(maturity_blocks_with(tq, bq, permille, m)));
            }
            o
        }).collect();
        out.push(json!({"kind": "maturity-trigger", "name": name, "units": units, "window": w, "permille": permille, "exit_maturity": m,
            "b0": b0.to_string(), "heights": bl.len(), "runs": runs, "outputs": outputs}));
    }
}

/// The 0.4.1 vectors (SPEC-156 to SPEC-158; models O-5, P-2), appended after the
/// vectors 0.4 had: the block's fee budget at three caps, the models' fee trace
/// under the budget per block, finding O-5's trace (the first miner of a window
/// takes every later miner's fee income under 0.4's window budget, not under
/// 0.4.1's), and finding P-2's trace (a canary pause's cool-down refuses the
/// miners' signal under 0.4, not under 0.4.1), each in the models' units and at
/// the provisional values.
fn safety_vectors_0_4_1(out: &mut Vec<Value>) {
    use crate::safety::*;
    // The block's fee budget (SPEC-156, SPEC-158) and the honest load at which it binds.
    for c in [RATCHET_C0, 2 * RATCHET_C0, RATCHET_CMAX] {
        let (k, _) = outflow_caps(c);
        let kf = fee_budget(k);
        let kb = fee_budget_per_block(kf);
        // Bounded search: the budget binds by n = kb / f * 2 + 2 under the rule (x = 0.98 n f);
        // a rule without a budget (mutation M61) stops at the bound instead of looping for ever.
        // Since 0.4.2 (SPEC-167): also the load paid in full with the excess allowance `af`,
        // the gross cap having room (G = 0 before the block).
        let af = fee_excess_per_block(k);
        let most = |f: u64| (0..=kb / f * 2 + 2).take_while(|&n| fee_outflow_0_4_1(n * f, &[], kb).over_budget == 0).last().unwrap();
        let most_v = |f: u64| (0..=(kb + af) / f * 2 + 2).take_while(|&n| { let mut g = 0; fee_outflow(n * f, &[], kb, af, k, &mut g).over_budget == 0 }).last().unwrap();
        out.push(json!({"kind": "fee-budget", "cap": c.to_string(), "permille": OUTFLOW_FEE_PERMILLE, "k": k.to_string(), "kf": kf.to_string(),
            "kf_block": kb.to_string(), "window_paid_at_most": (kb * OUTFLOW_WINDOW as u64).to_string(),
            "most_transfers_within_budget_at_base_fee": most(BASE_FEE), "most_transfers_within_budget_at_8_base_fee": most(8 * BASE_FEE),
            "excess_permille": OUTFLOW_FEE_EXCESS_PERMILLE, "af_block": af.to_string(), "window_excess_at_most": (af * OUTFLOW_WINDOW as u64).to_string(),
            "most_transfers_paid_in_full_at_base_fee": most_v(BASE_FEE), "most_transfers_paid_in_full_at_8_base_fee": most_v(8 * BASE_FEE),
            "forger_rate_per_window": (k + kf).to_string()}));
    }
    // The models' fee trace under the budget per block (`fees/O-5 fix`, units): K = 2, Ks = 1,
    // Kf = 2 so kf = 1 a block, windows of 2 blocks, M = 2, tau = 1, one unit of fee income
    // per forged transfer, the blocks of `fee-outflow-trace`.
    {
        let (k_u, ks_u, kf_u, wn, m, tau) = (2u64, 1u64, 2u64, 2u32, 2u32, 1u64);
        let kb_u = kf_u / wn as u64;
        let blocks: [&[u64]; 2] = [&[2, 0], &[0, 0]];
        let (mut pend, mut extracted, mut to_reserve, mut g, mut i_) = (Vec::<(u32, u64)>::new(), 0u64, 0u64, 0u64, 0u64);
        let mut steps = Vec::new();
        for (h, txs) in blocks.iter().enumerate() {
            let h = h as u32;
            if h % wn == 0 { g = 0; i_ = 0; }
            let mut pb = 0u64;
            for &a in txs.iter() {
                let x = 1u64.min(kb_u - pb);
                to_reserve += 1 - x;
                pb += x;
                if x > 0 { pend.push((h, x)); }
                let class = if a == 0 { "none" } else if g + a > k_u { "queued" } else if a <= tau && i_ + a <= ks_u { g += a; i_ += a; extracted += a; "immediate" } else { g += a; pend.push((h, a)); "maturing" };
                steps.push(json!({"h": h, "withdraw": a, "fee_to_forger": x, "fee_to_reserve": 1 - x, "class": class}));
            }
        }
        let f = 2u32;
        extracted += pend.iter().filter(|(c, _)| c + m <= f).map(|(_, v)| v).sum::<u64>();
        let voided: u64 = pend.iter().filter(|(c, _)| c + m > f).map(|(_, v)| v).sum();
        let cap = k_u + kf_u;
        out.push(json!({"kind": "fee-outflow-trace", "name": "models-fees-trace-under-0.4.1", "rule": "0.4.1", "units": true,
            "k": k_u, "ks": ks_u, "kf": kf_u, "kf_block": kb_u, "window_blocks": wn, "maturity": m, "tau": tau, "freeze_at": f, "steps": steps,
            "extracted": extracted, "voided": voided, "to_reserve": to_reserve, "window_cap": cap, "within_window_cap": extracted <= cap}));
    }
    // O-5 (SPEC-156): the models' `FeeIncentive` trace (units: Kf = 4, windows of 4 blocks,
    // honest fee income 1 a block, block 0's miner adds 3 of its own), then the same at the
    // provisional values (honest load 100 transfers a block at BASE_FEE; block 0's miner adds
    // its own transfers whose income reaches Kf). A block is short when it is paid less than
    // min(x, kf), the share the budget per block gives it.
    let units = (4u64, 4u32, 1u64, 3u64);
    let (k0, _) = outflow_caps(RATCHET_C0);
    let kf0 = fee_budget(k0);
    let honest0 = 100 * BASE_FEE - 100 * BASE_FEE * CANARY_RESERVE_PERMILLE / 1000;
    let own0 = kf0 - honest0 + 1;
    for (name, (kf, wn, honest, own)) in [("models-o5-units", units), ("provisional-values-at-c0", (kf0, OUTFLOW_WINDOW, honest0, own0))] {
        for rule in ["0.4", "0.4.1"] {
            let kb = kf / wn as u64;
            let (mut fw, mut short, mut first_paid, mut paid_after_first) = (0u64, 0u32, 0u64, 0u64);
            for b in 0..wn {
                let x = honest + if b == 0 { own } else { 0 };
                let p = if rule == "0.4" { fee_paid_0_4(x, kf, fw) } else { x.min(kb) };
                fw += p;
                if p < x.min(kb) { short += 1; }
                if b == 0 { first_paid = p } else { paid_after_first += p }
            }
            out.push(json!({"kind": "fee-budget-trace", "name": name, "rule": rule, "units": name == "models-o5-units", "kf": kf.to_string(), "kf_block": kb.to_string(),
                "blocks": wn, "honest_income_per_block": honest.to_string(), "own_income_block_0": own.to_string(),
                "paid_block_0": first_paid.to_string(), "paid_blocks_after_0": paid_after_first.to_string(), "blocks_short": short,
                "every_miner_paid_its_share": short == 0}));
        }
    }
    // P-2 (SPEC-157): the models' trace (units: P = 2, C = 2; block 0 the held system A claim,
    // the miners signal at block 3), then at the provisional values through `Pause` (claim at
    // 100, the miners signal at the pause's end, 1,253; and a canary claim during a pause the
    // miners started, which keeps their cool-down under 0.4.1).
    for rule in ["0.4", "0.4.1"] {
        let (p_u, c_u) = (2u32, 2u32);
        let (mut end, mut cool) = (0u32, 0u32);
        let mut steps = Vec::new();
        for (h, op) in [(0u32, "claim-a"), (3, "signal")] {
            let accepted = if op == "claim-a" {
                end = end.max(h + p_u + 1);
                if rule == "0.4" { cool = end + c_u; }
                true
            } else if h < end || h >= cool {
                end = h + p_u; cool = end + c_u; true
            } else { false };
            steps.push(json!({"h": h, "op": op, "accepted": accepted, "end": end, "cool_end": cool}));
        }
        out.push(json!({"kind": "pause-canary-trace", "name": "models-p2-units", "rule": rule, "units": true, "pause_blocks": p_u, "cooldown": c_u, "steps": steps}));
        for (name, ops) in [("claim-then-signal-at-c0", vec![(100u32, "claim-a"), (100 + PAUSE_BLOCKS + 1, "signal")]),
            ("signal-then-claim-at-c0", vec![(0, "signal"), (1_000, "claim-a"), (2_153, "signal"), (2_304, "signal")])] {
            let mut st = Pause::default();
            let steps: Vec<Value> = ops.iter().map(|&(h, op)| {
                let accepted = if op == "claim-a" {
                    if rule == "0.4" { st.canary_0_4(h) } else { st.canary(h) }
                    true
                } else {
                    let ok = st.signal_accepted(h);
                    st.step(h, HALT_SIGNAL_NEED);
                    ok
                };
                json!({"h": h, "op": op, "accepted": accepted, "end": st.end, "cool_end": st.cool_end})
            }).collect();
            out.push(json!({"kind": "pause-canary-trace", "name": name, "rule": rule, "units": false, "pause_blocks": PAUSE_BLOCKS, "cooldown": PAUSE_COOLDOWN, "steps": steps}));
        }
    }
}

/// One `extraction-bound` vector (§13.3.5, SPEC-101, SPEC-128) with `h_act = 0`.
fn extraction_bound_vector(out: &mut Vec<Value>, a: u32, e: u32, phi: u64, fired: bool) {
    use crate::safety::*;
    let h_act = 0u32;
    let k_of = |w: u32| outflow_caps(ratchet_cap(h_act + w * OUTFLOW_WINDOW, h_act, RATCHET_C0, RATCHET_P, RATCHET_CMAX, None));
    let e_last = e.checked_sub(EXIT_MATURITY);
    let e_m = e_last.map_or(a, |x| (e + 1).min(x + 1));
    let b = extraction_bound(a, e, e_last, h_act, &k_of, fired);
    let b034 = extraction_bound_0_3_4(a, e, e_last, h_act, &k_of, phi, fired);
    let b033 = extraction_bound_0_3_3(a, e, e.checked_sub(EXIT_MATURITY + 1), h_act, &k_of, phi);
    let nw = |x: u32| if x > a { outflow_window(x - 1, h_act) - outflow_window(a, h_act) + 1 } else { 0 };
    let (k0, ks0) = k_of(outflow_window(a, h_act));
    let single = ks0 as u128 * nw(e + 1) as u128 + (k0 - ks0) as u128 * nw(e_m) as u128 + phi as u128 * e_m.saturating_sub(a) as u128
        + if fired { BOUNTY_AT_CLAIM as u128 } else { 0 };
    out.push(json!({"kind": "extraction-bound", "h_act": h_act, "a": a, "e": e, "e_last_matured": e_last, "e_m": e_m, "phi": phi.to_string(),
        "funded_note_fired": fired, "fee_term": fee_term(a, e_m, h_act, &k_of).to_string(), "bound": b.to_string(), "bound_0_3_4": b034.to_string(),
        "bound_0_3_3": b033.to_string(), "single_window_k_bound": single.to_string()}));
}

/// The 0.3.4 vectors (SPEC-127 to SPEC-131): the three traces of the models'
/// findings K-2, O-3 and I-2, each under 0.3.3's rule (negative) and under the
/// fixed rule (positive), the over-claim with the unspent funded note, and the
/// incentive region of I-3 at the provisional values and at the calibration
/// point the models checked. Appended after the vectors 0.3.3 already had.
fn safety_vectors_0_3_4(out: &mut Vec<Value>) {
    use crate::safety::*;
    // K-2 (SPEC-127): the funded note fired alone. Alice deposits H; the forger spends
    // the funded note (exempt withdrawal BOUNTY_AT_CLAIM, output note CANARY_VALUE -
    // BOUNTY_AT_CLAIM, no forged value) and freezes the pool. Under 0.3.3 (B without the
    // note's value) the honest holder pays for both; under 0.3.4 she loses nothing.
    let h_dep = 150_000_000_000u64;
    let hf = 1_000u32;
    let z = hf - ANCHOR_WINDOW;
    for (rule, b0) in [("0.3.3", 0u64), ("0.3.4", pool_balance_at_activation())] {
        for (seniority, created) in [("alice-senior", 10u32), ("alice-junior", hf - 50)] {
            for forger_claims in [true, false] {
                let mut steps = Vec::new();
                let (mut notes, mut bal) = (CANARY_VALUE as u128, b0 as u128);
                steps.push(json!({"op": "activation", "notes": notes.to_string(), "balance": bal.to_string()}));
                notes += h_dep as u128; bal += h_dep as u128;
                steps.push(json!({"op": "deposit", "h": created, "amount": h_dep.to_string(), "notes": notes.to_string(), "balance": bal.to_string()}));
                let rest = CANARY_VALUE - BOUNTY_AT_CLAIM;
                notes = notes - CANARY_VALUE as u128 + rest as u128; bal -= BOUNTY_AT_CLAIM as u128;
                steps.push(json!({"op": "funded-note-spend", "h": hf, "exempt_withdrawal": BOUNTY_AT_CLAIM.to_string(), "output_note": rest.to_string(),
                    "notes": notes.to_string(), "balance": bal.to_string()}));
                let mut claims = vec![FrozenClaim { value: h_dep, created, late: false }];
                if forger_claims { claims.push(FrozenClaim { value: rest, created: hf, late: false }); }
                let (paid, r, _) = settle_frozen(bal as u64, z, &claims);
                out.push(json!({"kind": "funded-note-firing", "name": format!("{rule}-{seniority}-{}", if forger_claims { "forger-claims" } else { "forger-does-not-claim" }),
                    "rule": rule, "balance_at_activation": b0.to_string(), "freeze_height": hf, "cutoff": z, "steps": steps,
                    "pool_holds_every_note": notes == bal,
                    "claims": claims.iter().map(|c| json!([c.value.to_string(), c.created, c.late])).collect::<Vec<_>>(),
                    "paid": paid.iter().map(|x| x.to_string()).collect::<Vec<_>>(), "rest": r.to_string(),
                    "alice_loss": (h_dep - paid[0]).to_string()}));
            }
        }
    }
    // The extraction bound with the funded note fired (SPEC-128): the exempt withdrawal counts.
    for (a, e) in [(10u32, 3 * OUTFLOW_WINDOW + 10), (2 * OUTFLOW_WINDOW, 2 * OUTFLOW_WINDOW)] {
        extraction_bound_vector(out, a, e, 0, true);
    }
    // O-3 (SPEC-128): what a forger extracts when the freeze comes from a transaction of
    // block E, against the bound as 0.3.4 writes it and as 0.3.3 wrote it.
    {
        let h_act = 0u32;
        let k_of = |w: u32| outflow_caps(ratchet_cap(h_act + w * OUTFLOW_WINDOW, h_act, RATCHET_C0, RATCHET_P, RATCHET_CMAX, None));
        for (name, maturing) in [("same-block-freeze", false), ("maturity-ending-in-the-freezing-block", true)] {
            let a = 2 * OUTFLOW_WINDOW;
            let e = if maturing { a + EXIT_MATURITY } else { a };
            let mut steps = Vec::new();
            let mut extracted = 0u128;
            let mut pending: Option<(u32, u64)> = None;
            for h in [a, e] {
                if h == e && h != a {
                    if let Some((ready, v)) = pending.take() {
                        assert_eq!(ready, h);
                        extracted += v as u128;
                        steps.push(json!({"h": h, "op": "spend-matured", "amount": v.to_string()}));
                    }
                }
                if h == a || h != e || maturing {
                    let (k, ks) = k_of(outflow_window(h, h_act));
                    let (mut g, mut i) = (0u64, 0u64);
                    while i < ks {
                        let amt = SMALL_WITHDRAWAL_MAX.min(ks - i);
                        let class = classify_withdrawal(amt, g, i, k, ks, SMALL_WITHDRAWAL_MAX);
                        assert_eq!(class, Outflow::Immediate);
                        g += amt; i += amt; extracted += amt as u128;
                        steps.push(json!({"h": h, "op": "withdraw", "amount": amt.to_string(), "class": format!("{class:?}")}));
                    }
                    if maturing && h == a {
                        let amt = k - g;
                        let class = classify_withdrawal(amt, g, i, k, ks, SMALL_WITHDRAWAL_MAX);
                        assert_eq!(class, Outflow::Maturing);
                        let ready = mature_at(h, EXIT_MATURITY, &|_| false);
                        pending = Some((ready, amt));
                        steps.push(json!({"h": h, "op": "withdraw", "amount": amt.to_string(), "class": format!("{class:?}"), "spendable_from": ready}));
                    }
                }
                if h == e {
                    extracted += BOUNTY_AT_CLAIM as u128;
                    steps.push(json!({"h": h, "op": "funded-note-spend", "amount": BOUNTY_AT_CLAIM.to_string(), "class": "Exempt"}));
                    break;
                }
            }
            let e_last = e.checked_sub(EXIT_MATURITY);
            let b = extraction_bound(a, e, e_last, h_act, &k_of, true);
            let b034 = extraction_bound_0_3_4(a, e, e_last, h_act, &k_of, 0, true);
            let b033 = extraction_bound_0_3_3(a, e, e.checked_sub(EXIT_MATURITY + 1), h_act, &k_of, 0);
            // The trace has no fee income: it attains the bound's withdrawal part (0.3.4's form at phi = 0) exactly.
            assert_eq!(extracted, b034);
            out.push(json!({"kind": "extraction-trace", "name": name, "h_act": h_act, "a": a, "e": e, "e_last_matured": e_last, "steps": steps,
                "extracted": extracted.to_string(), "bound": b.to_string(), "bound_0_3_4": b034.to_string(), "bound_0_3_3": b033.to_string(),
                "within_bound": extracted <= b, "within_bound_0_3_3": extracted <= b033}));
        }
    }
    // I-2 (SPEC-129): steal T, then fire the canary root, against firing at once, with the
    // sources outside the pool at their activation value and every honest claim made
    // (remainder 0), as in the Horizon model; under 0.3.3's order and under 0.3.4's.
    {
        let a0 = bounty_sources_at_activation();
        for (name, cap, t) in [("cap-2c0-theft-tau", 2 * RATCHET_C0, SMALL_WITHDRAWAL_MAX as u128), ("cap-2c0-theft-1-yec", 2 * RATCHET_C0, 100_000_000),
            ("cap-2c0-theft-near-the-gap", 2 * RATCHET_C0, 52_000_000_000), ("cap-2c0-theft-past-the-gap", 2 * RATCHET_C0, 60_000_000_000),
            ("cap-c0-sources-hold", RATCHET_C0, SMALL_WITHDRAWAL_MAX as u128)] {
            let e0 = bounty_entitlement(cap, BOUNTY_FREEZE_PERMILLE, BOUNTY_MIN);
            let at_once = finder_payoff(0, 0, e0, BOUNTY_AT_CLAIM, BOUNTY_NET_LAMBDA, a0 as u128);
            let e = bounty_entitlement(cap - t as u64, BOUNTY_FREEZE_PERMILLE, BOUNTY_MIN);
            let p033 = finder_payoff_netted_first(t, t, e, BOUNTY_AT_CLAIM, BOUNTY_NET_LAMBDA, a0 as u128);
            let p = finder_payoff(t, t, e, BOUNTY_AT_CLAIM, BOUNTY_NET_LAMBDA, a0 as u128);
            out.push(json!({"kind": "bounty-netting-trace", "name": name, "pool": cap.to_string(), "sources": a0.to_string(), "at_claim": BOUNTY_AT_CLAIM.to_string(),
                "lambda": BOUNTY_NET_LAMBDA, "entitlement_at_once": e0.to_string(), "fire_at_once": at_once.to_string(), "stolen": t.to_string(),
                "entitlement_after_theft": e.to_string(), "measured_over_claim": t.to_string(), "payoff_0_3_3": p033.to_string(), "payoff": p.to_string(),
                "steal_then_fire_beats_firing_at_once_0_3_3": p033 > at_once, "steal_then_fire_beats_firing_at_once": p > at_once}));
        }
    }
    // A settlement whose sources hold less than the bounty claims (SPEC-129): 0.3.3 paid
    // 5, netting the over-claim against value the sources could not pay; 0.3.4 pays 1.
    {
        let claims = [FrozenClaim { value: 3, created: 0, late: false }, FrozenClaim { value: 6, created: 2, late: false }];
        let (bal, cut, bounty_claims, outside) = (7u64, 5u32, vec![10u64], 5u64);
        let (paid, rest, over) = settle_frozen(bal, cut, &claims);
        let bounty = bounty_shares(&bounty_claims, over, BOUNTY_NET_LAMBDA, outside as u128 + rest as u128);
        out.push(json!({"kind": "settlement", "name": "sources-short-of-the-bounty-claims", "balance": bal.to_string(), "cutoff": cut,
            "claims": claims.iter().map(|c| json!([c.value.to_string(), c.created, c.late])).collect::<Vec<_>>(),
            "bounty_claims": bounty_claims.iter().map(|x| x.to_string()).collect::<Vec<_>>(), "outside": outside.to_string(), "lambda": BOUNTY_NET_LAMBDA,
            "paid": paid.iter().map(|x| x.to_string()).collect::<Vec<_>>(), "rest": rest.to_string(), "over_claim": over.to_string(),
            "bounty": bounty.iter().map(|x| x.to_string()).collect::<Vec<_>>()}));
    }
    // SPEC-131: the unspent funded note counts in the over-claim. Honest value C0, the note
    // unspent (its value in B since SPEC-127), theft T before the canary root fires.
    for (name, v, bf, unspent) in [("note-spent-solvent", 10u128, 10u64, false), ("note-spent-short", 12, 10, false),
        ("note-unspent-solvent", RATCHET_C0 as u128, RATCHET_C0 + CANARY_VALUE, true), ("note-unspent-short", RATCHET_C0 as u128, RATCHET_C0 + CANARY_VALUE - 1, true),
        ("note-unspent-empty-pool", 0, CANARY_VALUE, true)] {
        out.push(json!({"kind": "over-claim", "name": name, "total_face": v.to_string(), "balance_at_freeze": bf.to_string(), "funded_note_unspent": unspent,
            "over_claim": over_claim(v, bf, unspent).to_string(), "over_claim_without_the_note": v.saturating_sub(bf as u128).to_string()}));
    }
    {
        let a0 = bounty_sources_at_activation();
        let honest = RATCHET_C0;
        let b0 = honest + pool_balance_at_activation();
        let e0 = bounty_entitlement(b0, BOUNTY_FREEZE_PERMILLE, BOUNTY_MIN);
        let at_once = finder_payoff(0, 0, e0, BOUNTY_AT_CLAIM, BOUNTY_NET_LAMBDA, a0 as u128 + CANARY_VALUE as u128);
        for t in [1_000_000_000u64, 50_000_000_000, CANARY_VALUE] {
            let bf = b0 - t;
            let r = bf - honest;
            let e = bounty_entitlement(bf, BOUNTY_FREEZE_PERMILLE, BOUNTY_MIN);
            let o_without = over_claim(honest as u128, bf, false);
            let o = over_claim(honest as u128, bf, true);
            let p_without = finder_payoff(t as u128, o_without, e, BOUNTY_AT_CLAIM, BOUNTY_NET_LAMBDA, a0 as u128 + r as u128);
            let p = finder_payoff(t as u128, o, e, BOUNTY_AT_CLAIM, BOUNTY_NET_LAMBDA, a0 as u128 + r as u128);
            out.push(json!({"kind": "canary-value-masking", "name": format!("theft-{t}"), "honest_value": honest.to_string(), "balance_at_freeze": bf.to_string(),
                "sources": a0.to_string(), "remainder": r.to_string(), "stolen": t.to_string(), "fire_at_once": at_once.to_string(),
                "over_claim_without_the_note": o_without.to_string(), "over_claim": o.to_string(),
                "payoff_without_the_note": p_without.to_string(), "payoff": p.to_string(),
                "steal_then_fire_beats_firing_at_once_without_the_note": p_without > at_once, "steal_then_fire_beats_firing_at_once": p > at_once}));
        }
    }
    // I-3 (SPEC-130): the incentive region at the provisional values and at the
    // calibration point the Horizon model checked (informative).
    let prov = RegionParams::provisional();
    let cal = RegionParams { kp: 20, ip: 250, sp: 150, m: 2, lambda: 2 };
    let a0 = bounty_sources_at_activation();
    let c0 = RATCHET_C0;
    let pct = |c: u64, p: u64| (c as u128 * p as u128 / 1000) as u64;
    for (name, params, cap, pool, n, l, src) in [
        ("provisional-c0-full-one-window", prov, c0, c0, 1u32, 0u64, a0),
        ("provisional-c0-full-two-windows", prov, c0, c0, 2, 0, a0),
        ("provisional-c0-pool-20-percent-floor-covers", prov, c0, pct(c0, 200), 1, 0, a0),
        ("provisional-2c0-full-one-window", prov, 2 * c0, 2 * c0, 1, 0, a0),
        ("provisional-2c0-pool-32-percent", prov, 2 * c0, pct(2 * c0, 320), 1, 0, a0),
        ("provisional-2c0-pool-30-percent", prov, 2 * c0, pct(2 * c0, 300), 1, 0, a0),
        ("provisional-2c0-pool-20-percent", prov, 2 * c0, pct(2 * c0, 200), 1, 0, a0),
        ("provisional-4.7c0-full-one-window", prov, pct(c0, 4700), pct(c0, 4700), 1, 0, a0),
        ("provisional-5c0-full-sources-short", prov, 5 * c0, 5 * c0, 1, 0, a0),
        ("provisional-64c0-full-sources-short", prov, RATCHET_CMAX, RATCHET_CMAX, 1, 0, a0),
        ("provisional-c0-full-unclaimed-5e9", prov, c0, c0, 1, 5_000_000_000, a0),
        ("provisional-c0-full-lambda-0", RegionParams { lambda: 0, ..prov }, c0, c0, 1, 0, a0),
        ("calibrated-example-c0-full-six-windows", cal, c0, c0, 6, 0, pct(c0, 350)),
        ("calibrated-example-c0-pool-50-percent-six-windows", cal, c0, pct(c0, 500), 6, 0, pct(c0, 350)),
    ] {
        let r = incentive_region(cap, pool, n, l, src, params);
        out.push(json!({"kind": "incentive-region", "name": name, "outflow_cap_permille": params.kp, "outflow_immediate_permille": params.ip,
            "bounty_freeze_permille": params.sp, "maturity_windows": params.m, "lambda": params.lambda, "bounty_min": BOUNTY_MIN.to_string(),
            "at_claim": BOUNTY_AT_CLAIM.to_string(), "cap": cap.to_string(), "pool": pool.to_string(), "windows": n, "unclaimed": l.to_string(),
            "sources": src.to_string(), "q": r.q.to_string(), "entitlement": r.entitlement.to_string(), "d": r.d.to_string(),
            "r1": r.r1, "r2": r.r2, "r3": r.r3, "firing_at_once_dominates": r.holds()}));
    }
}

// ------------------------------------------------- Falcon coverage set (0.2.2)

/// What one coverage candidate exercises: the target names it hits and the
/// extreme values it reaches.
#[derive(Clone, Debug, Default)]
pub struct Coverage {
    pub hits: std::collections::BTreeSet<String>,
    pub s2: (i64, i64),
    pub s1: (i64, i64),
    pub k: (i64, i64),
    pub norm: u64,
    /// Index `u` of the draw that gave the 512th accepted value.
    pub last_draw: usize,
    pub rejected: usize,
}

/// Boundary values of the mod-12289 quantities: 0, 1, 2, around q/2
/// (6143, 6144, 6145, 6146) and q − 2, q − 1.
const COV_VALUES: [i64; 9] = [0, 1, 2, 6143, 6144, 6145, 6146, 12287, 12288];
/// Draw values `t_u`: 0, the largest accepted (5q − 1), the smallest rejected
/// (5q) and the largest (2^16 − 1); and the first value of each residue band.
const COV_DRAWS: [i64; 8] = [0, 12289, 24578, 36867, 49156, 61444, 61445, 65535];

/// The coverage targets, in a fixed order.
pub fn coverage_targets() -> Vec<String> {
    let mut t = Vec::new();
    for v in COV_VALUES {
        t.push(format!("h={v}"));
    }
    for v in COV_VALUES {
        t.push(format!("c={v}"));
    }
    for v in COV_DRAWS {
        t.push(format!("t={v}"));
    }
    for v in [-1, 0, 1] {
        t.push(format!("s2={v}"));
        t.push(format!("s1={v}"));
    }
    t.push("k=0".into());
    t
}

/// Candidate `(key, msg)`: key from seed `falcon-cov-key`/`key`, message
/// `sig_digest(falcon-cov-th / 1000·key + msg)`, signed by `yugen-falcon`.
pub fn coverage_candidate(key: u32, msg: u32) -> (Value, Coverage) {
    let mut signer = Signer::from_seed(&b32("falcon-cov-key", key));
    let pk = signer.public_key();
    let h = falcon::pk_decode(&pk).unwrap();
    // The digest of a 32-byte test string, as in 0.3: the set covers F1 to F5,
    // which do not depend on how `m` was made, so 0.4 keeps it byte for byte.
    let th = b32("falcon-cov-th", key * 1000 + msg);
    let m = yugen_falcon::message_digest(&th, falcon::TRANSFER_CONTEXT).unwrap();
    let sig = signer.sign_digest(&m);
    let dec = falcon::sig_decode(&sig).unwrap();
    assert!(SpecVerifier.verify(&pk, &m, &sig) && YugenFalconVerifier.verify(&pk, &m, &sig));
    let q = FALCON_Q as i64;
    // F2, with the draws recorded.
    let mut z = vec![0u8; 2 * HTP_SAMPLES];
    shake256(&[&dec.nonce, &m], &mut z);
    let mut c = Vec::new();
    let mut cov = Coverage::default();
    for u in 0..HTP_SAMPLES {
        let t = 256 * z[2 * u] as i64 + z[2 * u + 1] as i64;
        if COV_DRAWS.contains(&t) {
            cov.hits.insert(format!("t={t}"));
        }
        if t < 5 * q {
            c.push(t % q);
            if c.len() == FALCON_N {
                cov.last_draw = u;
                break;
            }
        } else {
            cov.rejected += 1;
        }
    }
    assert_eq!(c, falcon::hash_to_point(&dec.nonce, &m).unwrap().iter().map(|&x| x as i64).collect::<Vec<_>>());
    // F4 over the integers, with s1 the centred residue and k the quotient.
    let mut prod = vec![0i64; FALCON_N];
    for a in 0..FALCON_N {
        for b in 0..FALCON_N {
            let t = dec.s2[a] as i64 * h[b] as i64;
            if a + b < FALCON_N { prod[a + b] += t } else { prod[a + b - FALCON_N] -= t }
        }
    }
    let (mut s1, mut k) = (Vec::new(), Vec::new());
    for t in 0..FALCON_N {
        let mut x = (c[t] - prod[t]).rem_euclid(q);
        if x > q / 2 {
            x -= q;
        }
        let kt = (c[t] - prod[t] - x) / q;
        assert_eq!(c[t] - prod[t] - x, q * kt);
        s1.push(x);
        k.push(kt);
    }
    cov.norm = (0..FALCON_N).map(|t| (s1[t] * s1[t] + dec.s2[t] as i64 * dec.s2[t] as i64) as u64).sum();
    assert!(cov.norm <= FALCON_BOUND);
    let s2: Vec<i64> = dec.s2.iter().map(|&x| x as i64).collect();
    let mm = |v: &[i64]| (*v.iter().min().unwrap(), *v.iter().max().unwrap());
    (cov.s2, cov.s1, cov.k) = (mm(&s2), mm(&s1), mm(&k));
    for v in COV_VALUES {
        if h.iter().any(|&x| x as i64 == v) {
            cov.hits.insert(format!("h={v}"));
        }
        if c.contains(&v) {
            cov.hits.insert(format!("c={v}"));
        }
    }
    for v in [-1, 0, 1] {
        if s2.contains(&v) {
            cov.hits.insert(format!("s2={v}"));
        }
        if s1.contains(&v) {
            cov.hits.insert(format!("s1={v}"));
        }
    }
    if k.contains(&0) {
        cov.hits.insert("k=0".into());
    }
    let le16 = |v: &[i64]| hx(&v.iter().flat_map(|&x| (x as i16).to_le_bytes()).collect::<Vec<u8>>());
    let le32 = |v: &[i64]| hx(&v.iter().flat_map(|&x| (x as i32).to_le_bytes()).collect::<Vec<u8>>());
    let j = json!({
        "kind": "coverage", "key_index": key, "message_index": msg,
        "pk": hx(&pk), "transfer_hash": hx(&th), "sig_digest": hx(&m), "signature": hx(&sig),
        "nonce": hx(&dec.nonce), "s2_le16": le16(&s2), "hash_to_point_le16": le16(&c),
        "s1_le16": le16(&s1), "k_le32": le32(&k), "norm": cov.norm.to_string(),
        "last_accepted_draw": cov.last_draw, "rejected_draws": cov.rejected,
        "hits": cov.hits.iter().cloned().collect::<Vec<_>>(),
    });
    (j, cov)
}

/// The coverage set: `(key, message)` indices chosen by
/// `tests/falcon_coverage_search.rs` (greedy cover of `coverage_targets`, then
/// the candidates with the largest |s2|, |s1|, |k|, norm and last accepted draw).
pub const FALCON_COVERAGE: &[(u32, u32)] = &[
    (288, 7), (190, 3), (88, 4), (132, 1), (13, 4), (17, 5), (128, 1), (2, 0), (6, 0), (34, 2), (42, 7),
    (199, 6), (270, 4), (43, 4), (208, 0), (136, 3),
];

fn v_falcon_coverage() -> Value {
    let mut out = Vec::new();
    let mut hits = std::collections::BTreeSet::new();
    let (mut s2, mut s1, mut k, mut norm, mut last, mut rej) = ((0i64, 0i64), (0i64, 0i64), (0i64, 0i64), 0u64, 0usize, 0usize);
    let (mut hv, mut cv) = (std::collections::BTreeSet::new(), std::collections::BTreeSet::new());
    for &(key, msg) in FALCON_COVERAGE {
        let (j, cov) = coverage_candidate(key, msg);
        hits.extend(cov.hits.iter().cloned());
        s2 = (s2.0.min(cov.s2.0), s2.1.max(cov.s2.1));
        s1 = (s1.0.min(cov.s1.0), s1.1.max(cov.s1.1));
        k = (k.0.min(cov.k.0), k.1.max(cov.k.1));
        norm = norm.max(cov.norm);
        last = last.max(cov.last_draw);
        rej = rej.max(cov.rejected);
        let h = falcon::pk_decode(&hex::decode(j["pk"].as_str().unwrap()).unwrap()).unwrap();
        hv.extend(h);
        let cb = hex::decode(j["hash_to_point_le16"].as_str().unwrap()).unwrap();
        cv.extend(cb.chunks(2).map(|x| u16::from_le_bytes([x[0], x[1]])));
        out.push(j);
    }
    let targets = coverage_targets();
    let missing: Vec<&String> = targets.iter().filter(|t| !hits.contains(*t)).collect();
    assert!(missing.is_empty(), "coverage set misses {missing:?}");
    out.push(json!({
        "kind": "coverage-summary",
        "signatures": FALCON_COVERAGE.len(),
        "targets_hit": targets,
        "distinct_h_values": hv.len(), "distinct_c_values": cv.len(), "q": FALCON_Q,
        "s2_range": [s2.0, s2.1], "s1_range": [s1.0, s1.1], "k_range": [k.0, k.1],
        "largest_norm": norm.to_string(), "norm_bound": FALCON_BOUND.to_string(),
        "latest_512th_accepted_draw": last, "most_rejected_draws": rej,
        "not_reachable_by_valid_signatures": [
            "s2 = ±2047 and s1 = ±6144: the norm bound admits them, an honest signer's distribution does not produce them; the statement vectors sig-s2-2047 and sig-s2-minus-2047 reach the F3 boundary as F5 failures",
            "F2 with fewer than 512 accepted draws: probability below 2^-178"
        ],
    }));
    file_at("0.3.2", "Falcon-512 table coverage: valid signatures with boundary values of h, c, t, s1, s2", "11.4", out)
}

pub fn all() -> BTreeMap<&'static str, Value> {
    let (t, s, pc) = v_transfer_and_statement();
    BTreeMap::from([
        ("hash.json", v_hash()),
        ("keys.json", v_keys()),
        ("auth.json", v_auth()),
        ("note.json", v_note()),
        ("tree.json", v_tree()),
        ("canary.json", v_canary()),
        ("transfer.json", t),
        ("statement.json", s),
        ("statement_t1b.json", v_statement_t1b()),
        ("prechecks.json", pc),
        ("tags.json", v_tags()),
        ("anchor.json", v_anchor()),
        ("request.json", v_request()),
        ("package.json", v_package()),
        ("address.json", v_address()),
        ("exit.json", v_exit()),
        ("exit_rules.json", v_exit_rules()),
        ("falcon.json", v_falcon()),
        ("falcon_coverage.json", v_falcon_coverage()),
        ("registry.json", v_registry()),
        ("safety.json", v_safety()),
        ("bundle.json", crate::vectors_bundle::v_bundle()),
        ("bundle_rules.json", crate::vectors_bundle::v_bundle_rules()),
        ("host_index.json", crate::vectors_bundle::v_host_index()),
        ("coinbase.json", crate::vectors_bundle::v_coinbase()),
        ("weight.json", crate::vectors_bundle::v_weight()),
    ])
}

pub fn render(v: &Value) -> String {
    let mut s = serde_json::to_string_pretty(v).unwrap();
    s.push('\n');
    s
}

/// O-4 (0.4, SPEC-148) as 0.4.1 restates it (SPEC-156, O-5; SPEC-158): the fee
/// outflow of §13.3.3 and §13.3.5 with the block's budget `kf = floor(Kf /
/// OUTFLOW_WINDOW)`. Single blocks at the provisional values, one window of
/// honest blocks at the capacity of §16.2 paying `BASE_FEE` each (with what 0.4's
/// window counter paid, for comparison), and the models' trace (`yugen-models`
/// `fees`, units) under 0.3.4's rule and under 0.4's.
fn fee_outflow_vectors(out: &mut Vec<Value>) {
    use crate::safety::*;
    let (k, _) = outflow_caps(RATCHET_C0);
    let kf = fee_budget(k);
    let kb = fee_budget_per_block(kf);
    let af = fee_excess_per_block(k);
    let cases: [(&str, u64, Vec<u64>); 6] = [
        ("within-budget", 1_000_000, vec![400_000, 90_000]),
        ("budget-binds", 10_000_000_000, vec![4_900_000_000]),
        ("budget-binds-two-hosts", 10_000_000_000, vec![4_900_000_000, 0]),
        ("no-fees", 0, vec![]),
        ("rounding-to-the-miner", 3 * kb / 2 + 7, vec![kb / 3, kb / 3]),
        ("hosts-at-the-share-limit", 2 * kb, vec![kb - kb / 50]),
    ];
    for (name, fees, owed) in cases {
        // Since 0.4.2 (SPEC-167): at the window's first block (G = 0), so the excess has room.
        let mut g = 0u64;
        let r = fee_outflow(fees, &owed, kb, af, k, &mut g);
        assert_eq!(r.paid + r.over_budget, r.income);
        assert_eq!(r.miner + r.hosts.iter().sum::<u64>(), r.paid);
        out.push(json!({"kind": "fee-outflow", "name": name, "k": k.to_string(), "kf": kf.to_string(), "kf_block": kb.to_string(), "fees": fees.to_string(),
            "owed": owed.iter().map(|x| x.to_string()).collect::<Vec<_>>(), "af_block": af.to_string(), "g_before": "0",
            "base": r.base.to_string(), "excess": r.excess.to_string(), "g_after": g.to_string(),
            "reserve_share": r.reserve_share.to_string(), "income": r.income.to_string(), "paid": r.paid.to_string(),
            "hosts": r.hosts.iter().map(|x| x.to_string()).collect::<Vec<_>>(), "miner": r.miner.to_string(),
            "over_budget": r.over_budget.to_string()}));
    }
    // One window of full blocks (4,345 bundled transfers at BASE_FEE, §16.2's capacity),
    // and the thresholds of §13.3.5: 581 and 582 a block at BASE_FEE, 72 and 73 at 8 x BASE_FEE.
    for (name, n, fee) in [("capacity-at-base-fee-at-c0", 4_345u64, BASE_FEE), ("581-at-base-fee-at-c0", 581, BASE_FEE),
        ("582-at-base-fee-at-c0", 582, BASE_FEE), ("72-at-8-base-fee-at-c0", 72, 8 * BASE_FEE), ("73-at-8-base-fee-at-c0", 73, 8 * BASE_FEE)] {
        let per_block = n * fee;
        let (mut paid, mut over, mut first_short) = (0u64, 0u64, None);
        let (mut paid04, mut first04) = (0u64, None);
        let (mut paid041, mut first041, mut g) = (0u64, None, 0u64);
        for b in 0..OUTFLOW_WINDOW {
            // 0.4.2 (SPEC-167): no withdrawals in this window, so G holds the excess only.
            let r = fee_outflow(per_block, &[], kb, af, k, &mut g);
            let r041 = fee_outflow_0_4_1(per_block, &[], kb);
            if r041.paid < r041.income && first041.is_none() {
                first041 = Some(b);
            }
            paid041 += r041.paid;
            if r.paid < r.income && first_short.is_none() {
                first_short = Some(b);
            }
            paid += r.paid;
            over += r.over_budget;
            let p04 = fee_paid_0_4(r.income, kf, paid04);
            if p04 < r.income && first04.is_none() {
                first04 = Some(b);
            }
            paid04 += p04;
        }
        out.push(json!({"kind": "fee-outflow-window", "name": name, "k": k.to_string(), "kf": kf.to_string(), "kf_block": kb.to_string(), "blocks": OUTFLOW_WINDOW,
            "transfers_per_block": n, "fee_per_transfer": fee.to_string(),
            "fees_per_block": per_block.to_string(), "paid_in_window": paid.to_string(), "to_reserve_over_budget": over.to_string(),
            "first_block_over_budget": first_short, "af_block": af.to_string(), "excess_in_window": g.to_string(),
            "paid_in_window_0_4_1": paid041.to_string(), "first_block_over_budget_0_4_1": first041,
            "paid_in_window_0_4": paid04.to_string(), "first_block_over_budget_0_4": first04}));
    }
    // The models' trace (`fees/spec 0.3.4` against `fees/O-4 fix`), in units: K = 2, Ks = 1,
    // windows of 2 blocks, M = 2, tau = 1, one unit of fee income to the forger per forged
    // transfer. Block 0: break, a withdrawal of 2 with its fee and a fee-only transfer;
    // block 1: two fee-only transfers; block 2: frozen at its start, matured outputs spent
    // first. 0.3.4 lets 4 out in window 0 against K = 2; the fix (Kf = 1) at most K + Kf.
    for (rule, kf_units) in [("0.3.4", None), ("0.4", Some(1u64))] {
        let (k_u, ks_u, wn, m, tau) = (2u64, 1u64, 2u32, 2u32, 1u64);
        let blocks: [&[u64]; 2] = [&[2, 0], &[0, 0]];
        let (mut pend, mut extracted, mut to_reserve, mut fw, mut g, mut i_) = (Vec::<(u32, u64)>::new(), 0u64, 0u64, 0u64, 0u64, 0u64);
        let mut steps = Vec::new();
        for (h, txs) in blocks.iter().enumerate() {
            let h = h as u32;
            if h % wn == 0 { g = 0; i_ = 0; fw = 0; }
            for &a in txs.iter() {
                let x = match kf_units { None => 1, Some(kf) => 1u64.min(kf - fw) };
                to_reserve += 1 - x;
                fw += x;
                if x > 0 { pend.push((h, x)); }
                let class = if a == 0 { "none" } else if g + a > k_u { "queued" } else if a <= tau && i_ + a <= ks_u { g += a; i_ += a; extracted += a; "immediate" } else { g += a; pend.push((h, a)); "maturing" };
                steps.push(json!({"h": h, "withdraw": a, "fee_to_forger": x, "fee_to_reserve": 1 - x, "class": class}));
            }
        }
        // Block 2: frozen at its start; outputs whose maturity has ended are spent first.
        let f = 2u32;
        let matured: u64 = pend.iter().filter(|(c, _)| c + m <= f).map(|(_, v)| v).sum();
        let voided: u64 = pend.iter().filter(|(c, _)| c + m > f).map(|(_, v)| v).sum();
        extracted += matured;
        let cap = k_u + kf_units.unwrap_or(0);
        out.push(json!({"kind": "fee-outflow-trace", "name": format!("models-fees-trace-under-{rule}"), "rule": rule, "units": true,
            "k": k_u, "ks": ks_u, "kf": kf_units, "window_blocks": wn, "maturity": m, "tau": tau, "freeze_at": f, "steps": steps,
            "extracted": extracted, "voided": voided, "to_reserve": to_reserve, "window_cap": cap, "within_window_cap": extracted <= cap}));
    }
}
