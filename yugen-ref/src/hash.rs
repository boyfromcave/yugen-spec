//! The hash framing (spec §3).
//!
//! Every call is `SHAKE256("Yg" || 0x00 || id || body)`, read to the output
//! length the registry gives the id: 32 bytes, or 48 bytes for the binding set
//! (§3.1, SPEC-133). Since 0.4 the two tree-node calls are framed calls too,
//! with a fixed body that puts the level first and pads so that every child
//! starts on a 16-byte boundary of a Keccak block (§3.1, SPEC-134); the
//! SHA3-256 exception of 0.3 (SPEC-61) is retired. Each domain id has exactly
//! one mode, one output length and, for the fixed modes, one body length;
//! `h`, `h48`, `prf`, `hvar` and `hnode` assert all three.

use sha3::digest::{ExtendableOutput, Update, XofReader};
use sha3::Shake256;

pub type B32 = [u8; 32];
/// A digest of the 48-byte binding set (§3.1, SPEC-133).
pub type B48 = [u8; 48];

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Mode {
    /// body = fixed-length message
    Fixed,
    /// body = key(32) || fixed-length message
    Prf,
    /// body = LE64(len) || data
    Var,
    /// body = level || zeros || children laid out on 16-byte boundaries (§3.1)
    Node,
}

macro_rules! domains {
    ($( $name:ident = $id:expr, $mode:ident, $len:expr, $out:expr, $label:expr; )*) => {
        #[derive(Clone, Copy, PartialEq, Eq, Debug)]
        #[repr(u8)]
        pub enum Dom { $( $name = $id, )* }
        /// (domain, id, label, mode, body length in bytes (0 for Var), output length)
        pub const DOMAINS: &[(Dom, u8, &str, Mode, usize, usize)] = &[
            $( (Dom::$name, $id, $label, Mode::$mode, $len, $out), )*
        ];
    };
}

domains! {
    Master      = 0x01, Var,   0,    32, "master";
    Acct        = 0x02, Prf,   37,   32, "acct";
    Expand      = 0x03, Prf,   33,   32, "expand";
    FalSeed     = 0x04, Prf,   37,   32, "falcon-seed";
    Nkd         = 0x05, Prf,   39,   32, "nk-d";
    KemSeed     = 0x06, Prf,   40,   32, "kem-seed";
    Rk          = 0x07, Prf,   39,   32, "rk-d";
    Salt        = 0x08, Prf,   39,   32, "salt-d";
    DelTok      = 0x09, Prf,   39,   32, "del-token";
    FalSeedS    = 0x0a, Prf,   42,   32, "falcon-seed-s";
    Nkc         = 0x10, Fixed, 32,   48, "nkc";
    Rkh         = 0x11, Fixed, 32,   32, "rk";
    Sigd        = 0x12, Fixed, 930,  32, "sig";
    Auth        = 0x13, Fixed, 64,   32, "auth";
    Cm          = 0x14, Fixed, 172,  48, "cm";
    Nf          = 0x15, Prf,   128,  32, "nf";
    Rho         = 0x16, Fixed, 33,   48, "rho";
    RcmReq      = 0x17, Prf,   69,   32, "rcm-req";
    Rseed       = 0x18, Prf,   137,  32, "rseed";
    RcmStatic   = 0x19, Fixed, 32,   32, "rcm";
    Rid         = 0x1a, Fixed, 80,   32, "rid";
    Memo        = 0x1b, Var,   0,    32, "memo";
    Dseed       = 0x1c, Prf,   40,   32, "dseed";
    Dummy       = 0x1d, Prf,   64,   32, "dummy";
    NfDummy     = 0x1e, Fixed, 32,   32, "nf-dummy";
    Sigd1024    = 0x1f, Fixed, 1826, 32, "sig-1024";
    Leaf        = 0x20, Fixed, 48,   48, "leaf";
    Node        = 0x21, Node,  228,  48, "node";
    Empty       = 0x22, Fixed, 0,    48, "yugen-empty";
    CanaryRoot  = 0x23, Fixed, 0,    48, "yugen-canary";
    CanaryNk    = 0x24, Fixed, 0,    32, "canary-nk";
    CanaryAuth  = 0x25, Fixed, 0,    32, "canary-auth";
    CanaryRho   = 0x26, Fixed, 0,    48, "canary-rho";
    CanaryRcm   = 0x27, Fixed, 0,    32, "canary-rcm";
    CanaryA     = 0x28, Fixed, 0,    48, "canary-a";
    CanaryB     = 0x29, Fixed, 0,    48, "canary-b";
    CanaryR     = 0x2a, Fixed, 0,    48, "canary-r";
    CanaryClaim = 0x2b, Fixed, 38,   32, "canary-claim";
    NodeB       = 0x2c, Node,  108,  48, "node-b";
    Otag        = 0x30, Prf,   40,   32, "otag";
    Opad        = 0x31, Prf,   80,   32, "pad";
    ReqKey      = 0x32, Prf,   39,   32, "req";
    Itag        = 0x33, Prf,   44,   32, "tag";
    Ival        = 0x34, Prf,   69,   32, "val";
    Fill        = 0x35, Prf,   65,   32, "fill";
    Xfer        = 0x40, Fixed, 424,  48, "transfer";
    Tout        = 0x41, Var,   0,    32, "tout";
    PkgHash     = 0x42, Var,   0,    32, "pkg";
    KemCoins    = 0x50, Prf,   118,  32, "kem";
    PtHash      = 0x51, Var,   0,    32, "pkg-plain";
    PkgKey      = 0x52, Fixed, 32,   32, "pkg-key";
    EkHash      = 0x60, Fixed, 1568, 32, "ek";
    Hosts       = 0x61, Var,   0,    32, "hosts";
    Addr        = 0x62, Fixed, 147,  32, "addr";
    Loc         = 0x63, Fixed, 32,   32, "loc";
    Key         = 0x64, Fixed, 32,   32, "key";
    Bkt         = 0x65, Fixed, 1572, 32, "bkt";
    Del         = 0x66, Fixed, 32,   32, "del";
    ExitCommit  = 0x70, Fixed, 96,   32, "exit";
    Payout      = 0x71, Var,   0,    32, "payout";
    RegTag      = 0x72, Fixed, 80,   32, "exit-tag";
    RegLeaf     = 0x73, Fixed, 64,   48, "reg-leaf";
    RegNode     = 0x74, Node,  108,  48, "reg-node";
    RegEmpty    = 0x75, Fixed, 0,    48, "reg-empty";
    LeafPi      = 0x80, Fixed, 345,  32, "leaf-pi";
    BundleList  = 0x81, Var,   0,    32, "bundle-list";
    HostScript  = 0x82, Var,   0,    32, "host-script";
    HostRec     = 0x83, Fixed, 34,   32, "host-rec";
    BundleKids  = 0x84, Var,   0,    32, "bundle-kids";
    BundleNode  = 0x85, Fixed, 72,   32, "bundle-node";
    Proof       = 0x86, Var,   0,    32, "proof";
    DepPrevouts = 0x87, Var,   0,    32, "dep-prevouts";
    DepScript   = 0x88, Var,   0,    32, "dep-script";
    DepSig      = 0x89, Fixed, 165,  32, "dep-sig";
    NodeRecs    = 0x8a, Fixed, 128,  32, "node-recs";
    Idx         = 0x90, Fixed, 16,   32, "idx";
    DpfPrg      = 0x91, Fixed, 32,   66, "dpf-prg";
    DpfOut      = 0x92, Fixed, 32,   32, "dpf-out";
    TransportKem = 0x93, Fixed, 1696, 32, "transport-kem";
    // 0.4.5 (SPEC-184): appended at the end so that the hash vectors of every
    // earlier entry keep their inputs.
    Nonce       = 0x36, Fixed, 33,   32, "nonce";
    Slim        = 0x94, Var,   0,    32, "slim";
    // 0.4.7 (SPEC-196): the address-record commitment of §17.5, appended at the
    // end for the same reason.
    AddrLeaf    = 0x95, Var,   0,    32, "addr-leaf";
    AddrNode    = 0x96, Fixed, 65,   32, "addr-node";
    AddrLocs    = 0x97, Var,   0,    32, "addr-locs";
    AddrRoot    = 0x98, Fixed, 72,   32, "addr-root";
}

/// Identifiers reserved outside this registry (§3.2, SPEC-198): `0xbf` is
/// `H_int`, System B's internal-node commitment (tag bytes `0x00`, `0x01`),
/// private to System B and not consensus-visible. No entry may take it.
pub const RESERVED_IDS: &[u8] = &[0xbf];

/// Body lengths no fixed or keyed entry may have (§3.2): 304 and 368, the
/// lengths system A's unframed leaf public-input hash would have as a framed
/// body under 0.3 and under 0.4 (Appendix A.1), and 100, the hash-to-point
/// coincidence length (§3.1, SPEC-51).
pub const RESERVED_BODY_LENGTHS: &[usize] = &[100, 304, 368];

impl Dom {
    pub fn info(self) -> (u8, &'static str, Mode, usize) {
        let e = DOMAINS.iter().find(|e| e.0 == self).unwrap();
        (e.1, e.2, e.3, e.4)
    }
    /// Output length in bytes (§3.2): 32, 48 for the binding set, 66 for `dpf-prg`.
    pub fn out_len(self) -> usize {
        DOMAINS.iter().find(|e| e.0 == self).unwrap().5
    }
    pub fn prefix(self) -> [u8; 4] {
        [b'Y', b'g', 0x00, self as u8]
    }
}

/// Whether a call of `dom` with a body of `body_len` bytes read to `out_len`
/// bytes is a call of the registry (§3.1): its registered length (any length
/// in the variable mode) and its registered output length. Every call is
/// checked by it; a 48-byte identifier read at 32, or given its 0.3 body
/// length, is not a call (SPEC-133).
pub fn is_call(dom: Dom, body_len: usize, out_len: usize) -> bool {
    let (_, _, m, len) = dom.info();
    out_len == dom.out_len() && (m == Mode::Var || body_len == len)
}

fn run_out(dom: Dom, mode: Mode, parts: &[&[u8]], out: &mut [u8]) {
    let (_, label, m, len) = dom.info();
    assert_eq!(m, mode, "domain {label} used in the wrong mode");
    let total: usize = parts.iter().map(|p| p.len()).sum();
    assert!(is_call(dom, total, out.len()), "domain {label}: body length {total} (registered {len}) or output length {}", out.len());
    let mut s = Shake256::default();
    s.update(&dom.prefix());
    for p in parts {
        s.update(p);
    }
    s.finalize_xof().read(out);
}

fn run(dom: Dom, mode: Mode, parts: &[&[u8]]) -> B32 {
    let mut out = [0u8; 32];
    run_out(dom, mode, parts, &mut out);
    out
}

/// `H_dom(m)`: fixed-length hash with a 32-byte output.
pub fn h(dom: Dom, parts: &[&[u8]]) -> B32 {
    run(dom, Mode::Fixed, parts)
}

/// `H_dom(m)` for an identifier of the binding set: 48-byte output (SPEC-133).
pub fn h48(dom: Dom, parts: &[&[u8]]) -> B48 {
    let mut out = [0u8; 48];
    run_out(dom, Mode::Fixed, parts, &mut out);
    out
}

/// `H_dom(m)` with the registered output length, whatever it is (the
/// registry vectors and the 66-byte `dpf-prg`).
pub fn h_any(dom: Dom, parts: &[&[u8]]) -> Vec<u8> {
    let mut out = vec![0u8; dom.out_len()];
    run_out(dom, Mode::Fixed, parts, &mut out);
    out
}

/// `PRF_dom(k, m)`: keyed, fixed-length.
pub fn prf(dom: Dom, key: &B32, parts: &[&[u8]]) -> B32 {
    let mut v: Vec<&[u8]> = vec![key];
    v.extend_from_slice(parts);
    run(dom, Mode::Prf, &v)
}

/// `Hvar_dom(data)`: variable-length, length-prefixed.
pub fn hvar(dom: Dom, data: &[u8]) -> B32 {
    let len = (data.len() as u64).to_le_bytes();
    run(dom, Mode::Var, &[&len, data])
}

/// The body of a tree-node call (§3.1, SPEC-134): `level`, eleven zero bytes,
/// then the children so that each starts on a 16-byte boundary of its Keccak
/// block. Note tree (four children): `l || 0^11 || c0 || c1 || 0^24 || c2 ||
/// c3`, 228 bytes, so the input is `c0` at offset 16, `c1` at 64, zeros to the
/// end of the first 136-byte block, and `c2`, `c3` at offsets 0 and 48 of the
/// second. Registry (two children): `l || 0^11 || left || right`, 108 bytes,
/// one block.
pub fn node_body(level: u8, kids: &[&B48]) -> Vec<u8> {
    let mut b = vec![level];
    b.extend_from_slice(&[0u8; 11]);
    match kids.len() {
        4 => {
            b.extend_from_slice(kids[0]);
            b.extend_from_slice(kids[1]);
            b.extend_from_slice(&[0u8; 24]);
            b.extend_from_slice(kids[2]);
            b.extend_from_slice(kids[3]);
        }
        2 => {
            b.extend_from_slice(kids[0]);
            b.extend_from_slice(kids[1]);
        }
        n => panic!("a tree node has 2 or 4 children, not {n}"),
    }
    b
}

/// `Hnode_dom(level, children)`: the framed SHAKE256 call over `node_body`,
/// 48-byte output.
pub fn hnode(dom: Dom, level: u8, kids: &[&B48]) -> B48 {
    let (_, label, m, _) = dom.info();
    assert_eq!(m, Mode::Node, "domain {label} is not a tree-node domain");
    let body = node_body(level, kids);
    let mut out = [0u8; 48];
    run_out(dom, Mode::Node, &[&body], &mut out);
    out
}

/// Raw SHAKE256 with caller-chosen output length (hash-to-point, test RNG).
pub fn shake256(parts: &[&[u8]], out: &mut [u8]) {
    let mut s = Shake256::default();
    for p in parts {
        s.update(p);
    }
    s.finalize_xof().read(out);
}

pub fn hx(b: &[u8]) -> String {
    hex::encode(b)
}
