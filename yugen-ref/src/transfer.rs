//! Transfer encoding, transfer hash, tags, records and anchors (spec §7, §8).

use crate::hash::{h48, hvar, prf, Dom, B32, B48};
use crate::params::*;

pub const FLAG_PKG1: u16 = 0x0001;
pub const FLAG_PKG2: u16 = 0x0002;
pub const FLAG_PKG1_MEMO: u16 = 0x0004;
pub const FLAG_PKG2_MEMO: u16 = 0x0008;
pub const FLAG_VB: u16 = 0x0010;
pub const FLAG_CANARY: u16 = 0x0020;
/// The fee includes `LEAF_PROOF_FEE` (§7.1, SPEC-81). Required of a leaf transfer.
pub const FLAG_LEAFFEE: u16 = 0x0040;
/// Single-system canary claims (§13.2.1, SPEC-85).
pub const FLAG_CANARY_A: u16 = 0x0080;
pub const FLAG_CANARY_B: u16 = 0x0100;
pub const FLAG_CANARY_ANY: u16 = FLAG_CANARY | FLAG_CANARY_A | FLAG_CANARY_B;
/// Since 0.4 (SPEC-139): the transfer's spends are authorised under scheme
/// `0x02` (Falcon-1024). Reserved: a decoder refuses it until the release that
/// enables the scheme.
pub const FLAG_SCHEME2: u16 = 0x0200;
/// The flags a decoder accepts: bits 0 to 8, and bit 9 once scheme `0x02` is enabled.
pub const FLAG_MASK: u16 = if SCHEME_FALCON1024_ENABLED { 0x03ff } else { 0x01ff };
/// The first nine fields: 232 bytes since 0.4 (`cm_1`, `cm_2` at 48 bytes).
pub const FIXED_LEN: usize = 232;
pub const OREC_NOT_OWN: u32 = 0xffff_ffff;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Transfer {
    pub fee_class: u8,
    pub anchor_slot: u8,
    pub nf: [B32; 2],
    /// 48 bytes each since 0.4 (SPEC-133).
    pub cm: [B48; 2],
    pub otag: [[u8; 8]; 2],
    pub orec: [[u8; 12]; 2],
    pub itag: [[u8; 6]; 2],
    pub iamt: [[u8; 8]; 2],
    /// Positive: value leaves the pool. Zero iff FLAG_VB is clear.
    pub value_balance: i64,
    /// On-chain package fields of outputs 1 and 2: `LE16(pkg_bucket)` then the
    /// package (1674 or 2186 bytes since 0.4).
    pub pkg: [Option<Vec<u8>>; 2],
    /// The anchor root is the canary root (§13.2).
    pub canary: bool,
    /// Flags added in 0.3: `FLAG_LEAFFEE`, `FLAG_CANARY_A`, `FLAG_CANARY_B`.
    pub aux_flags: u16,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecodeError {
    Truncated,
    TrailingBytes,
    FeeClass,
    Flags,
    ZeroValueBalance,
    /// `nf_1 = nf_2` (SPEC-38).
    EqualNullifiers,
    /// `value_balance` outside `[-MAX_MONEY, MAX_MONEY]` (SPEC-52).
    ValueBalanceRange,
    /// A package bucket of more than `PKG_BUCKET_BITS` bits (SPEC-92).
    PkgBucket,
}

impl Transfer {
    pub fn flags(&self) -> u16 {
        let mut f = 0u16;
        for (j, p) in self.pkg.iter().enumerate() {
            if let Some(p) = p {
                f |= FLAG_PKG1 << j;
                if p.len() == PKG_FIELD_LONG {
                    f |= FLAG_PKG1_MEMO << j;
                } else {
                    assert_eq!(p.len(), PKG_FIELD_SHORT);
                }
            }
        }
        if self.value_balance != 0 {
            f |= FLAG_VB;
        }
        if self.canary {
            f |= FLAG_CANARY;
        }
        f | self.aux_flags
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut o = Vec::with_capacity(FIXED_LEN);
        o.push(self.fee_class);
        o.push(self.anchor_slot);
        o.extend_from_slice(&self.flags().to_le_bytes());
        for x in &self.nf { o.extend_from_slice(x); }
        for x in &self.cm { o.extend_from_slice(x); }
        for x in &self.otag { o.extend_from_slice(x); }
        for x in &self.orec { o.extend_from_slice(x); }
        for x in &self.itag { o.extend_from_slice(x); }
        for x in &self.iamt { o.extend_from_slice(x); }
        debug_assert_eq!(o.len(), FIXED_LEN);
        if self.value_balance != 0 {
            o.extend_from_slice(&self.value_balance.to_le_bytes());
        }
        for p in self.pkg.iter().flatten() {
            o.extend_from_slice(p);
        }
        o
    }

    /// Strict decoding of exactly one transfer.
    pub fn decode(b: &[u8]) -> Result<Transfer, DecodeError> {
        if b.len() < FIXED_LEN {
            return Err(DecodeError::Truncated);
        }
        let fee_class = b[0];
        if fee_class > MAX_FEE_CLASS {
            return Err(DecodeError::FeeClass);
        }
        let flags = u16::from_le_bytes([b[2], b[3]]);
        if flags & !FLAG_MASK != 0
            || (flags & FLAG_PKG1_MEMO != 0 && flags & FLAG_PKG1 == 0)
            || (flags & FLAG_PKG2_MEMO != 0 && flags & FLAG_PKG2 == 0)
            || (flags & FLAG_CANARY_ANY).count_ones() > 1
        {
            return Err(DecodeError::Flags);
        }
        let mut p = 4;
        fn take<const N: usize>(b: &[u8], p: &mut usize) -> [u8; N] {
            let a: [u8; N] = b[*p..*p + N].try_into().unwrap();
            *p += N;
            a
        }
        let nf = [take::<32>(b, &mut p), take::<32>(b, &mut p)];
        if nf[0] == nf[1] {
            return Err(DecodeError::EqualNullifiers);
        }
        let cm = [take::<48>(b, &mut p), take::<48>(b, &mut p)];
        let otag = [take::<8>(b, &mut p), take::<8>(b, &mut p)];
        let orec = [take::<12>(b, &mut p), take::<12>(b, &mut p)];
        let itag = [take::<6>(b, &mut p), take::<6>(b, &mut p)];
        let iamt = [take::<8>(b, &mut p), take::<8>(b, &mut p)];
        let mut value_balance = 0i64;
        if flags & FLAG_VB != 0 {
            if b.len() < p + 8 {
                return Err(DecodeError::Truncated);
            }
            value_balance = i64::from_le_bytes(take::<8>(b, &mut p));
            if value_balance == 0 {
                return Err(DecodeError::ZeroValueBalance);
            }
            // Signed comparison, never an absolute value: |i64::MIN| does not exist.
            if value_balance < -(MAX_MONEY as i64) || value_balance > MAX_MONEY as i64 {
                return Err(DecodeError::ValueBalanceRange);
            }
        }
        let mut pkg = [None, None];
        for j in 0..2 {
            if flags & (FLAG_PKG1 << j) != 0 {
                let len = if flags & (FLAG_PKG1_MEMO << j) != 0 { PKG_FIELD_LONG } else { PKG_FIELD_SHORT };
                if b.len() < p + len {
                    return Err(DecodeError::Truncated);
                }
                if u16::from_le_bytes([b[p], b[p + 1]]) >> PKG_BUCKET_BITS != 0 {
                    return Err(DecodeError::PkgBucket);
                }
                pkg[j] = Some(b[p..p + len].to_vec());
                p += len;
            }
        }
        if p != b.len() {
            return Err(DecodeError::TrailingBytes);
        }
        Ok(Transfer { fee_class, anchor_slot: b[1], nf, cm, otag, orec, itag, iamt, value_balance, pkg, canary: flags & FLAG_CANARY != 0, aux_flags: flags & (FLAG_LEAFFEE | FLAG_CANARY_A | FLAG_CANARY_B | FLAG_SCHEME2) })
    }

    /// The fee in zatoshi: `BASE_FEE * 2^fee_class`, plus `LEAF_PROOF_FEE` when
    /// flag `LEAFFEE` is set (SPEC-81).
    pub fn fee(&self) -> u64 {
        (BASE_FEE << self.fee_class) + if self.aux_flags & FLAG_LEAFFEE != 0 { LEAF_PROOF_FEE } else { 0 }
    }

    /// `(vb_in, vb_out)`: deposit and withdrawal amounts as the statement sees them.
    pub fn vb_split(&self) -> (u64, u64) {
        if self.value_balance < 0 {
            (self.value_balance.unsigned_abs(), 0)
        } else {
            (0, self.value_balance as u64)
        }
    }
}

/// What a node supplies from outside the transfer's own bytes.
#[derive(Clone, Debug)]
pub struct TxContext {
    pub branch_id: u32,
    pub network: u8,
    pub anchor_height: u32,
    /// 48 bytes since 0.4.
    pub anchor_root: B48,
    /// Since 0.4 (SPEC-135, F-1): the hash of block `anchor_height` as the
    /// chain defines it, for a transfer with no canary flag; 32 zero bytes for
    /// a canary claim, whose statement stays precomputable on purpose.
    pub anchor_block_hash: B32,
    /// Consensus serialization of the enclosing transaction's `vout` vector.
    /// Covered only when FLAG_VB is set.
    pub vout: Vec<u8>,
}

/// The block hash a transfer's hash covers (§7.3, SPEC-135): the hash of block
/// `anchor_height` for a transfer with no canary flag, 32 zero bytes for a
/// canary claim.
pub fn hashed_block_hash(t: &Transfer, anchor_block_hash: &B32) -> B32 {
    if t.flags() & FLAG_CANARY_ANY != 0 {
        [0u8; 32]
    } else {
        *anchor_block_hash
    }
}

/// The transfer hash (§7.3): 424-byte body, 48-byte output since 0.4.
pub fn transfer_hash(t: &Transfer, ctx: &TxContext) -> B48 {
    let zero = [0u8; 32];
    let tout = if t.value_balance != 0 { hvar(Dom::Tout, &ctx.vout) } else { zero };
    let pk = |j: usize| t.pkg[j].as_ref().map(|p| hvar(Dom::PkgHash, p)).unwrap_or(zero);
    let mut m = Vec::with_capacity(424);
    m.extend_from_slice(&ctx.branch_id.to_le_bytes());
    m.push(ctx.network);
    m.push(t.fee_class);
    m.extend_from_slice(&t.flags().to_le_bytes());
    m.extend_from_slice(&ctx.anchor_height.to_le_bytes());
    m.extend_from_slice(&ctx.anchor_root);
    m.extend_from_slice(&hashed_block_hash(t, &ctx.anchor_block_hash));
    for x in &t.nf { m.extend_from_slice(x); }
    for x in &t.cm { m.extend_from_slice(x); }
    for x in &t.otag { m.extend_from_slice(x); }
    for x in &t.orec { m.extend_from_slice(x); }
    for x in &t.itag { m.extend_from_slice(x); }
    for x in &t.iamt { m.extend_from_slice(x); }
    m.extend_from_slice(&t.value_balance.to_le_bytes());
    m.extend_from_slice(&tout);
    m.extend_from_slice(&pk(0));
    m.extend_from_slice(&pk(1));
    debug_assert_eq!(m.len(), 424);
    h48(Dom::Xfer, &[&m])
}

// ---- outgoing tags and records (§7.4) ----

pub fn otag_epoch(anchor_height: u32) -> u32 {
    anchor_height / OTAG_EPOCH_BLOCKS
}

pub fn otag(ovk_view: &B32, epoch: u32, c: u32) -> [u8; 8] {
    let o = prf(Dom::Otag, ovk_view, &[&epoch.to_le_bytes(), &c.to_le_bytes()]);
    o[..8].try_into().unwrap()
}

/// `orec = (LE64(v) || LE32(info)) XOR trunc_12(PRF_pad(ovk_view, cm))`.
/// The operation is its own inverse.
pub fn orec_xor(ovk_view: &B32, cm: &B48, rec: &[u8; 12]) -> [u8; 12] {
    let pad = prf(Dom::Opad, ovk_view, &[cm]);
    let mut o = *rec;
    for i in 0..12 {
        o[i] ^= pad[i];
    }
    o
}

pub fn orec_plain(v: u64, info: u32) -> [u8; 12] {
    let mut r = [0u8; 12];
    r[..8].copy_from_slice(&v.to_le_bytes());
    r[8..].copy_from_slice(&info.to_le_bytes());
    r
}

pub fn orec_parse(r: &[u8; 12]) -> (u64, u32) {
    (u64::from_le_bytes(r[..8].try_into().unwrap()), u32::from_le_bytes(r[8..].try_into().unwrap()))
}

// ---- incoming tags and amount fields (§7.5) ----

/// `n_j = trunc_8(H_nonce(nf_1 || j))` (§7.6, SPEC-184): a public digest of the
/// payment, computable by anyone from the transfer; served beside `itag` in
/// the slim slice (§17.1).
pub fn nonce(nf1: &B32, j: u8) -> [u8; 8] {
    crate::hash::h(Dom::Nonce, &[nf1, &[j]])[..8].try_into().unwrap()
}

pub fn itag(k: &B32, asset: u32, nf1: &B32, j: u8) -> [u8; 6] {
    // Since 0.4.4 (SPEC-176, L-1): per payment, so outputs paying one request
    // carry unrelated tags; before 0.4.4 the input was `LE32(asset)` alone.
    // Since 0.4.5 (SPEC-184): keyed on the public digest `n_j` of `nf_1 || j`,
    // so a wallet scans the 14-byte slim slice; 0.4.4 keyed on `nf_1 || j`.
    let n = nonce(nf1, j);
    prf(Dom::Itag, k, &[&asset.to_le_bytes(), &n])[..6].try_into().unwrap()
}

/// `iamt = LE64(v) XOR trunc_8(PRF_val(k, LE32(asset) || nf_1 || j))`; its own inverse.
pub fn iamt_xor(k: &B32, asset: u32, nf1: &B32, j: u8, amt: &[u8; 8]) -> [u8; 8] {
    let pad = prf(Dom::Ival, k, &[&asset.to_le_bytes(), nf1, &[j]]);
    let mut o = *amt;
    for i in 0..8 {
        o[i] ^= pad[i];
    }
    o
}

/// Filler for an output that is not a request payment: `(itag, iamt)`.
pub fn incoming_fill(rsk: &B32, nf1: &B32, j: u8) -> ([u8; 6], [u8; 8]) {
    let f = prf(Dom::Fill, rsk, &[nf1, &[j]]);
    (f[..6].try_into().unwrap(), f[6..14].try_into().unwrap())
}

// ---- anchors (§8) ----

pub fn anchor_slot(anchor_height: u32) -> u8 {
    ((anchor_height / ANCHOR_GRID) & 0xff) as u8
}

/// A transfer with anchor height `ha` is valid in a block at height `h` iff
/// `ha` is on the grid, `1 <= h - ha <= 96`, and, since 0.4 (SPEC-135), `ha` is
/// not below the activation height.
pub fn anchor_valid(ha: u32, h: u32) -> bool {
    ha >= ACTIVATION_HEIGHT && ha % ANCHOR_GRID == 0 && ha < h && h - ha <= ANCHOR_WINDOW
}

/// §7.3 and §18.1 since 0.4.1 (SPEC-160, model finding A-1): the most honest
/// blocks found between block `h_a` becoming known and a generic forgery
/// anchored at `h_a` being mined, for a miner that can win a reorganisation of
/// depth `reorg_depth` (0: everyone else). Validity is by height (§8.1), so such
/// a miner mines at `h_a + anchor_window` after the honest chain has passed it
/// by `reorg_depth` blocks: `anchor_window + reorg_depth - 1`, with the depth
/// at most `REORG_DEPTH_MAX` (deeper reorganisations are refused, §2). A bound
/// in honest blocks, informative: nodes do not check it.
pub fn forgery_window_honest_blocks(anchor_window: u32, reorg_depth: u32) -> u32 {
    anchor_window + reorg_depth.min(REORG_DEPTH_MAX) - 1
}

/// The anchor height a slot denotes for a block at height `h`.
pub fn resolve_anchor(slot: u8, h: u32) -> Option<u32> {
    let mut ha = (h.checked_sub(1)?) / ANCHOR_GRID * ANCHOR_GRID;
    loop {
        if !anchor_valid(ha, h) {
            return None;
        }
        if anchor_slot(ha) == slot {
            return Some(ha);
        }
        ha = ha.checked_sub(ANCHOR_GRID)?;
    }
}

/// Last block height at which the transfer may be mined.
pub fn expiry_height(ha: u32) -> u32 {
    ha + ANCHOR_WINDOW
}

/// A canary-root claim (§13.2, R-2): a withdrawal of at least
/// `CANARY_CLAIM_MIN` against the canary root, with no deposit.
/// A transfer with the CANARY flag is valid only under this rule; the node
/// then supplies the canary root as P1.
pub fn canary_claim_valid(t: &Transfer) -> bool {
    t.canary && t.value_balance >= CANARY_CLAIM_MIN as i64
}

/// The anchor every wallet uses when the chain tip is at `tip`. Below the
/// first valid anchor (`ACTIVATION_HEIGHT` rounded up to the grid, plus the
/// depth) a wallet has none and makes no transfer; the reference returns the
/// grid point regardless and `anchor_valid` refuses it.
pub fn wallet_anchor(tip: u32) -> u32 {
    tip.saturating_sub(ANCHOR_MIN_DEPTH) / ANCHOR_GRID * ANCHOR_GRID
}
