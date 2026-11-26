//! Notes, commitments, nullifiers and note randomness (spec §5).

use crate::hash::{h, h48, hvar, prf, Dom, B32, B48};
use crate::params::*;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Note {
    pub asset: u32,
    pub v: u64,
    pub auth: B32,
    /// 48 bytes since 0.4 (SPEC-133).
    pub nkc: B48,
    /// 48 bytes since 0.4 (SPEC-133).
    pub rho: B48,
    pub rcm: B32,
}

/// `cm = H_cm(LE32(asset) || LE64(v) || auth_d || nkc_d || rho || rcm)`, 172-byte
/// body, 48-byte output (SPEC-133).
pub fn commitment(asset: u32, v: u64, auth: &B32, nkc: &B48, rho: &B48, rcm: &B32) -> B48 {
    h48(Dom::Cm, &[&asset.to_le_bytes(), &v.to_le_bytes(), auth, nkc, rho, rcm])
}

impl Note {
    pub fn cm(&self) -> B48 {
        commitment(self.asset, self.v, &self.auth, &self.nkc, &self.rho, &self.rcm)
    }
}

pub fn nullifier(nk_d: &B32, rho: &B48, cm: &B48) -> B32 {
    prf(Dom::Nf, nk_d, &[rho, cm])
}

/// `rho_j = H_rho(nf_1 || j)`, `j` in {1, 2}.
pub fn rho_out(nf1: &B32, j: u8) -> B48 {
    assert!(j == 1 || j == 2);
    h48(Dom::Rho, &[nf1, &[j]])
}

/// Payment-request randomness: `rcm = PRF_rcm-req(k, LE32(asset) || nf_1 || j)`.
pub fn rcm_request(k: &B32, asset: u32, nf1: &B32, j: u8) -> B32 {
    prf(Dom::RcmReq, k, &[&asset.to_le_bytes(), nf1, &[j]])
}

/// Recipient identifier `rid = H_rid(auth_d || nkc_d)`.
pub fn rid(auth: &B32, nkc: &B48) -> B32 {
    h(Dom::Rid, &[auth, nkc])
}

/// `memo` is empty or exactly 512 bytes.
pub fn memo_hash(memo: &[u8]) -> B32 {
    assert!(memo.is_empty() || memo.len() == MEMO_LEN);
    hvar(Dom::Memo, memo)
}

pub fn rseed(rsk: &B32, nf1: &B32, j: u8, v: u64, rid: &B32, memo_hash: &B32) -> B32 {
    prf(Dom::Rseed, rsk, &[nf1, &[j], &v.to_le_bytes(), rid, memo_hash])
}

/// Static-address randomness: `rcm = H_rcm(rseed)`.
pub fn rcm_static(rseed: &B32) -> B32 {
    h(Dom::RcmStatic, &[rseed])
}

/// Dummy spend (§5.6): `dseed = PRF_dseed(rsk, LE32(anchor height) || LE32(c))`,
/// `dx = PRF_dummy(nk, dseed)`. Returns `dx`, the statement's witness.
pub fn dummy_preimage(rsk: &B32, nk: &B32, anchor_height: u32, c: u32) -> B32 {
    let dseed = prf(Dom::Dseed, rsk, &[&anchor_height.to_le_bytes(), &c.to_le_bytes()]);
    prf(Dom::Dummy, nk, &[&dseed])
}

/// Dummy nullifier `nf = H_nf-dummy(dx)`: a domain no real nullifier is in.
pub fn nullifier_dummy(dx: &B32) -> B32 {
    h(Dom::NfDummy, &[dx])
}

/// The nullifier key commitment `nkc_d = H_nkc(nk_d)`, 48 bytes (SPEC-133).
pub fn nkc(nk_d: &B32) -> B48 {
    h48(Dom::Nkc, &[nk_d])
}
