//! The note package (spec §10): ML-KEM-1024 (since 0.4, SPEC-137) and ChaCha20-Poly1305.
//!
//! ML-KEM is the `ml-kem` crate (RustCrypto, FIPS 203 final), whose
//! `deterministic` feature exposes `ML-KEM.Encaps_internal(ek, m)` with
//! caller-supplied `m` and `ML-KEM.KeyGen_internal(d, z)`.

use crate::hash::{h, hvar, prf, Dom, B32, B48};
use crate::params::*;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::ChaCha20Poly1305;
use ml_kem::kem::Decapsulate;
use ml_kem::kem::{DecapsulationKey, EncapsulationKey};
use ml_kem::{Ciphertext, EncapsulateDeterministic, Encoded, EncodedSizeUser, MlKem1024, MlKem1024Params};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Plain {
    pub v: u64,
    /// 48 bytes since 0.4.
    pub rho: B48,
    pub rseed: B32,
    /// Empty or exactly 512 bytes.
    pub memo: Vec<u8>,
}

impl Plain {
    pub fn encode(&self) -> Vec<u8> {
        assert!(self.memo.is_empty() || self.memo.len() == MEMO_LEN);
        let mut o = Vec::with_capacity(PKG_PLAIN_BASE + self.memo.len());
        o.extend_from_slice(&self.v.to_le_bytes());
        o.extend_from_slice(&self.rho);
        o.extend_from_slice(&self.rseed);
        o.extend_from_slice(&self.memo);
        o
    }
    pub fn decode(b: &[u8]) -> Option<Plain> {
        if b.len() != PKG_PLAIN_BASE && b.len() != PKG_PLAIN_BASE + MEMO_LEN {
            return None;
        }
        Some(Plain {
            v: u64::from_le_bytes(b[..8].try_into().unwrap()),
            rho: b[8..56].try_into().unwrap(),
            rseed: b[56..88].try_into().unwrap(),
            memo: b[88..].to_vec(),
        })
    }
}

/// The FIPS 203 §7.2 encapsulation-key check: length 1568 and every 12-bit
/// coefficient of the first 1536 bytes below 3329 (ML-KEM-1024; to be verified
/// against FIPS 203).
pub fn ek_check(ek: &[u8]) -> bool {
    if ek.len() != KEM_EK_LEN {
        return false;
    }
    ek[..KEM_EK_POLY_BYTES].chunks(3).all(|c| {
        let a = c[0] as u16 | ((c[1] as u16 & 0x0f) << 8);
        let b = (c[1] as u16 >> 4) | ((c[2] as u16) << 4);
        a < 3329 && b < 3329
    })
}

/// Associated data: `cm_j || j || LE32(branch) || network` (54 bytes since 0.4).
pub fn associated_data(cm: &B48, j: u8, branch_id: u32, network: u8) -> Vec<u8> {
    let mut ad = cm.to_vec();
    ad.push(j);
    ad.extend_from_slice(&branch_id.to_le_bytes());
    ad.push(network);
    ad
}

/// `coins = PRF_kem(rsk, cm_j || j || LE32(branch) || network || Hvar_pkg-plain(plaintext))`.
pub fn kem_coins(rsk: &B32, ad: &[u8], plaintext: &[u8]) -> B32 {
    prf(Dom::KemCoins, rsk, &[ad, &hvar(Dom::PtHash, plaintext)])
}

/// Encrypts with explicit coins. Used by the sender and by an arbiter
/// re-creating a package in a dispute.
pub fn seal_with_coins(ek: &[u8], coins: &B32, ad: &[u8], plaintext: &[u8]) -> Option<Vec<u8>> {
    if !ek_check(ek) {
        return None;
    }
    let enc = Encoded::<EncapsulationKey<MlKem1024Params>>::try_from(ek).ok()?;
    let ekk = EncapsulationKey::<MlKem1024Params>::from_bytes(&enc);
    let (ct, ss) = ekk.encapsulate_deterministic(&(*coins).into()).ok()?;
    let ss: B32 = ss.as_slice().try_into().unwrap();
    let key = h(Dom::PkgKey, &[&ss]);
    let aead = ChaCha20Poly1305::new((&key).into());
    let body = aead.encrypt(&[0u8; 12].into(), Payload { msg: plaintext, aad: ad }).ok()?;
    let mut out = ct.as_slice().to_vec();
    out.extend_from_slice(&body);
    Some(out)
}

pub fn seal(rsk: &B32, ek: &[u8], cm: &B48, j: u8, branch_id: u32, network: u8, plain: &Plain) -> Option<Vec<u8>> {
    let ad = associated_data(cm, j, branch_id, network);
    let pt = plain.encode();
    seal_with_coins(ek, &kem_coins(rsk, &ad, &pt), &ad, &pt)
}

/// Decrypts. `None` covers every failure; callers must not react observably
/// to it (§10.4).
pub fn open(dk: &[u8], cm: &B48, j: u8, branch_id: u32, network: u8, pkg: &[u8]) -> Option<Plain> {
    if dk.len() != KEM_DK_LEN || (pkg.len() != PKG_SHORT_LEN && pkg.len() != PKG_LONG_LEN) {
        return None;
    }
    let enc = Encoded::<DecapsulationKey<MlKem1024Params>>::try_from(dk).ok()?;
    let dkk = DecapsulationKey::<MlKem1024Params>::from_bytes(&enc);
    let ct = Ciphertext::<MlKem1024>::try_from(&pkg[..KEM_CT_LEN]).ok()?;
    let ss = dkk.decapsulate(&ct).ok()?;
    let ss: B32 = ss.as_slice().try_into().unwrap();
    let key = h(Dom::PkgKey, &[&ss]);
    let aead = ChaCha20Poly1305::new((&key).into());
    let ad = associated_data(cm, j, branch_id, network);
    let pt = aead.decrypt(&[0u8; 12].into(), Payload { msg: &pkg[KEM_CT_LEN..], aad: &ad }).ok()?;
    Plain::decode(&pt)
}

/// ML-KEM-1024 encapsulation with explicit coins: `(ciphertext, shared secret)`,
/// FIPS 203 `ML-KEM.Encaps_internal(ek, m)`. `None` if the key check fails.
pub fn kem_encaps(ek: &[u8], coins: &B32) -> Option<(Vec<u8>, B32)> {
    if !ek_check(ek) {
        return None;
    }
    let enc = Encoded::<EncapsulationKey<MlKem1024Params>>::try_from(ek).ok()?;
    let ekk = EncapsulationKey::<MlKem1024Params>::from_bytes(&enc);
    let (ct, ss) = ekk.encapsulate_deterministic(&(*coins).into()).ok()?;
    Some((ct.as_slice().to_vec(), ss.as_slice().try_into().unwrap()))
}

/// The hybrid transport key between a wallet and a host (§17.7, SPEC-151):
///
/// `K = H_transport-kem(ss_M(32) || ss_X(32) || ct_M(1568) || ct_X(32) || pk_X(32))`
///
/// with `ss_M`, `ct_M` the ML-KEM-1024 shared secret and ciphertext against the
/// recipient's encapsulation key, `ss_X` the X25519 shared secret, `ct_X` the
/// sender's ephemeral X25519 public key and `pk_X` the recipient's X25519 public
/// key. `None` when `ss_X` is all zero (a low-order point, RFC 7748 §6.1) or a
/// length is wrong.
pub fn transport_key(ss_m: &B32, ss_x: &B32, ct_m: &[u8], ct_x: &B32, pk_x: &B32) -> Option<B32> {
    if ct_m.len() != KEM_CT_LEN || ss_x.iter().all(|&b| b == 0) {
        return None;
    }
    Some(h(Dom::TransportKem, &[ss_m, ss_x, ct_m, ct_x, pk_x]))
}
