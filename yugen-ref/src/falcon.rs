//! Falcon-512 as the statement consumes it (spec §11.3).
//!
//! The scheme is round-3 Falcon-512 with the padded encoding, as fixed by
//! `yugen-falcon` (step 0.2). `spec_verify` evaluates constraints F1..F5
//! directly with integer arithmetic and is what `check_statement` uses.
//! `YugenFalconVerifier` is `yugen-falcon`'s verifier behind the same trait;
//! the tests require the two to agree. Key generation and deterministic
//! signing are `yugen-falcon`'s (`Signer`, feature `sign`).

use crate::hash::{shake256, B32, B48};
use crate::params::*;

/// A decoded signature: the 40-byte nonce and the 512 coefficients of `s2`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sig {
    pub nonce: [u8; FALCON_NONCE_LEN],
    pub s2: Vec<i16>,
}

/// Context string of transfer signatures.
pub const TRANSFER_CONTEXT: &[u8; 15] = b"YugenTransferV1";
pub const DIGEST_LABEL: &[u8; 16] = b"YugenFalconSigV1";
pub const KEYGEN_LABEL: &[u8; 16] = b"YugenFalconKeyV1";

/// The 64-byte digest Falcon signs for a transfer (public input P7):
/// `SHAKE256("YugenFalconSigV1" || 0x0f || "YugenTransferV1" || transfer_hash)[0..64]`,
/// an 80-byte input since 0.4 (the 48-byte transfer hash, SPEC-133).
pub fn sig_digest(transfer_hash: &B48) -> [u8; 64] {
    let mut m = [0u8; 64];
    shake256(&[DIGEST_LABEL, &[TRANSFER_CONTEXT.len() as u8], TRANSFER_CONTEXT, transfer_hash], &mut m);
    m
}

/// Decodes the 897-byte public key: `0x09`, then 512 values of 14 bits,
/// most significant bit first. Values are returned as stored; the caller
/// range-checks them (constraint F1).
pub fn pk_decode_raw(pk: &[u8]) -> Option<Vec<u16>> {
    if pk.len() != FALCON_PK_LEN || pk[0] != 0x09 {
        return None;
    }
    let mut out = Vec::with_capacity(FALCON_N);
    let (mut acc, mut bits) = (0u32, 0u32);
    for &b in &pk[1..] {
        acc = (acc << 8) | b as u32;
        bits += 8;
        if bits >= 14 {
            bits -= 14;
            out.push(((acc >> bits) & 0x3fff) as u16);
        }
    }
    (out.len() == FALCON_N).then_some(out)
}

/// Canonical decoding: every coefficient below q.
pub fn pk_decode(pk: &[u8]) -> Option<Vec<u16>> {
    let h = pk_decode_raw(pk)?;
    h.iter().all(|&c| (c as u32) < FALCON_Q).then_some(h)
}

/// Encodes 512 values of at most 14 bits each. Total on any input so that
/// the statement can hash a non-canonical witness before rejecting it.
pub fn pk_encode(h: &[u16]) -> Vec<u8> {
    assert_eq!(h.len(), FALCON_N);
    let mut out = vec![0x09u8];
    let (mut acc, mut bits) = (0u32, 0u32);
    for &c in h {
        acc = (acc << 14) | (c as u32 & 0x3fff);
        bits += 14;
        while bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    out
}

/// Decodes a 666-byte padded signature (`0x39 || nonce || compressed s2`).
pub fn sig_decode(sig: &[u8]) -> Option<Sig> {
    if sig.len() != FALCON_SIG_LEN || sig[0] != 0x39 {
        return None;
    }
    let mut nonce = [0u8; FALCON_NONCE_LEN];
    nonce.copy_from_slice(&sig[1..41]);
    let d = &sig[41..];
    let total = d.len() * 8;
    let bit = |i: usize| (d[i >> 3] >> (7 - (i & 7))) & 1;
    let mut p = 0usize;
    let mut s2 = Vec::with_capacity(FALCON_N);
    for _ in 0..FALCON_N {
        if p + 8 > total {
            return None;
        }
        let sign = bit(p);
        let mut m: i32 = 0;
        for k in 1..8 {
            m = (m << 1) | bit(p + k) as i32;
        }
        p += 8;
        loop {
            if p >= total {
                return None;
            }
            let b = bit(p);
            p += 1;
            if b == 1 {
                break;
            }
            m += 0x80;
            if m > FALCON_S2_MAX {
                return None;
            }
        }
        if sign == 1 && m == 0 {
            return None;
        }
        s2.push(if sign == 1 { -m } else { m } as i16);
    }
    while p < total {
        if bit(p) != 0 {
            return None;
        }
        p += 1;
    }
    Some(Sig { nonce, s2 })
}

/// Encodes a signature into the 666-byte padded format; `None` if it does
/// not fit.
pub fn sig_encode(sig: &Sig) -> Option<Vec<u8>> {
    let mut bits: Vec<u8> = Vec::new();
    for &c in &sig.s2 {
        let (sign, m) = if c < 0 { (1u8, -(c as i32)) } else { (0u8, c as i32) };
        if m > FALCON_S2_MAX {
            return None;
        }
        bits.push(sign);
        for k in (0..7).rev() {
            bits.push(((m >> k) & 1) as u8);
        }
        for _ in 0..(m >> 7) {
            bits.push(0);
        }
        bits.push(1);
    }
    let cap = (FALCON_SIG_LEN - 41) * 8;
    if bits.len() > cap {
        return None;
    }
    bits.resize(cap, 0);
    let mut out = vec![0x39u8];
    out.extend_from_slice(&sig.nonce);
    for ch in bits.chunks(8) {
        out.push(ch.iter().fold(0u8, |a, &b| (a << 1) | b));
    }
    Some(out)
}

/// F2: hash-to-point with the fixed bound. Reads exactly `HTP_SAMPLES`
/// big-endian 16-bit samples of `SHAKE256(nonce || m)`; a sample `t` is
/// accepted iff `t < 61445` and then contributes `t mod q`. Returns the first
/// 512 accepted values, or `None` if fewer were accepted.
pub fn hash_to_point(nonce: &[u8; FALCON_NONCE_LEN], msg: &[u8]) -> Option<Vec<u16>> {
    let mut buf = vec![0u8; 2 * HTP_SAMPLES];
    shake256(&[nonce, msg], &mut buf);
    let mut c = Vec::with_capacity(FALCON_N);
    for s in buf.chunks(2) {
        let t = ((s[0] as u32) << 8) | s[1] as u32;
        if t < 5 * FALCON_Q {
            c.push((t % FALCON_Q) as u16);
            if c.len() == FALCON_N {
                return Some(c);
            }
        }
    }
    None
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FalconError {
    /// F1: a public-key coefficient is not below q.
    PkRange,
    /// F3: an `s2` coefficient is outside [-2047, 2047].
    S2Range,
    /// F2: fewer than 512 samples accepted within the fixed bound.
    HashToPoint,
    /// F5: the norm bound fails.
    Norm,
}

/// Constraints F1..F5 over a decoded key and signature.
pub fn spec_verify(h: &[u16], msg: &[u8], sig: &Sig) -> Result<(), FalconError> {
    let q = FALCON_Q as i64;
    if h.len() != FALCON_N || h.iter().any(|&c| c as u32 >= FALCON_Q) {
        return Err(FalconError::PkRange);
    }
    if sig.s2.len() != FALCON_N || sig.s2.iter().any(|&c| (c as i32).abs() > FALCON_S2_MAX) {
        return Err(FalconError::S2Range);
    }
    let c = hash_to_point(&sig.nonce, msg).ok_or(FalconError::HashToPoint)?;
    // F4: s1 = c - s2*h mod (q, x^512 + 1), centred.
    let mut prod = vec![0i64; FALCON_N];
    for i in 0..FALCON_N {
        let a = sig.s2[i] as i64;
        if a == 0 {
            continue;
        }
        for j in 0..FALCON_N {
            let t = a * h[j] as i64;
            let k = i + j;
            if k < FALCON_N {
                prod[k] += t;
            } else {
                prod[k - FALCON_N] -= t;
            }
        }
    }
    let mut norm: u64 = 0;
    for i in 0..FALCON_N {
        let mut s1 = (c[i] as i64 - prod[i]).rem_euclid(q);
        if s1 > (q - 1) / 2 {
            s1 -= q;
        }
        norm += (s1 * s1) as u64 + (sig.s2[i] as i64 * sig.s2[i] as i64) as u64;
    }
    if norm > FALCON_BOUND {
        return Err(FalconError::Norm);
    }
    Ok(())
}

/// Verification over encodings.
pub trait FalconVerifier {
    /// `pk`: 897 bytes; `digest`: the 64 bytes hashed after the nonce; `sig`: 666 bytes.
    fn verify(&self, pk: &[u8], digest: &[u8; 64], sig: &[u8]) -> bool;
}

/// The specification's own verifier (F1..F5 after canonical decoding).
pub struct SpecVerifier;
impl FalconVerifier for SpecVerifier {
    fn verify(&self, pk: &[u8], digest: &[u8; 64], sig: &[u8]) -> bool {
        match (pk_decode(pk), sig_decode(sig)) {
            (Some(h), Some(s)) => spec_verify(&h, digest, &s).is_ok(),
            _ => false,
        }
    }
}

/// `yugen-falcon`'s verifier (the pinned `fn-dsa-vrfy` 0.3.0).
pub struct YugenFalconVerifier;
impl FalconVerifier for YugenFalconVerifier {
    fn verify(&self, pk: &[u8], digest: &[u8; 64], sig: &[u8]) -> bool {
        let (Ok(pk), Ok(sig)) = (<&[u8; 897]>::try_from(pk), <&[u8; 666]>::try_from(sig)) else {
            return false;
        };
        match yugen_falcon::PublicKey::from_bytes(pk) {
            Ok(pk) => yugen_falcon::verify_digest(&pk, digest, &yugen_falcon::Signature::from_bytes(sig)).is_ok(),
            Err(_) => false,
        }
    }
}

/// Signing interface the wallet code is written against.
pub trait FalconSigner {
    fn public_key(&self) -> Vec<u8>;
    /// Returns the 666-byte signature on a 64-byte digest.
    fn sign_digest(&mut self, digest: &[u8; 64]) -> Vec<u8>;
}

/// The normative key and signer: `yugen-falcon` scheme version 1.
#[cfg(feature = "sign")]
pub struct Signer {
    sk: yugen_falcon::SecretKey,
    pk: yugen_falcon::PublicKey,
}

#[cfg(feature = "sign")]
impl Signer {
    /// `falcon_seed` is the output of the wallet's Falcon path (§4.2).
    pub fn from_seed(falcon_seed: &B32) -> Self {
        let (sk, pk) = yugen_falcon::keygen_from_seed(falcon_seed);
        Signer { sk, pk }
    }
}

/// The Falcon-1024 public key of scheme `0x02` (SPEC-139): `yugen-falcon`'s
/// `keygen_from_seed_for::<Falcon1024>` on the scheme's own seed (§4.2). Used
/// for the key-hash vectors only; scheme `0x02` is not enabled.
#[cfg(feature = "sign")]
pub fn public_key_1024(falcon_seed: &B32) -> Vec<u8> {
    let (_, pk) = yugen_falcon::keygen_from_seed_for::<yugen_falcon::Falcon1024>(falcon_seed);
    pk.as_bytes().to_vec()
}

#[cfg(feature = "sign")]
impl FalconSigner for Signer {
    fn public_key(&self) -> Vec<u8> {
        self.pk.as_bytes().to_vec()
    }
    fn sign_digest(&mut self, digest: &[u8; 64]) -> Vec<u8> {
        yugen_falcon::sign_digest_deterministic(&self.sk, digest).expect("valid key").as_bytes().to_vec()
    }
}
