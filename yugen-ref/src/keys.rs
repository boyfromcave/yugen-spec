//! Key derivation (spec §4).

use crate::hash::{h, hvar, prf, Dom, B32, B48};
use crate::params::*;
use ml_kem::{EncodedSizeUser, KemCore, MlKem1024};

pub const EXP_NK: u8 = 0x01;
pub const EXP_OVK_VIEW: u8 = 0x02;
pub const EXP_RSK: u8 = 0x03;
pub const EXP_IVK_REQ: u8 = 0x04;
pub const EXP_DKM: u8 = 0x05;
pub const EXP_RKM: u8 = 0x06;
pub const EXP_SALTM: u8 = 0x07;
pub const EXP_DELM: u8 = 0x08;

pub const KIND_STATIC: u8 = 0x00;
pub const KIND_REQUEST: u8 = 0x01;
pub const KIND_INTERNAL: u8 = 0x02;

/// Address identifier `d` (§4.3), 7 bytes: `kind || LE32(a) || LE16(b)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct AddrId {
    pub kind: u8,
    pub a: u32,
    pub b: u16,
}

impl AddrId {
    /// Static address `n`.
    pub fn stat(n: u32) -> Self {
        AddrId { kind: KIND_STATIC, a: n, b: 0 }
    }
    /// The address of payment request `(day, c)`.
    pub fn req(day: u32, c: u16) -> Self {
        AddrId { kind: KIND_REQUEST, a: day, b: c }
    }
    /// Internal (change) address `n`.
    pub fn internal(n: u32) -> Self {
        AddrId { kind: KIND_INTERNAL, a: n, b: 0 }
    }
    pub fn to_bytes(&self) -> [u8; 7] {
        let mut o = [0u8; 7];
        o[0] = self.kind;
        o[1..5].copy_from_slice(&self.a.to_le_bytes());
        o[5..].copy_from_slice(&self.b.to_le_bytes());
        o
    }
}

#[derive(Clone, Debug)]
pub struct AccountKeys {
    pub network: u8,
    pub account: u32,
    pub sk_a: B32,
    pub nk: B32,
    pub ovk_view: B32,
    pub rsk: B32,
    pub ivk_req: B32,
    pub dkm: B32,
    pub rkm: B32,
    pub saltm: B32,
    pub delm: B32,
    /// The 32-byte seed of `yugen_falcon::keygen_from_seed`.
    pub falcon_seed: B32,
}

#[derive(Clone, Debug)]
pub struct AddressKeys {
    pub d: AddrId,
    pub nk_d: B32,
    /// 48 bytes since 0.4 (SPEC-133).
    pub nkc_d: B48,
    pub rk_d: B32,
    pub rkh_d: B32,
    pub salt_d: B32,
    pub kem_d: B32,
    pub kem_z: B32,
    pub del_token: B32,
}

/// How a wallet obtained its seed, for the entropy rule of §4.1 (SPEC-138).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SeedSource {
    /// Bytes drawn from a cryptographically secure generator: 8 bits a byte.
    Random,
    /// A BIP-39 mnemonic of this many words (11 bits a word, less the checksum:
    /// 12 words carry 128 bits, 18 words 192, 24 words 256).
    Mnemonic(u32),
    /// Any other source, with the entropy its maker states.
    Declared(u32),
}

impl SeedSource {
    /// The entropy in bits the source carries for a seed of `len` bytes.
    pub fn entropy_bits(self, len: usize) -> u32 {
        match self {
            SeedSource::Random => 8 * len as u32,
            SeedSource::Mnemonic(w) => w * 11 - w * 11 / 33,
            SeedSource::Declared(b) => b,
        }
    }
}

/// The wallet's verdict on a seed (§4.1, SPEC-138).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SeedVerdict {
    /// At least `SEED_ENTROPY_MIN_BITS`: every derived key at its stated level.
    Full,
    /// Imported with less: accepted only under the permanent label that the
    /// wallet's privacy and spend authority are at NIST category 1.
    LabelledCategory1,
    /// Refused: generated with less, or imported with less and not labelled.
    Refused,
}

/// Seed-entropy rule (§4.1, SPEC-138): a wallet never *generates* a seed of
/// fewer than 256 bits of entropy; it may *import* one only if the user
/// accepts the category-1 label, which it then shows for good.
pub fn seed_verdict(source: SeedSource, len: usize, generated: bool, accept_label: bool) -> SeedVerdict {
    if !(32..=64).contains(&len) {
        return SeedVerdict::Refused;
    }
    if source.entropy_bits(len) >= SEED_ENTROPY_MIN_BITS {
        SeedVerdict::Full
    } else if !generated && accept_label {
        SeedVerdict::LabelledCategory1
    } else {
        SeedVerdict::Refused
    }
}

/// §4.1. The wallet seed is 32 to 64 bytes.
pub fn master_key(seed: &[u8]) -> Option<B32> {
    if seed.len() < 32 || seed.len() > 64 {
        return None;
    }
    Some(hvar(Dom::Master, seed))
}

fn path(network: u8, account: u32) -> [u8; 5] {
    let mut p = [0u8; 5];
    p[0] = network;
    p[1..].copy_from_slice(&account.to_le_bytes());
    p
}

pub fn derive_account(seed: &[u8], network: u8, account: u32) -> Option<AccountKeys> {
    let sk_m = master_key(seed)?;
    let p = path(network, account);
    let sk_a = prf(Dom::Acct, &sk_m, &[&p]);
    let e = |t: u8| prf(Dom::Expand, &sk_a, &[&[t]]);
    Some(AccountKeys {
        network,
        account,
        sk_a,
        nk: e(EXP_NK),
        ovk_view: e(EXP_OVK_VIEW),
        rsk: e(EXP_RSK),
        ivk_req: e(EXP_IVK_REQ),
        dkm: e(EXP_DKM),
        rkm: e(EXP_RKM),
        saltm: e(EXP_SALTM),
        delm: e(EXP_DELM),
        falcon_seed: prf(Dom::FalSeed, &sk_m, &[&p]),
    })
}

pub fn derive_address(k: &AccountKeys, d: AddrId) -> AddressKeys {
    let dl = d.to_bytes();
    let nk_d = prf(Dom::Nkd, &k.nk, &[&dl]);
    let rk_d = prf(Dom::Rk, &k.rkm, &[&dl]);
    AddressKeys {
        d,
        nk_d,
        nkc_d: crate::note::nkc(&nk_d),
        rk_d,
        rkh_d: h(Dom::Rkh, &[&rk_d]),
        salt_d: prf(Dom::Salt, &k.saltm, &[&dl]),
        kem_d: prf(Dom::KemSeed, &k.dkm, &[&dl, &[0x00]]),
        kem_z: prf(Dom::KemSeed, &k.dkm, &[&dl, &[0x01]]),
        del_token: prf(Dom::DelTok, &k.delm, &[&dl]),
    }
}

/// `sig_d = H_sig(0x01 || pk || salt_d)` (§5.1), scheme `0x01`, Falcon-512.
pub fn sigd(pk: &[u8], salt: &B32) -> B32 {
    assert_eq!(pk.len(), FALCON_PK_LEN);
    h(Dom::Sigd, &[&[SCHEME_FALCON512], pk, salt])
}

/// `sig_d = H_sig-1024(0x02 || pk || salt_d)` (§5.1, SPEC-139): scheme `0x02`,
/// Falcon-1024, 1,793-byte key, 1,826-byte body. Specified, not enabled.
pub fn sigd_1024(pk: &[u8], salt: &B32) -> B32 {
    assert_eq!(pk.len(), FALCON1024_PK_LEN);
    h(Dom::Sigd1024, &[&[SCHEME_FALCON1024], pk, salt])
}

/// The Falcon seed of a scheme other than `0x01` (§4.2, SPEC-139, SPEC-150):
/// `PRF_falcon-seed-s(sk_m, network || LE32(account) || scheme || LE32(group))`.
/// `group` 0 is the account's one key; a wallet that gives an address group its
/// own key (§19 item 1) uses that group's number. Scheme `0x01` keeps
/// `falcon_seed` of §4.2 unchanged.
pub fn falcon_seed_scheme(seed: &[u8], network: u8, account: u32, scheme: u8, group: u32) -> Option<B32> {
    assert!(scheme >= SCHEME_FALCON1024);
    let sk_m = master_key(seed)?;
    Some(prf(Dom::FalSeedS, &sk_m, &[&path(network, account), &[scheme], &group.to_le_bytes()]))
}

/// `auth_d = H_auth(rkh_d || sig_d)` (§5.1).
pub fn auth(rkh: &B32, sigd: &B32) -> B32 {
    h(Dom::Auth, &[rkh, sigd])
}

/// ML-KEM-1024 key pair from `(d, z)` by FIPS 203 `ML-KEM.KeyGen_internal`
/// (SPEC-137). Returns `(dk, ek)` in the FIPS 203 encodings (3168 and 1568
/// bytes; to be verified against FIPS 203).
pub fn kem_keypair(d: &B32, z: &B32) -> (Vec<u8>, Vec<u8>) {
    let (dk, ek) = MlKem1024::generate_deterministic(&(*d).into(), &(*z).into());
    (dk.as_bytes().to_vec(), ek.as_bytes().to_vec())
}
