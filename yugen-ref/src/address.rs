//! Full and short addresses, locators, record keys, buckets (spec §12).

use crate::hash::{h, hvar, Dom, B32, B48};
use crate::package::ek_check;
use crate::params::*;
use bech32::{Bech32m, Hrp};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::ChaCha20Poly1305;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FullAddress {
    pub network: u8,
    pub flags: u8,
    pub ek: Vec<u8>,
    pub auth: B32,
    /// 48 bytes since 0.4.
    pub nkc: B48,
    /// 0 to 3 mailbox host names, each 1..=255 bytes.
    pub hosts: Vec<Vec<u8>>,
}

impl FullAddress {
    fn hosts_bytes(&self) -> Vec<u8> {
        let mut o = vec![self.hosts.len() as u8];
        for hst in &self.hosts {
            o.push(hst.len() as u8);
            o.extend_from_slice(hst);
        }
        o
    }
    pub fn valid(&self) -> bool {
        self.network <= NET_REGTEST
            && self.flags & !addr_flags_accepted() == 0
            && ek_check(&self.ek)
            && self.hosts.len() <= ADDR_MAX_HOSTS
            && self.hosts.iter().all(|x| !x.is_empty() && x.len() <= 255)
    }
    /// version || network || flags || ek || auth_d || nkc_d || hosts.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut o = vec![ADDR_VERSION, self.network, self.flags];
        o.extend_from_slice(&self.ek);
        o.extend_from_slice(&self.auth);
        o.extend_from_slice(&self.nkc);
        o.extend_from_slice(&self.hosts_bytes());
        o
    }
    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        let fixed = 3 + KEM_EK_LEN + 32 + 48;
        if b.len() < fixed + 1 || b[0] != ADDR_VERSION {
            return None;
        }
        let n = b[fixed] as usize;
        let mut p = fixed + 1;
        let mut hosts = Vec::new();
        for _ in 0..n {
            let l = *b.get(p)? as usize;
            hosts.push(b.get(p + 1..p + 1 + l)?.to_vec());
            p += 1 + l;
        }
        if p != b.len() {
            return None;
        }
        let a = FullAddress {
            network: b[1],
            flags: b[2],
            ek: b[3..3 + KEM_EK_LEN].to_vec(),
            auth: b[3 + KEM_EK_LEN..3 + KEM_EK_LEN + 32].try_into().unwrap(),
            nkc: b[3 + KEM_EK_LEN + 32..fixed].try_into().unwrap(),
            hosts,
        };
        a.valid().then_some(a)
    }
    pub fn ek_hash(&self) -> B32 {
        h(Dom::EkHash, &[&self.ek])
    }
    /// The 32-byte short address.
    pub fn short(&self) -> B32 {
        h(
            Dom::Addr,
            &[
                &[ADDR_VERSION, self.network, self.flags],
                &self.ek_hash(),
                &self.auth,
                &self.nkc,
                &hvar(Dom::Hosts, &self.hosts_bytes()),
            ],
        )
    }
    /// Bech32m text form: payload `version || flags || short` (34 bytes).
    pub fn short_string(&self) -> String {
        short_string(self.network, self.flags, &self.short())
    }
}

/// The flag bits a wallet accepts (§12.1): `ONCHAIN`, and since 0.4 `SCHEME2`
/// once scheme `0x02` is enabled (SPEC-139); every other bit is refused.
pub fn addr_flags_accepted() -> u8 {
    if SCHEME_FALCON1024_ENABLED { ADDR_FLAG_ONCHAIN | ADDR_FLAG_SCHEME2 } else { ADDR_FLAG_ONCHAIN }
}

pub fn short_string(network: u8, flags: u8, sa: &B32) -> String {
    let mut p = vec![ADDR_VERSION, flags];
    p.extend_from_slice(sa);
    bech32::encode::<Bech32m>(Hrp::parse(hrp_address(network)).unwrap(), &p).unwrap()
}

/// Returns `(network, flags, short address)`. Refuses an unknown version or
/// an unknown flag bit.
pub fn parse_short(s: &str) -> Option<(u8, u8, B32)> {
    let (hrp, data) = bech32::decode(s).ok()?;
    let network = [NET_MAIN, NET_TEST, NET_REGTEST].into_iter().find(|n| hrp_address(*n) == hrp.as_str())?;
    if data.len() != 34 || data[0] != ADDR_VERSION || data[1] & !addr_flags_accepted() != 0 {
        return None;
    }
    let sa: B32 = data[2..].try_into().unwrap();
    (short_string(network, data[1], &sa) == s.to_lowercase()).then_some((network, data[1], sa))
}

pub fn locator(sa: &B32) -> B32 {
    h(Dom::Loc, &[sa])
}
pub fn record_key(sa: &B32) -> B32 {
    h(Dom::Key, &[sa])
}

/// `del_hash = H_del(del_token)` (R-27).
pub fn del_hash(del_token: &B32) -> B32 {
    h(Dom::Del, &[del_token])
}

/// The stored record: `del_hash || ChaCha20-Poly1305(full address)` under the
/// record key, zero nonce, associated data = `locator || del_hash`.
/// Deterministic, so a refresh is byte-identical. Returns `(locator, record)`.
pub fn record_seal(addr: &FullAddress, del_hash: &B32) -> (B32, Vec<u8>) {
    let sa = addr.short();
    let loc = locator(&sa);
    let aead = ChaCha20Poly1305::new((&record_key(&sa)).into());
    let ad = [&loc[..], &del_hash[..]].concat();
    let ct = aead.encrypt(&[0u8; 12].into(), Payload { msg: &addr.to_bytes(), aad: &ad }).unwrap();
    let mut rec = del_hash.to_vec();
    rec.extend_from_slice(&ct);
    (loc, rec)
}

/// Host rule (R-27): the first record under a locator stands. A later write
/// is accepted only if byte-identical, or with the deletion token.
pub fn host_accepts(existing: Option<&[u8]>, new: &[u8], del_token: Option<&B32>) -> bool {
    if new.len() < 32 + 16 {
        return false;
    }
    match existing {
        None => true,
        Some(e) => e == new || del_token.map_or(false, |t| del_hash(t)[..] == e[..32]),
    }
}

/// Opens one candidate blob for a short address; `None` unless it decrypts,
/// parses, and hashes back to `sa` with the expected network and flags.
pub fn record_open(network: u8, flags: u8, sa: &B32, blob: &[u8]) -> Option<FullAddress> {
    if blob.len() < 32 {
        return None;
    }
    let ad = [&locator(sa)[..], &blob[..32]].concat();
    let aead = ChaCha20Poly1305::new((&record_key(sa)).into());
    let pt = aead.decrypt(&[0u8; 12].into(), Payload { msg: &blob[32..], aad: &ad }).ok()?;
    let a = FullAddress::from_bytes(&pt)?;
    (a.network == network && a.flags == flags && a.short() == *sa).then_some(a)
}

/// Mailbox bucket: the first `BUCKET_BITS` bits of `H_bkt(ek || LE32(epoch))`,
/// as an integer (most significant bit first).
/// The bucket written beside an on-chain package (§7.1, SPEC-92): the first
/// `PKG_BUCKET_BITS` bits of the mailbox bucket.
pub fn pkg_bucket(ek: &[u8], epoch: u32) -> u16 {
    (bucket(ek, epoch) >> (BUCKET_BITS - PKG_BUCKET_BITS)) as u16
}

/// §17.4 since 0.3.1 (SPEC-108), wallet rule: the width a sender uses while the
/// network is small. `packages` is the number of on-chain packages applied in
/// the blocks of the reference epoch (two before the anchor epoch); the width
/// is the largest `b <= PKG_BUCKET_BITS` with
/// `2^b * PKG_BUCKET_FLOOR * PKG_PACKAGES_PER_ADDRESS <= packages`, else 0.
pub fn pkg_bucket_width(packages: u64) -> u32 {
    (0..=PKG_BUCKET_BITS).rev().find(|&b| (1u64 << b) * PKG_BUCKET_FLOOR * PKG_PACKAGES_PER_ADDRESS <= packages).unwrap_or(0)
}

/// The bucket written at width `bits`: the first `bits` bits of the
/// `PKG_BUCKET_BITS`-bit bucket, the rest zero. At full width it is `pkg_bucket`.
pub fn pkg_bucket_at(ek: &[u8], epoch: u32, bits: u32) -> u16 {
    assert!(bits <= PKG_BUCKET_BITS);
    let full = pkg_bucket(ek, epoch) as u32;
    ((full >> (PKG_BUCKET_BITS - bits)) << (PKG_BUCKET_BITS - bits)) as u16
}

/// What a receiving wallet fetches for one epoch: its bucket at every width,
/// without repeats, so that it finds packages whatever width a sender used.
pub fn pkg_fetch_buckets(ek: &[u8], epoch: u32) -> Vec<u16> {
    let mut v: Vec<u16> = (0..=PKG_BUCKET_BITS).map(|b| pkg_bucket_at(ek, epoch, b)).collect();
    v.sort_unstable();
    v.dedup();
    v
}

pub fn bucket(ek: &[u8], epoch: u32) -> u32 {
    let x = h(Dom::Bkt, &[ek, &epoch.to_le_bytes()]);
    u32::from_be_bytes(x[..4].try_into().unwrap()) >> (32 - BUCKET_BITS)
}
