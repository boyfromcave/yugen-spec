//! Payment requests (spec §9).

use crate::hash::{prf, Dom, B32, B48};
use crate::keys::AddrId;
use crate::note::{commitment, rcm_request, rho_out, Note};
use crate::params::*;
use crate::transfer::{iamt_xor, itag, Transfer};
use bech32::{Bech32m, Hrp};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PaymentRequest {
    pub single_payer: bool,
    pub network: u8,
    pub asset: u32,
    /// Issue day: `issue_day(tip)` when the request was made (SPEC-62).
    pub day: u32,
    pub auth: B32,
    /// 48 bytes since 0.4.
    pub nkc: B48,
    pub k: B32,
}

/// `k = PRF_req(ivk_req, d)` with `d = (request, day, c)`.
pub fn request_key(ivk_req: &B32, day: u32, c: u16) -> B32 {
    prf(Dom::ReqKey, ivk_req, &[&AddrId::req(day, c).to_bytes()])
}

/// 122 bytes since 0.4 (`nkc_d` at 48).
pub const REQUEST_LEN: usize = 122;

/// Wallet rule (§9.1, SPEC-62): the issue day of a request made with the chain
/// tip at `tip` is the day of the wallet's own anchor, `floor(wallet_anchor(tip) /
/// DAY_BLOCKS)`, so that a payer whose tip is not behind the issuer's never sees
/// the request as not yet valid (`a < day`, §9.2).
pub fn issue_day(tip: u32) -> u32 {
    crate::transfer::wallet_anchor(tip) / DAY_BLOCKS
}

impl PaymentRequest {
    /// 106 bytes: (version | single_payer) || network || LE32(asset) ||
    /// LE32(day) || auth_d || nkc_d || k.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut o = vec![REQ_VERSION | if self.single_payer { REQ_SINGLE_PAYER } else { 0 }, self.network];
        o.extend_from_slice(&self.asset.to_le_bytes());
        o.extend_from_slice(&self.day.to_le_bytes());
        o.extend_from_slice(&self.auth);
        o.extend_from_slice(&self.nkc);
        o.extend_from_slice(&self.k);
        o
    }
    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        // Version bits 0 to 6 MUST be 0x00; bit 0 (scheme 0x02, SPEC-139) is
        // refused until that scheme is enabled.
        let accepted = if SCHEME_FALCON1024_ENABLED { REQ_SINGLE_PAYER | REQ_SCHEME2 } else { REQ_SINGLE_PAYER };
        if b.len() != REQUEST_LEN || b[0] & !accepted != REQ_VERSION || b[1] > NET_REGTEST {
            return None;
        }
        Some(PaymentRequest {
            single_payer: b[0] & REQ_SINGLE_PAYER != 0,
            network: b[1],
            asset: u32::from_le_bytes(b[2..6].try_into().unwrap()),
            day: u32::from_le_bytes(b[6..10].try_into().unwrap()),
            auth: b[10..42].try_into().unwrap(),
            nkc: b[42..90].try_into().unwrap(),
            k: b[90..122].try_into().unwrap(),
        })
    }
    pub fn to_string(&self) -> String {
        let hrp = Hrp::parse(hrp_request(self.network)).unwrap();
        bech32::encode::<Bech32m>(hrp, &self.to_bytes()).unwrap()
    }
    pub fn parse(s: &str) -> Option<Self> {
        let (hrp, data) = bech32::decode(s).ok()?;
        // bech32::decode accepts both checksums; re-encode to require Bech32m.
        let r = Self::from_bytes(&data)?;
        (hrp.as_str() == hrp_request(r.network) && r.to_string() == s.to_lowercase()).then_some(r)
    }

    /// Sender rule (§9.2): the asset is supported and the request has not
    /// expired for a transfer anchored at `anchor_height`.
    pub fn payable(&self, anchor_height: u32) -> bool {
        let day = anchor_height / DAY_BLOCKS;
        self.asset == ASSET_YEC && day >= self.day && day - self.day < REQ_LIFETIME_DAYS
    }

    /// Recipient rule (§9.3, SPEC-62), live and on restore: a payment found in an
    /// applied transfer anchored at `anchor_height` is credited when the anchor is
    /// at or after the start of day `day - 1`. There is no upper bound: a payment
    /// by a sender that ignored the refusal window of §9.2 is still credited.
    pub fn credits(&self, anchor_height: u32) -> bool {
        anchor_height >= self.day.saturating_sub(1) * DAY_BLOCKS
    }

    /// Sender side: the output note and its on-chain incoming fields.
    pub fn pay(&self, nf1: &B32, j: u8, v: u64) -> (Note, [u8; 6], [u8; 8]) {
        let note = Note {
            asset: self.asset,
            v,
            auth: self.auth,
            nkc: self.nkc,
            rho: rho_out(nf1, j),
            rcm: rcm_request(&self.k, self.asset, nf1, j),
        };
        (note, itag(&self.k, self.asset, nf1, j), iamt_xor(&self.k, self.asset, nf1, j, &v.to_le_bytes()))
    }

    /// Recipient side: rebuilds the note of output `j` (1 or 2) from the
    /// on-chain transfer alone, or `None` if the output does not pay this
    /// request. The caller credits it only as an applied output (§7.7).
    pub fn recover(&self, t: &Transfer, j: u8) -> Option<Note> {
        let i = (j - 1) as usize;
        if t.itag[i] != itag(&self.k, self.asset, &t.nf[0], j) {
            return None;
        }
        let v = u64::from_le_bytes(iamt_xor(&self.k, self.asset, &t.nf[0], j, &t.iamt[i]));
        let rho = rho_out(&t.nf[0], j);
        let rcm = rcm_request(&self.k, self.asset, &t.nf[0], j);
        let cm = commitment(self.asset, v, &self.auth, &self.nkc, &rho, &rcm);
        (cm == t.cm[i]).then_some(Note { asset: self.asset, v, auth: self.auth, nkc: self.nkc, rho, rcm })
    }
}
