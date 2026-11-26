//! The wallet statement (spec §11), evaluated directly. No proof is made.

use crate::falcon::{self, FalconError, Sig};
use crate::hash::{h, Dom, B32, B48};
use crate::keys;
use crate::note::{commitment, nkc as nkc_of, nullifier, nullifier_dummy, rho_out};
use crate::params::*;
use crate::registry::{exit_tag, NonMember};
use crate::tree::{leaf_hash, root_from_path, root_from_path_b, Path, PathB};

/// Public inputs P1..P9.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Public {
    /// 48 bytes since 0.4 (SPEC-133).
    pub anchor_root: B48,
    pub nf: [B32; 2],
    /// 48 bytes each since 0.4.
    pub cm: [B48; 2],
    pub fee: u64,
    pub vb_in: u64,
    pub vb_out: u64,
    /// `falcon::sig_digest(transfer hash)`, 64 bytes.
    pub sig_digest: [u8; 64],
    pub auth_mode: u8,
    /// Exit-registry root at the anchor height, 48 bytes since 0.4.
    pub reg_root: B48,
}

/// Witness of one spend. `v`, `pos` and `is_dummy` are wider than their
/// valid range so that the range constraints are testable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpendWitness {
    pub is_dummy: u8,
    /// Dummy preimage; used only when `is_dummy = 1`.
    pub dx: B32,
    pub v: u128,
    pub nk_d: B32,
    pub rho: B48,
    pub rcm: B32,
    pub pos: u64,
    pub path: Path,
    /// Since 0.4 (SPEC-134): the path under tree hash T1b, 40 siblings. When
    /// present, C5 is evaluated under T1b and `path` is not read.
    pub path_b: Option<Box<PathB>>,
    pub salt: B32,
    pub rkh: B32,
    /// Used only when `auth_mode = 1` and `is_dummy = 0`.
    pub rk: B32,
    /// Used only when `auth_mode = 1` and `is_dummy = 0`.
    pub reg: NonMember,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutputWitness {
    pub v: u128,
    pub auth: B32,
    pub nkc: B48,
    pub rcm: B32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Witness {
    pub spends: [SpendWitness; 2],
    pub outputs: [OutputWitness; 2],
    /// The 512 coefficients of the Falcon public key `h`.
    pub pk_h: Vec<u16>,
    /// Used only when `auth_mode = 0`.
    pub sig: Sig,
}

/// The first violated constraint. `code()` gives the specification's label.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Violation {
    C0DistinctNullifiers,
    C1Bits,
    C2Range,
    C3Dummy(u8),
    C4Nullifier(u8),
    C5Membership(u8),
    C6Output(u8),
    C7Balance,
    C8PkRange,
    C9Falcon(FalconError),
    C10Recovery(u8),
    C11Registry(u8),
}

impl Violation {
    pub fn code(&self) -> String {
        match self {
            Violation::C0DistinctNullifiers => "C0".into(),
            Violation::C1Bits => "C1".into(),
            Violation::C2Range => "C2".into(),
            Violation::C3Dummy(i) => format!("C3.{i}"),
            Violation::C4Nullifier(i) => format!("C4.{i}"),
            Violation::C5Membership(i) => format!("C5.{i}"),
            Violation::C6Output(j) => format!("C6.{j}"),
            Violation::C7Balance => "C7".into(),
            Violation::C8PkRange => "C8".into(),
            Violation::C9Falcon(e) => match e {
                FalconError::PkRange => "C8".into(),
                FalconError::HashToPoint => "C9.F2".into(),
                FalconError::S2Range => "C9.F3".into(),
                FalconError::Norm => "C9.F5".into(),
            },
            Violation::C10Recovery(i) => format!("C10.{i}"),
            Violation::C11Registry(i) => format!("C11.{i}"),
        }
    }
}

/// Evaluates C0..C11 in order and returns the first violation.
///
/// C0 (SPEC-38) is a check on the public inputs alone: the two nullifiers of
/// a transfer differ. Without it one note opened at both spends satisfies
/// C1..C11 and doubles its value (model finding T-1).
pub fn check_statement(p: &Public, w: &Witness) -> Result<(), Violation> {
    if p.nf[0] == p.nf[1] {
        return Err(Violation::C0DistinctNullifiers);
    }
    check_c1_to_c11(p, w)
}

/// The public-input prechecks of §11.1.1, made by every verifier of a leaf
/// proof (a bundle circuit included) before the proof: P8 is the consensus
/// `auth_mode` (`"P8"`), then C0 (`"C0"`).
pub fn precheck(p: &Public, consensus_auth_mode: u8) -> Result<(), &'static str> {
    precheck_scheme(p, [Some(consensus_auth_mode), None], 1)
}

/// PC-1 with one consensus mode per signature scheme (§11.1.1, §19 item 4;
/// SPEC-150): `modes[s - 1]` is `auth_mode[s]`, `None` while scheme `s` is not
/// enabled, and P8 must be `auth_mode[scheme] + 2 × (scheme − 1)` with
/// `scheme` the transfer's (1, or 2 with flag `SCHEME2`). A proof of one
/// scheme's circuits has the other scheme's mode byte refused, so it cannot be
/// replayed as the other's.
pub fn precheck_scheme(p: &Public, modes: [Option<u8>; 2], scheme: u8) -> Result<(), &'static str> {
    let want = match (scheme, modes.get(scheme.wrapping_sub(1) as usize).copied().flatten()) {
        (1 | 2, Some(m)) if m <= 1 => m + 2 * (scheme - 1),
        _ => return Err("P8"),
    };
    if p.auth_mode != want {
        return Err("P8");
    }
    if p.nf[0] == p.nf[1] {
        return Err("C0");
    }
    Ok(())
}

/// C1..C11 without C0: the statement as it stood before SPEC-38. Used only to
/// show that the SPEC-38 negative vectors pass every other constraint.
///
/// For a real spend C4 derives `nkc_i`, `sig_i`, `auth_i` and the spent
/// commitment from the witness and compares the resulting nullifier with the
/// public one, so a wrong `nk_d`, `salt`, `rkh`, `rho`, `rcm`, `v` or public
/// key surfaces as C4.
pub fn check_c1_to_c11(p: &Public, w: &Witness) -> Result<(), Violation> {
    // C1
    if p.auth_mode > 1 || w.spends.iter().any(|s| s.is_dummy > 1) {
        return Err(Violation::C1Bits);
    }
    // C2
    let lim = 1u128 << 64;
    // `rpos_i` exists only in mode 1 (SPEC-64): the mode-0 witness has no registry values.
    let rpos_bad = |s: &SpendWitness| p.auth_mode == 1 && s.reg.pos >= 1u64 << REG_DEPTH;
    if w.spends.iter().any(|s| s.v >= lim || s.pos >= 1u64 << (2 * TREE_DEPTH) || rpos_bad(s))
        || w.outputs.iter().any(|o| o.v >= lim)
    {
        return Err(Violation::C2Range);
    }
    if w.pk_h.len() != FALCON_N {
        return Err(Violation::C8PkRange);
    }
    let pk = falcon::pk_encode(&w.pk_h);
    let mut real = [None, None];
    for (idx, s) in w.spends.iter().enumerate() {
        let i = idx as u8 + 1;
        if s.is_dummy == 1 {
            // C3
            if s.v != 0 || nullifier_dummy(&s.dx) != p.nf[idx] {
                return Err(Violation::C3Dummy(i));
            }
            continue;
        }
        // C4
        let nkc = nkc_of(&s.nk_d);
        let auth = keys::auth(&s.rkh, &keys::sigd(&pk, &s.salt));
        let cm = commitment(ASSET_YEC, s.v as u64, &auth, &nkc, &s.rho, &s.rcm);
        if nullifier(&s.nk_d, &s.rho, &cm) != p.nf[idx] {
            return Err(Violation::C4Nullifier(i));
        }
        // C5
        let root = match &s.path_b {
            None => root_from_path(&leaf_hash(&cm), s.pos, &s.path),
            Some(pb) => root_from_path_b(&leaf_hash(&cm), s.pos, pb),
        };
        if root != p.anchor_root {
            return Err(Violation::C5Membership(i));
        }
        real[idx] = Some(nkc);
    }
    // C6
    for (idx, o) in w.outputs.iter().enumerate() {
        let j = idx as u8 + 1;
        let rho = rho_out(&p.nf[0], j);
        if commitment(ASSET_YEC, o.v as u64, &o.auth, &o.nkc, &rho, &o.rcm) != p.cm[idx] {
            return Err(Violation::C6Output(j));
        }
    }
    // C7: over the integers; every term is below 2^64, so u128 cannot wrap.
    let lhs = w.spends[0].v + w.spends[1].v + p.vb_in as u128;
    let rhs = w.outputs[0].v + w.outputs[1].v + p.fee as u128 + p.vb_out as u128;
    if lhs != rhs {
        return Err(Violation::C7Balance);
    }
    // C8
    if w.pk_h.iter().any(|&c| c as u32 >= FALCON_Q) {
        return Err(Violation::C8PkRange);
    }
    if p.auth_mode == 0 {
        // C9
        falcon::spec_verify(&w.pk_h, &p.sig_digest, &w.sig).map_err(Violation::C9Falcon)?;
    } else {
        for (idx, s) in w.spends.iter().enumerate() {
            let Some(nkc) = real[idx] else { continue };
            let i = idx as u8 + 1;
            // C10
            if h(Dom::Rkh, &[&s.rk]) != s.rkh {
                return Err(Violation::C10Recovery(i));
            }
            // C11
            if !s.reg.verify(&exit_tag(&nkc, &s.rk), &p.reg_root) {
                return Err(Violation::C11Registry(i));
            }
        }
    }
    Ok(())
}
