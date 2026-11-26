//! The hash-only exit (spec §13.1): commit, refresh, reveal, the exit
//! registry, and the node checks X1..X8.

use crate::hash::{h, hvar, Dom, B32, B48};
use crate::keys;
use crate::note::{commitment, nullifier};
use crate::params::*;
use crate::registry::{exit_tag, Registry};
use crate::tree::{leaf_hash, root_from_path, Path};
use std::collections::{HashMap, HashSet};

pub const EXIT_VERSION: u8 = 0x00;

/// `xc = H_exit(nf || Hvar_payout(payout script) || rk_d)`.
pub fn exit_commitment(nf: &B32, payout_script: &[u8], rk: &B32) -> B32 {
    h(Dom::ExitCommit, &[nf, &hvar(Dom::Payout, payout_script), rk])
}

/// Commit message: `version || xc || t` (65 bytes).
pub fn commit_encode(xc: &B32, tag: &B32) -> Vec<u8> {
    let mut o = vec![EXIT_VERSION];
    o.extend_from_slice(xc);
    o.extend_from_slice(tag);
    o
}
pub fn commit_decode(b: &[u8]) -> Option<(B32, B32)> {
    (b.len() == 65 && b[0] == EXIT_VERSION).then(|| (b[1..33].try_into().unwrap(), b[33..].try_into().unwrap()))
}
/// Refresh message: `version || xc` (33 bytes).
pub fn refresh_encode(xc: &B32) -> Vec<u8> {
    let mut o = vec![EXIT_VERSION];
    o.extend_from_slice(xc);
    o
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reveal {
    pub asset: u32,
    pub v: u64,
    pub sigd: B32,
    pub rk: B32,
    pub nk_d: B32,
    /// 48 bytes since 0.4.
    pub rho: B48,
    pub rcm: B32,
    pub pos: u64,
    pub anchor_height: u32,
    pub path: Path,
    pub payout_script: Vec<u8>,
}

impl Reveal {
    pub fn encode(&self) -> Vec<u8> {
        let mut o = vec![EXIT_VERSION];
        o.extend_from_slice(&self.asset.to_le_bytes());
        o.extend_from_slice(&self.v.to_le_bytes());
        for x in [&self.sigd[..], &self.rk, &self.nk_d, &self.rho, &self.rcm] {
            o.extend_from_slice(x);
        }
        o.extend_from_slice(&self.pos.to_le_bytes());
        o.extend_from_slice(&self.anchor_height.to_le_bytes());
        for level in &self.path {
            for s in level {
                o.extend_from_slice(s);
            }
        }
        o.extend_from_slice(&(self.payout_script.len() as u16).to_le_bytes());
        o.extend_from_slice(&self.payout_script);
        o
    }
    pub fn decode(b: &[u8]) -> Option<Reveal> {
        // Since 0.4: `rho` and the 60 path siblings at 48 bytes.
        const FIXED: usize = 1 + 4 + 8 + 176 + 8 + 4 + 2880 + 2;
        if b.len() < FIXED || b[0] != EXIT_VERSION {
            return None;
        }
        let g = |p: usize| -> B32 { b[p..p + 32].try_into().unwrap() };
        let g48 = |p: usize| -> B48 { b[p..p + 48].try_into().unwrap() };
        let mut path = [[[0u8; 48]; 3]; TREE_DEPTH];
        let mut p = 201;
        for level in path.iter_mut() {
            for s in level.iter_mut() {
                *s = g48(p);
                p += 48;
            }
        }
        let n = u16::from_le_bytes([b[p], b[p + 1]]) as usize;
        if n == 0 || n > EXIT_PAYOUT_MAX || b.len() != FIXED + n {
            return None;
        }
        Some(Reveal {
            asset: u32::from_le_bytes(b[1..5].try_into().unwrap()),
            v: u64::from_le_bytes(b[5..13].try_into().unwrap()),
            sigd: g(13),
            rk: g(45),
            nk_d: g(77),
            rho: g48(109),
            rcm: g(157),
            pos: u64::from_le_bytes(b[189..197].try_into().unwrap()),
            anchor_height: u32::from_le_bytes(b[197..201].try_into().unwrap()),
            path,
            payout_script: b[FIXED..].to_vec(),
        })
    }
    pub fn nkc(&self) -> B48 {
        crate::note::nkc(&self.nk_d)
    }
    pub fn cm(&self) -> B48 {
        let auth = keys::auth(&h(Dom::Rkh, &[&self.rk]), &self.sigd);
        commitment(self.asset, self.v, &auth, &self.nkc(), &self.rho, &self.rcm)
    }
    pub fn nf(&self) -> B32 {
        nullifier(&self.nk_d, &self.rho, &self.cm())
    }
    pub fn xc(&self) -> B32 {
        exit_commitment(&self.nf(), &self.payout_script, &self.rk)
    }
    pub fn tag(&self) -> B32 {
        exit_tag(&self.nkc(), &self.rk)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExitError {
    /// X1
    Malformed,
    /// X1 since 0.3.1: `v` above the window's `K` in normal mode (SPEC-99)
    AboveWindowCap,
    /// X2: no pending commit with this `(xc, t)` (a commit with the same `xc`
    /// and another tag does not count, SPEC-55)
    NoCommit,
    /// X3
    CommitTooRecent,
    /// X3
    CommitExpired,
    /// X4
    BadAnchor,
    /// X5
    NotInTree,
    /// X6
    PayoutMismatch,
    /// X7
    Spent,
    /// X7
    LaterCommit,
    /// Refresh rules (SPEC-57)
    RefreshRefused,
}

/// Position of a commit in the chain: `(height, index within the block)`.
/// "Earlier" is the lexicographic order of the tuple: height first, then index (SPEC-40).
pub type CommitPos = (u32, u32);

/// Key of a pending commit: `(xc, t)` (SPEC-55, model X-1).
pub type CommitKey = (B32, B32);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Commit {
    pub pos: CommitPos,
    /// Last height at which the reveal is valid.
    pub expiry: u32,
    pub refreshed: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClaimState {
    /// Payout held: an earlier commitment with the same tag is still pending.
    Held,
    /// Voided by an earlier commitment's reveal for the same address.
    Voided,
    /// Final. In frozen mode a released claim is not paid by the exit rules;
    /// it is a frozen-mode claim settled under §13.3.9 (SPEC-59).
    Released,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Claim {
    pub commit: CommitPos,
    pub nkc: B48,
    /// The address's exit tag; only pending commits with this tag hold the claim (SPEC-56).
    pub tag: B32,
    pub v: u64,
    pub payout_script: Vec<u8>,
    pub state: ClaimState,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RevealOutcome {
    /// A claim was opened (or re-opened after being voided).
    Opened,
    /// A held claim with a later commit was voided and replaced.
    Superseded,
}

/// The exit part of node state (§13.1).
#[derive(Default, Clone)]
pub struct ExitState {
    /// Pending commitments, keyed by `(xc, t)`.
    pub commits: HashMap<CommitKey, Commit>,
    /// Exit tags of every commit ever mined (SPEC-63): a tag never leaves.
    pub registry: Registry,
    /// `nkc_d -> (payout hash, commit position that set it)`.
    pub payouts: HashMap<B48, (B32, CommitPos)>,
    pub claims: HashMap<B32, Claim>,
    pub nullifiers: HashSet<B32>,
    /// Since 0.3.1 (SPEC-99, B-4 with O-1): the gross cap `K` of the window in
    /// normal mode, above which a reveal is refused (X1); `None` in frozen mode,
    /// where a released claim is a frozen-mode claim and no cap applies.
    pub window_cap: Option<u64>,
}

impl ExitState {
    /// Records a commit. A repeated `(xc, t)` is ignored: the earliest stands.
    /// The same `xc` with another tag is a separate, inert entry (SPEC-55).
    /// The tag enters the registry for good (SPEC-63); the transaction burns
    /// `EXIT_COMMIT_FEE`, which is checked with the transaction, not here.
    pub fn commit(&mut self, xc: B32, tag: B32, pos: CommitPos) {
        if self.commits.contains_key(&(xc, tag)) {
            return;
        }
        self.commits.insert((xc, tag), Commit { pos, expiry: pos.0 + EXIT_REVEAL_MAX, refreshed: false });
        self.registry.insert(tag);
    }

    /// Refresh `0x00 || xc` at `height`: refreshes every pending commit with this
    /// `xc` that has not been refreshed and whose expiry is at most
    /// `EXIT_REFRESH_LEAD` blocks away (SPEC-57); refused if there is none.
    /// Each refreshed commit keeps its position.
    pub fn refresh(&mut self, xc: &B32, height: u32) -> Result<(), ExitError> {
        let mut any = false;
        for ((x, _), c) in self.commits.iter_mut() {
            if x == xc && !c.refreshed && height > c.pos.0 && height <= c.expiry && height + EXIT_REFRESH_LEAD >= c.expiry {
                c.refreshed = true;
                c.expiry = height + EXIT_REVEAL_MAX;
                any = true;
            }
        }
        if any { Ok(()) } else { Err(ExitError::RefreshRefused) }
    }

    /// Drops commitments whose window has closed before `height`.
    pub fn prune(&mut self, height: u32) {
        let dead: Vec<CommitKey> = self.commits.iter().filter(|(_, c)| c.expiry < height).map(|(k, _)| *k).collect();
        // Expiry removes the pending commit, never its tag (SPEC-63).
        for k in dead {
            self.commits.remove(&k);
        }
    }

    /// Checks X1..X7 for a reveal in a block at `height` and applies it.
    /// `root_at` returns the note-tree root at a grid height. X4 has no cut-off:
    /// in frozen mode the tree no longer grows (SPEC-59).
    pub fn reveal(&mut self, r: &Reveal, height: u32, root_at: &dyn Fn(u32) -> Option<B48>) -> Result<RevealOutcome, ExitError> {
        self.prune(height);
        // X1
        if r.asset != ASSET_YEC
            || r.v == 0
            || r.pos >= 1u64 << (2 * TREE_DEPTH)
            || r.payout_script.is_empty()
            || r.payout_script.len() > EXIT_PAYOUT_MAX
        {
            return Err(ExitError::Malformed);
        }
        // X1 since 0.3.1: in normal mode the released claim is a withdrawal
        // (O-1), and a withdrawal above K could never be served (B-4).
        if matches!(self.window_cap, Some(k) if r.v > k) {
            return Err(ExitError::AboveWindowCap);
        }
        let (cm, nkc) = (r.cm(), r.nkc());
        let nf = nullifier(&r.nk_d, &r.rho, &cm);
        // X2: the commit with this xc AND this address's tag.
        let key = (exit_commitment(&nf, &r.payout_script, &r.rk), exit_tag(&nkc, &r.rk));
        let c = self.commits.get(&key).ok_or(ExitError::NoCommit)?.clone();
        // X3
        if height < c.pos.0 + EXIT_REVEAL_MIN {
            return Err(ExitError::CommitTooRecent);
        }
        if height > c.expiry {
            return Err(ExitError::CommitExpired);
        }
        // X4
        if r.anchor_height % ANCHOR_GRID != 0 || r.anchor_height >= height {
            return Err(ExitError::BadAnchor);
        }
        let root = root_at(r.anchor_height).ok_or(ExitError::BadAnchor)?;
        // X5
        if root_from_path(&leaf_hash(&cm), r.pos, &r.path) != root {
            return Err(ExitError::NotInTree);
        }
        // X6
        let ph = hvar(Dom::Payout, &r.payout_script);
        let replace = match self.payouts.get(&nkc) {
            Some((p, epos)) if *p != ph => {
                if c.pos >= *epos {
                    return Err(ExitError::PayoutMismatch);
                }
                true
            }
            _ => false,
        };
        // X7
        let outcome = match self.claims.get(&nf) {
            None => {
                if self.nullifiers.contains(&nf) {
                    return Err(ExitError::Spent);
                }
                RevealOutcome::Opened
            }
            Some(cl) => match cl.state {
                ClaimState::Released => return Err(ExitError::Spent),
                ClaimState::Voided => RevealOutcome::Opened,
                ClaimState::Held => {
                    if c.pos >= cl.commit {
                        return Err(ExitError::LaterCommit);
                    }
                    RevealOutcome::Superseded
                }
            },
        };
        // Apply.
        self.commits.remove(&key);
        if replace {
            for cl in self.claims.values_mut() {
                if cl.nkc == nkc && cl.state == ClaimState::Held && cl.payout_script != r.payout_script {
                    cl.state = ClaimState::Voided;
                }
            }
        }
        let epos = match self.payouts.get(&nkc) {
            Some((_, e)) if !replace => (*e).min(c.pos),
            _ => c.pos,
        };
        self.payouts.insert(nkc, (ph, epos));
        self.nullifiers.insert(nf);
        self.claims.insert(
            nf,
            Claim { commit: c.pos, nkc, tag: key.1, v: r.v, payout_script: r.payout_script.clone(), state: ClaimState::Held },
        );
        Ok(outcome)
    }

    /// X8, run at the end of every block: a held claim is released when no
    /// pending commitment WITH THE SAME TAG is earlier than both its own and
    /// the address's registry entry (SPEC-56, model X-2; since 0.3.1 SPEC-103,
    /// model X-4: after the first reveal the tag is public, and a commit made
    /// after the entry can hold nothing). Returns the nullifiers released at `height`.
    pub fn release(&mut self, height: u32) -> Vec<B32> {
        self.prune(height + 1);
        let mut out = Vec::new();
        for (nf, cl) in self.claims.iter_mut() {
            let limit = match self.payouts.get(&cl.nkc) {
                Some((_, e)) => (*e).min(cl.commit),
                None => cl.commit,
            };
            if cl.state == ClaimState::Held && !self.commits.iter().any(|(k, c)| k.1 == cl.tag && c.pos < limit) {
                cl.state = ClaimState::Released;
                out.push(*nf);
            }
        }
        out.sort();
        out
    }
}
