//! The exit registry tree (spec §13.1.4, R-3): a sorted binary Merkle tree
//! of exit tags, with non-membership proofs for the recovery-key branch.

use crate::hash::{h, h48, hnode, Dom, B32, B48};
use crate::params::REG_DEPTH;

pub type RegPath = [B48; REG_DEPTH];
pub const REG_MIN: B32 = [0x00; 32];
pub const REG_MAX: B32 = [0xff; 32];

/// `t = H_exit-tag(nkc_d || rk_d)`.
pub fn exit_tag(nkc: &B48, rk: &B32) -> B32 {
    h(Dom::RegTag, &[nkc, rk])
}
/// `H_reg-leaf(lo || hi)`: two 32-byte tags in, 48 bytes out (SPEC-133).
pub fn reg_leaf(lo: &B32, hi: &B32) -> B48 {
    h48(Dom::RegLeaf, &[lo, hi])
}
/// `SHAKE256("Yg" || 0x00 || 0x74 || level || 0^11 || left || right)[0..48]`,
/// one Keccak-f (SPEC-134).
pub fn reg_node(level: u8, l: &B48, r: &B48) -> B48 {
    hnode(Dom::RegNode, level, &[l, r])
}
pub fn reg_empty_roots() -> [B48; REG_DEPTH + 1] {
    let mut e = [[0u8; 48]; REG_DEPTH + 1];
    e[0] = h48(Dom::RegEmpty, &[]);
    for l in 1..=REG_DEPTH {
        e[l] = reg_node(l as u8, &e[l - 1], &e[l - 1]);
    }
    e
}

/// Root from a leaf, its position and its sibling path (bit `l-1` of `pos`
/// set: the node is the right child at level `l`).
pub fn reg_root_from_path(leaf: &B48, pos: u64, path: &RegPath) -> B48 {
    let mut cur = *leaf;
    for l in 1..=REG_DEPTH {
        cur = if (pos >> (l - 1)) & 1 == 0 {
            reg_node(l as u8, &cur, &path[l - 1])
        } else {
            reg_node(l as u8, &path[l - 1], &cur)
        };
    }
    cur
}

/// Non-membership witness: the range leaf `(lo, hi)` with `lo < t < hi`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NonMember {
    pub lo: B32,
    pub hi: B32,
    pub pos: u64,
    pub path: RegPath,
}

impl NonMember {
    pub fn zero() -> Self {
        NonMember { lo: [0; 32], hi: [0; 32], pos: 0, path: [[0; 48]; REG_DEPTH] }
    }
    /// `lo < t < hi` as 256-bit big-endian integers, and the leaf is in the tree.
    pub fn verify(&self, t: &B32, root: &B48) -> bool {
        self.lo < *t
            && *t < self.hi
            && self.pos < 1u64 << REG_DEPTH
            && reg_root_from_path(&reg_leaf(&self.lo, &self.hi), self.pos, &self.path) == *root
    }
}

/// The tree over a set of tags. For sorted distinct tags `t_0 < ... < t_{m-1}`
/// with `t_{-1} = 00..00` and `t_m = ff..ff`, leaf `i` (0..=m) is
/// `H_reg-leaf(t_{i-1} || t_i)`; the remaining leaves are empty.
#[derive(Clone, Default, Debug)]
pub struct Registry {
    tags: std::collections::BTreeSet<B32>,
}

impl Registry {
    pub fn insert(&mut self, t: B32) {
        assert!(t != REG_MIN && t != REG_MAX);
        self.tags.insert(t);
    }
    pub fn contains(&self, t: &B32) -> bool {
        self.tags.contains(t)
    }
    pub(crate) fn leaves(&self) -> Vec<(B32, B32)> {
        let mut bounds = vec![REG_MIN];
        bounds.extend(self.tags.iter().copied());
        bounds.push(REG_MAX);
        bounds.windows(2).map(|w| (w[0], w[1])).collect()
    }
    fn levels(&self) -> Vec<Vec<B48>> {
        // levels[l] holds the non-empty prefix of level l.
        let e = reg_empty_roots();
        let mut cur: Vec<B48> = self.leaves().iter().map(|(a, b)| reg_leaf(a, b)).collect();
        let mut out = vec![cur.clone()];
        for l in 1..=REG_DEPTH {
            let mut next = Vec::with_capacity(cur.len() / 2 + 1);
            for c in cur.chunks(2) {
                let r = if c.len() == 2 { c[1] } else { e[l - 1] };
                next.push(reg_node(l as u8, &c[0], &r));
            }
            out.push(next.clone());
            cur = next;
        }
        out
    }
    pub fn root(&self) -> B48 {
        self.levels()[REG_DEPTH][0]
    }
    /// `None` if `t` is registered.
    pub fn non_member(&self, t: &B32) -> Option<NonMember> {
        if self.tags.contains(t) || *t == REG_MIN || *t == REG_MAX {
            return None;
        }
        let leaves = self.leaves();
        let pos = leaves.iter().position(|(lo, hi)| lo < t && t < hi)?;
        let levels = self.levels();
        let e = reg_empty_roots();
        let mut path = [[0u8; 48]; REG_DEPTH];
        for l in 1..=REG_DEPTH {
            // u64: at depth 40 the shift exceeds the width of usize on 32-bit targets.
            let sib = ((pos as u64) >> (l - 1)) ^ 1;
            path[l - 1] = usize::try_from(sib).ok().and_then(|i| levels[l - 1].get(i)).copied().unwrap_or(e[l - 1]);
        }
        Some(NonMember { lo: leaves[pos].0, hi: leaves[pos].1, pos: pos as u64, path })
    }
}
