//! The note tree (spec §6): 4-ary, depth 20, 48-byte nodes, framed SHAKE256
//! (tree hash T1, SPEC-134).

use crate::hash::{h48, hnode, Dom, B32, B48};
use crate::note::commitment;
use crate::params::*;

pub type Path = [[B48; 3]; TREE_DEPTH];

pub fn leaf_hash(cm: &B48) -> B48 {
    h48(Dom::Leaf, &[cm])
}

/// Internal node at `level` (1..=20) over its four children, in order: the
/// framed call `SHAKE256("Yg" || 0x00 || 0x21 || level || 0^11 || c0 || c1 ||
/// 0^24 || c2 || c3)[0..48]`, two Keccak-f, every child on a 16-byte boundary of
/// its block (tree hash T1, SPEC-134).
pub fn node_hash(level: u8, c: &[B48; 4]) -> B48 {
    assert!((1..=TREE_DEPTH as u8).contains(&level));
    hnode(Dom::Node, level, &[&c[0], &c[1], &c[2], &c[3]])
}

/// The 0.3 tree-node call, `SHA3-256(c0 || c1 || c2 || c3 || "Yg" || 0x00 ||
/// 0x21 || level)` over 32-byte children (SPEC-61), kept only for the vector
/// that shows 0.4 differs from it.
pub fn node_hash_0_3(level: u8, c: &[B32; 4]) -> B32 {
    use sha3::{Digest, Sha3_256};
    let mut s = Sha3_256::new();
    for x in c {
        s.update(x);
    }
    s.update([b'Y', b'g', 0x00, 0x21, level]);
    s.finalize().into()
}

pub fn empty_leaf() -> B48 {
    h48(Dom::Empty, &[])
}

/// `E[0]` is the empty leaf, `E[l]` the root of an empty subtree of height `l`.
pub fn empty_roots() -> [B48; TREE_DEPTH + 1] {
    let mut e = [[0u8; 48]; TREE_DEPTH + 1];
    e[0] = empty_leaf();
    for l in 1..=TREE_DEPTH {
        e[l] = node_hash(l as u8, &[e[l - 1]; 4]);
    }
    e
}

pub fn canary_root() -> B48 {
    h48(Dom::CanaryRoot, &[])
}

/// The funded canary note (§13.2): `(nk_d, note)`.
pub fn canary_note() -> (B32, crate::note::Note) {
    let nk_d = crate::hash::h(Dom::CanaryNk, &[]);
    let note = crate::note::Note {
        asset: ASSET_YEC,
        v: CANARY_VALUE,
        auth: crate::hash::h(Dom::CanaryAuth, &[]),
        nkc: crate::note::nkc(&nk_d),
        rho: h48(Dom::CanaryRho, &[]),
        rcm: crate::hash::h(Dom::CanaryRcm, &[]),
    };
    debug_assert_eq!(
        note.cm(),
        commitment(note.asset, note.v, &note.auth, &note.nkc, &note.rho, &note.rcm)
    );
    (nk_d, note)
}

/// `(nf*, cm*)` of the funded canary note.
pub fn canary_nullifier() -> (B32, B48) {
    let (nk_d, note) = canary_note();
    let cm = note.cm();
    (crate::note::nullifier(&nk_d, &note.rho, &cm), cm)
}

/// Roots of the single-system canaries A and B and of the recursion canary
/// (§13.2.1, §13.2.2). None is ever the root of the note tree.
pub fn canary_roots_single() -> [B48; 3] {
    [h48(Dom::CanaryA, &[]), h48(Dom::CanaryB, &[]), h48(Dom::CanaryR, &[])]
}

/// Root computed from a leaf hash, its position and its path.
/// Digit `g_l = (pos >> 2(l-1)) & 3` is the child index at level `l`;
/// `path[l-1]` holds the other three children in increasing index order.
pub fn root_from_path(leaf: &B48, pos: u64, path: &Path) -> B48 {
    let mut cur = *leaf;
    for l in 1..=TREE_DEPTH {
        let g = ((pos >> (2 * (l - 1))) & 3) as usize;
        let mut c = [[0u8; 48]; 4];
        let mut s = 0;
        for (i, slot) in c.iter_mut().enumerate() {
            if i == g {
                *slot = cur;
            } else {
                *slot = path[l - 1][s];
                s += 1;
            }
        }
        cur = node_hash(l as u8, &c);
    }
    cur
}

/// Append-only tree holding every leaf; adequate for reference use.
#[derive(Clone)]
pub struct Tree {
    leaves: Vec<B48>,
    empty: [B48; TREE_DEPTH + 1],
}

impl Default for Tree {
    fn default() -> Self {
        Self::new()
    }
}

impl Tree {
    pub fn new() -> Self {
        Tree { leaves: Vec::new(), empty: empty_roots() }
    }
    pub fn len(&self) -> u64 {
        self.leaves.len() as u64
    }
    /// The leaf hashes, in position order.
    pub fn leaves(&self) -> &[B48] {
        &self.leaves
    }
    pub fn is_empty(&self) -> bool {
        self.leaves.is_empty()
    }
    /// Appends a commitment; returns its position.
    pub fn append(&mut self, cm: &B48) -> u64 {
        self.leaves.push(leaf_hash(cm));
        self.leaves.len() as u64 - 1
    }
    pub fn node(&self, level: usize, idx: u64) -> B48 {
        let first = idx << (2 * level);
        if first >= self.leaves.len() as u64 {
            return self.empty[level];
        }
        if level == 0 {
            return self.leaves[idx as usize];
        }
        let c = [
            self.node(level - 1, idx * 4),
            self.node(level - 1, idx * 4 + 1),
            self.node(level - 1, idx * 4 + 2),
            self.node(level - 1, idx * 4 + 3),
        ];
        node_hash(level as u8, &c)
    }
    pub fn root(&self) -> B48 {
        self.node(TREE_DEPTH, 0)
    }
    pub fn path(&self, pos: u64) -> Path {
        assert!(pos < self.len());
        let mut p = [[[0u8; 48]; 3]; TREE_DEPTH];
        for l in 1..=TREE_DEPTH {
            let child = pos >> (2 * (l - 1));
            let parent = child >> 2;
            let g = child & 3;
            let mut s = 0;
            for i in 0..4u64 {
                if i != g {
                    p[l - 1][s] = self.node(l - 1, parent * 4 + i);
                    s += 1;
                }
            }
        }
        p
    }
}

// ------------------------------------------------- tree hash T1b (SPEC-134)

/// The T1b shape of the note tree (§6, SPEC-134): binary, depth 40, a node is
/// the framed call `SHAKE256("Yg" || 0x00 || 0x2c || level || 0^11 || left ||
/// right)[0..48]`, 112 bytes, one Keccak-f, both children on 16-byte
/// boundaries. Leaves and the empty leaf are those of T1. Specified beside T1;
/// the choice between them is open (task F-2).
pub type PathB = [B48; TREE_DEPTH_T1B];

pub fn node_hash_b(level: u8, l: &B48, r: &B48) -> B48 {
    assert!((1..=TREE_DEPTH_T1B as u8).contains(&level));
    hnode(Dom::NodeB, level, &[l, r])
}

pub fn empty_roots_b() -> [B48; TREE_DEPTH_T1B + 1] {
    let mut e = [[0u8; 48]; TREE_DEPTH_T1B + 1];
    e[0] = empty_leaf();
    for l in 1..=TREE_DEPTH_T1B {
        e[l] = node_hash_b(l as u8, &e[l - 1], &e[l - 1]);
    }
    e
}

/// Root of a T1b path: bit `l-1` of `pos` set means the node is the right child at level `l`.
pub fn root_from_path_b(leaf: &B48, pos: u64, path: &PathB) -> B48 {
    let mut cur = *leaf;
    for l in 1..=TREE_DEPTH_T1B {
        cur = if (pos >> (l - 1)) & 1 == 0 { node_hash_b(l as u8, &cur, &path[l - 1]) } else { node_hash_b(l as u8, &path[l - 1], &cur) };
    }
    cur
}

/// Append-only T1b tree over the same leaves as `Tree`.
#[derive(Clone)]
pub struct TreeB {
    leaves: Vec<B48>,
    empty: [B48; TREE_DEPTH_T1B + 1],
}

impl Default for TreeB {
    fn default() -> Self {
        Self::new()
    }
}

impl TreeB {
    pub fn new() -> Self {
        TreeB { leaves: Vec::new(), empty: empty_roots_b() }
    }
    pub fn from_leaves(leaves: &[B48]) -> Self {
        TreeB { leaves: leaves.to_vec(), empty: empty_roots_b() }
    }
    pub fn len(&self) -> u64 {
        self.leaves.len() as u64
    }
    pub fn is_empty(&self) -> bool {
        self.leaves.is_empty()
    }
    pub fn append(&mut self, cm: &B48) -> u64 {
        self.leaves.push(leaf_hash(cm));
        self.leaves.len() as u64 - 1
    }
    pub fn node(&self, level: usize, idx: u64) -> B48 {
        let first = idx << level;
        if first >= self.leaves.len() as u64 {
            return self.empty[level];
        }
        if level == 0 {
            return self.leaves[idx as usize];
        }
        node_hash_b(level as u8, &self.node(level - 1, idx * 2), &self.node(level - 1, idx * 2 + 1))
    }
    pub fn root(&self) -> B48 {
        self.node(TREE_DEPTH_T1B, 0)
    }
    pub fn path(&self, pos: u64) -> PathB {
        assert!(pos < self.len());
        let mut p = [[0u8; 48]; TREE_DEPTH_T1B];
        for l in 1..=TREE_DEPTH_T1B {
            p[l - 1] = self.node(l - 1, (pos >> (l - 1)) ^ 1);
        }
        p
    }
}
