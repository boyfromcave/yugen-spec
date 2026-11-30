//! Bundles (spec §15): the bundle transaction's bytes, the bundle statement
//! that both proof systems take as their one public input, the deposit
//! signature digest, and the node rules for connecting and disconnecting a
//! bundle (skip rule, value balances, host fees, undo data). No proof is made
//! or verified here: `connect_bundle` models §15.6 from step B6 on.

use crate::hash::{h, h48, hvar, Dom, B32, B48};
use crate::params::*;
use crate::safety::{bundle_pay, pool_step, transfer_debit, BundlePay, PoolStep};
use crate::statement::Public;
use crate::transfer::{self, DecodeError, Transfer, TxContext, FLAG_CANARY_ANY, FLAG_PKG1, FLAG_PKG1_MEMO, FLAG_VB};
use std::collections::{BTreeMap, BTreeSet};

// ------------------------------------------------------------ encoding (§15.1)

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AnchorEntry {
    pub slot: u8,
    /// 48 bytes since 0.4.
    pub anchor_root: B48,
    /// 48 bytes since 0.4.
    pub reg_root: B48,
    /// Since 0.4 (SPEC-135): the hash of the block at the anchor height, which
    /// every transfer hash of the bundle covers. 129 bytes an entry.
    pub block_hash: B32,
}

/// One anchor-table entry: `slot(1) || anchor_root(48) || reg_root(48) ||
/// block_hash(32)` since 0.4 (65 bytes in 0.3).
pub const ANCHOR_ENTRY_LEN: usize = 129;

/// The bundle tree (§15.2). A sub-bundle holds the next `count` transfers; a
/// merge holds its children in order. Since 0.5.1 (SPEC-207) a record node (a
/// sub-bundle, a merge of at least two children) carries a **record list**, one
/// payout script per proof of the node, in slot order `A`, `I1`, `I2` (only
/// with 3 or 4 inputs), `T`: `recs` has `record_slots(inputs)` entries, none
/// for a merge of one. An empty script is an unclaimed record. The `share`
/// field of 0.5.0 is dropped.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Node {
    Sub { count: u8, recs: Vec<Vec<u8>> },
    Merge { kids: Vec<Node>, recs: Vec<Vec<u8>> },
}

/// The slots of a record list (§15.2): System A's proof, System B's left and
/// right Internal proofs, System B's Top proof.
pub const SLOT_A: u8 = 0;
pub const SLOT_I1: u8 = 1;
pub const SLOT_I2: u8 = 2;
pub const SLOT_T: u8 = 3;

/// The number of records of a record node of `inputs` leaves or children
/// (§15.2, SPEC-207): `A`, `I1`, `T` for 1 or 2 inputs, and `I2` too for 3 or 4
/// (System B's split `k_L = min(k, 2)`, `k_R = k - k_L`).
pub fn record_slots(inputs: usize) -> usize {
    if inputs <= 2 { 3 } else { 4 }
}

/// The slot of entry `i` of a list of `n` records.
pub fn slot_of(i: usize, n: usize) -> u8 {
    if n == 3 && i == 2 { SLOT_T } else { i as u8 }
}

/// Since 0.5.0 (SPEC-203): a record script is empty or exactly one of the
/// templates P2SH (23 bytes), P2PKH (25) and `TX_PQPKH` (35).
pub fn payout_template_ok(s: &[u8]) -> bool {
    match s.len() {
        0 => true,
        23 => s[0] == 0xa9 && s[1] == 0x14 && s[22] == 0x87,
        25 => s[..3] == [0x76, 0xa9, 0x14] && s[23..] == [0x88, 0xac],
        35 => s[0] == 0x20 && (s[33] == 0x51 || s[33] == 0x52) && s[34] == 0xc2,
        _ => false,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Outpoint {
    pub txid: B32,
    pub index: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DepositInput {
    pub prevout: Outpoint,
    pub script_sig: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    pub transfer: Transfer,
    /// Serialized output vector; present iff the transfer has flag `VB`.
    pub vout: Option<Vec<u8>>,
    /// Transparent inputs; non-empty iff `value_balance < 0`.
    pub vin: Vec<DepositInput>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bundle {
    pub anchors: Vec<AnchorEntry>,
    pub tree: Node,
    pub records: Vec<Record>,
    /// `proof_hash` of the system A and the system B bundle proof.
    pub proof_hash: [B32; 2],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BundleError {
    Truncated,
    TrailingBytes,
    Version,
    AnchorCount,
    AnchorOrder,
    AnchorUnused,
    AnchorMissing,
    TreeKind,
    Count,
    Arity,
    Depth,
    /// More than `BUNDLE_TRANSFERS_MAX` transfers in the tree.
    Transfers,
    /// Since 0.3.2 (SPEC-109): the root's proof count exceeds `MAX_TREE_PROOFS`.
    Proofs,
    HostScript,
    /// Since 0.5.1 (SPEC-213): more than `RECORD_RUN_MAX` payee-table entries.
    PayeeCount,
    /// A script twice in the payee table.
    PayeeDuplicate,
    /// A record index beyond the payee table.
    PayeeIndex,
    /// The table is not in first-use order, or holds an entry no record uses.
    PayeeOrder,
    Transfer(DecodeError),
    CanaryFlag,
    FundedCanary,
    Vout,
    Vin,
    WithdrawalSum,
    /// Node rule B2: a slot that resolves to no valid anchor at the height.
    AnchorExpired,
    /// Since 0.4 (SPEC-139): transfers of more than one signature scheme in one bundle.
    SchemeMixed,
}

pub fn write_compact(o: &mut Vec<u8>, n: u64) {
    match n {
        0..=252 => o.push(n as u8),
        253..=0xffff => {
            o.push(0xfd);
            o.extend_from_slice(&(n as u16).to_le_bytes());
        }
        0x1_0000..=0xffff_ffff => {
            o.push(0xfe);
            o.extend_from_slice(&(n as u32).to_le_bytes());
        }
        _ => {
            o.push(0xff);
            o.extend_from_slice(&n.to_le_bytes());
        }
    }
}

struct Rd<'a> {
    b: &'a [u8],
    p: usize,
}

impl<'a> Rd<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], BundleError> {
        if self.b.len() - self.p < n {
            return Err(BundleError::Truncated);
        }
        let s = &self.b[self.p..self.p + n];
        self.p += n;
        Ok(s)
    }
    fn u8(&mut self) -> Result<u8, BundleError> {
        Ok(self.take(1)?[0])
    }
    fn b32(&mut self) -> Result<B32, BundleError> {
        Ok(self.take(32)?.try_into().unwrap())
    }
    fn b48(&mut self) -> Result<B48, BundleError> {
        Ok(self.take(48)?.try_into().unwrap())
    }
    /// Canonical compact size, as the node lines read it: the shortest form only.
    fn compact(&mut self, bad: BundleError) -> Result<u64, BundleError> {
        let (n, min) = match self.u8()? {
            0xfd => (u16::from_le_bytes(self.take(2)?.try_into().unwrap()) as u64, 253),
            0xfe => (u32::from_le_bytes(self.take(4)?.try_into().unwrap()) as u64, 0x1_0000),
            0xff => (u64::from_le_bytes(self.take(8)?.try_into().unwrap()), 0x1_0000_0000),
            x => (x as u64, 0),
        };
        if n < min {
            return Err(bad);
        }
        Ok(n)
    }
}

/// Parses a serialized output vector and returns the values and scripts.
/// Every value and the sum are at most `MAX_MONEY`.
pub fn parse_vout(b: &[u8]) -> Result<Vec<(u64, Vec<u8>)>, BundleError> {
    let mut r = Rd { b, p: 0 };
    let v = read_vout(&mut r)?;
    if r.p != b.len() {
        return Err(BundleError::Vout);
    }
    Ok(v)
}

fn read_vout(r: &mut Rd) -> Result<Vec<(u64, Vec<u8>)>, BundleError> {
    let n = r.compact(BundleError::Vout)?;
    let mut out = Vec::new();
    let mut sum = 0u64;
    for _ in 0..n {
        let v = u64::from_le_bytes(r.take(8)?.try_into().unwrap());
        if v > MAX_MONEY || sum + v > MAX_MONEY {
            return Err(BundleError::Vout);
        }
        sum += v;
        let l = r.compact(BundleError::Vout)?;
        if l > r.b.len() as u64 {
            return Err(BundleError::Truncated);
        }
        out.push((v, r.take(l as usize)?.to_vec()));
    }
    Ok(out)
}

impl Node {
    /// 0 for a sub-bundle, one more than the deepest child for a merge.
    pub fn depth(&self) -> u8 {
        match self {
            Node::Sub { .. } => 0,
            Node::Merge { kids: k, .. } => 1 + k.iter().map(|c| c.depth()).max().unwrap_or(0),
        }
    }
    pub fn transfers(&self) -> usize {
        match self {
            Node::Sub { count, .. } => *count as usize,
            Node::Merge { kids: k, .. } => k.iter().map(|c| c.transfers()).sum(),
        }
    }
    /// The proof-count cell (§15.3, SPEC-109): a leaf counts 1, a sub-bundle or a
    /// merge 1 plus the counts of its children. Never above 69,905 for a tree
    /// within the shape limits, so it fits the cell's 32 bits.
    pub fn proofs(&self) -> u32 {
        match self {
            Node::Sub { count, .. } => 1 + *count as u32,
            Node::Merge { kids: k, .. } => 1 + k.iter().map(|c| c.proofs()).sum::<u32>(),
        }
    }
    /// A sub-bundle whose every proof is claimed by `script` (one prover for the
    /// whole node; empty = every slot unclaimed).
    pub fn sub(count: u8, script: Vec<u8>) -> Node {
        Node::Sub { count, recs: vec![script; record_slots(count as usize)] }
    }
    /// An unclaimed merge over `kids`.
    pub fn merge(kids: Vec<Node>) -> Node {
        Node::merge_with(kids, vec![])
    }
    /// A merge whose every proof is claimed by `script`; a merge of one child
    /// has no record list.
    pub fn merge_with(kids: Vec<Node>, script: Vec<u8>) -> Node {
        let n = if kids.len() >= 2 { record_slots(kids.len()) } else { 0 };
        Node::Merge { kids, recs: vec![script; n] }
    }
    /// The number of leaves (a sub-bundle) or children (a merge).
    pub fn inputs(&self) -> usize {
        match self {
            Node::Sub { count, .. } => *count as usize,
            Node::Merge { kids, .. } => kids.len(),
        }
    }
    /// Whether the node carries a record list (§15.2): every sub-bundle and
    /// every merge of at least two children.
    pub fn has_record(&self) -> bool {
        match self {
            Node::Sub { .. } => true,
            Node::Merge { kids, .. } => kids.len() >= 2,
        }
    }
    /// The record list as `(slot, script)`, in slot order.
    pub fn records(&self) -> Vec<(u8, &[u8])> {
        let recs = match self {
            Node::Sub { recs, .. } | Node::Merge { recs, .. } => recs,
        };
        recs.iter().enumerate().map(|(i, s)| (slot_of(i, recs.len()), s.as_slice())).collect()
    }
    /// The work weight of the proof in `slot` (§13.3.3 since 0.5.1, SPEC-209).
    pub fn work(&self, slot: u8) -> u64 {
        let sub = matches!(self, Node::Sub { .. });
        match slot {
            SLOT_A => WORK_A[self.inputs() - 1],
            SLOT_I1 | SLOT_I2 => if sub { WORK_BI_S } else { WORK_BI_M },
            _ => if sub { WORK_BT_S } else { WORK_BT_M },
        }
    }
    /// Every claimed script of the tree, once, in first-use order over the
    /// record order (nodes in preorder, slots in order): the payee table.
    pub fn payees(&self) -> Vec<Vec<u8>> {
        fn walk(n: &Node, out: &mut Vec<Vec<u8>>) {
            for (_, s) in n.records() {
                if !s.is_empty() && !out.iter().any(|x| x == s) {
                    out.push(s.to_vec());
                }
            }
            if let Node::Merge { kids, .. } = n {
                kids.iter().for_each(|k| walk(k, out));
            }
        }
        let mut out = Vec::new();
        walk(self, &mut out);
        out
    }
    /// The nodes with each record as `LE16(index)`: 0 unclaimed, `i` the `i`-th
    /// entry of `table` (a script the table does not hold is written as 0).
    fn encode(&self, o: &mut Vec<u8>, table: &[Vec<u8>]) {
        let put = |o: &mut Vec<u8>, recs: &Vec<Vec<u8>>| {
            for s in recs {
                let i = if s.is_empty() { 0 } else { table.iter().position(|x| x == s).map_or(0, |p| p as u16 + 1) };
                o.extend_from_slice(&i.to_le_bytes());
            }
        };
        match self {
            Node::Sub { count, recs } => {
                o.push(0x00);
                o.push(*count);
                put(o, recs);
            }
            Node::Merge { kids: k, recs } => {
                o.push(0x01);
                o.push(k.len() as u8);
                put(o, recs);
                for c in k {
                    c.encode(o, table);
                }
            }
        }
    }
    /// `budget` is the number of merge levels still allowed below this node.
    /// `seen` is the number of table entries used so far: an index is at most
    /// `seen + 1` (first-use order, SPEC-213).
    fn decode(r: &mut Rd, budget: u8, table: &[Vec<u8>], seen: &mut usize) -> Result<Node, BundleError> {
        match r.u8()? {
            0x00 => {
                let count = r.u8()?;
                if count == 0 || count as usize > BUNDLE_LEAVES_MAX {
                    return Err(BundleError::Count);
                }
                let recs = (0..record_slots(count as usize)).map(|_| read_record(r, table, seen)).collect::<Result<_, _>>()?;
                Ok(Node::Sub { count, recs })
            }
            0x01 => {
                if budget == 0 {
                    return Err(BundleError::Depth);
                }
                let k = r.u8()? as usize;
                if k == 0 || k > BUNDLE_ARITY_MAX {
                    return Err(BundleError::Arity);
                }
                // A merge of one child carries no record list (SPEC-202, SPEC-207).
                let n = if k >= 2 { record_slots(k) } else { 0 };
                let recs = (0..n).map(|_| read_record(r, table, seen)).collect::<Result<_, _>>()?;
                let kids = (0..k).map(|_| Node::decode(r, budget - 1, table, seen)).collect::<Result<_, _>>()?;
                Ok(Node::Merge { kids, recs })
            }
            _ => Err(BundleError::TreeKind),
        }
    }
}

/// A record (§15.2 since 0.5.1, SPEC-213): `LE16(index)`, 0 for unclaimed, else
/// the 1-based index of its script in the payee table. An index beyond the table
/// is `PayeeIndex`; one that skips an unused entry is `PayeeOrder`.
fn read_record(r: &mut Rd, table: &[Vec<u8>], seen: &mut usize) -> Result<Vec<u8>, BundleError> {
    let i = u16::from_le_bytes(r.take(2)?.try_into().unwrap()) as usize;
    if i == 0 {
        return Ok(vec![]);
    }
    if i > table.len() {
        return Err(BundleError::PayeeIndex);
    }
    if i > *seen + 1 {
        return Err(BundleError::PayeeOrder);
    }
    *seen = (*seen).max(i);
    Ok(table[i - 1].clone())
}

/// The payee table (§15.2 since 0.5.1, SPEC-213): `LE16(count)`, then `count`
/// entries `script_len || script`, each an exact payout template (never empty),
/// no script twice, at most `RECORD_RUN_MAX` entries.
fn read_payees(r: &mut Rd) -> Result<Vec<Vec<u8>>, BundleError> {
    let n = u16::from_le_bytes(r.take(2)?.try_into().unwrap()) as usize;
    if n > RECORD_RUN_MAX {
        return Err(BundleError::PayeeCount);
    }
    let mut table: Vec<Vec<u8>> = Vec::with_capacity(n);
    for _ in 0..n {
        let l = r.u8()? as usize;
        if l == 0 || !PAYOUT_SCRIPT_LENS.contains(&l) {
            return Err(BundleError::HostScript);
        }
        let script = r.take(l)?.to_vec();
        if !payout_template_ok(&script) {
            return Err(BundleError::HostScript);
        }
        if table.contains(&script) {
            return Err(BundleError::PayeeDuplicate);
        }
        table.push(script);
    }
    Ok(table)
}

/// The tree field (§15.2): the payee table, then the nodes; every table entry
/// is used, in first-use order.
fn read_tree(r: &mut Rd) -> Result<Node, BundleError> {
    let table = read_payees(r)?;
    let mut seen = 0;
    let tree = Node::decode(r, BUNDLE_DEPTH_MAX, &table, &mut seen)?;
    if seen != table.len() {
        return Err(BundleError::PayeeOrder);
    }
    Ok(tree)
}

/// The limits of §15.2 that the node checks on a decoded tree: at most
/// `BUNDLE_TRANSFERS_MAX` transfers, then (since 0.3.2, SPEC-109) a root proof
/// count of at most `MAX_TREE_PROOFS`.
pub fn check_tree(tree: &Node) -> Result<(), BundleError> {
    if tree.transfers() > BUNDLE_TRANSFERS_MAX {
        return Err(BundleError::Transfers);
    }
    if tree.proofs() > MAX_TREE_PROOFS {
        return Err(BundleError::Proofs);
    }
    Ok(())
}

/// The tree field alone (§15.2): decoded with the shape limits, then `check_tree`.
pub fn decode_tree(b: &[u8]) -> Result<Node, BundleError> {
    let mut r = Rd { b, p: 0 };
    let tree = read_tree(&mut r)?;
    check_tree(&tree)?;
    if r.p != b.len() {
        return Err(BundleError::TrailingBytes);
    }
    Ok(tree)
}

pub fn encode_tree(tree: &Node) -> Vec<u8> {
    encode_tree_with(tree, &tree.payees())
}

/// The tree field with a given payee table (the canonical one is `tree.payees()`;
/// any other is for negative vectors).
pub fn encode_tree_with(tree: &Node, table: &[Vec<u8>]) -> Vec<u8> {
    let mut o = (table.len() as u16).to_le_bytes().to_vec();
    for s in table {
        o.push(s.len() as u8);
        o.extend_from_slice(s);
    }
    tree.encode(&mut o, table);
    o
}

fn transfer_len(flags: u16) -> usize {
    let mut n = transfer::FIXED_LEN + if flags & FLAG_VB != 0 { 8 } else { 0 };
    for j in 0..2 {
        if flags & (FLAG_PKG1 << j) != 0 {
            n += if flags & (FLAG_PKG1_MEMO << j) != 0 { PKG_FIELD_LONG } else { PKG_FIELD_SHORT };
        }
    }
    n
}

impl Bundle {
    pub fn encode(&self) -> Vec<u8> {
        let mut o = vec![BUNDLE_VERSION, self.anchors.len() as u8];
        for a in &self.anchors {
            o.push(a.slot);
            o.extend_from_slice(&a.anchor_root);
            o.extend_from_slice(&a.reg_root);
            o.extend_from_slice(&a.block_hash);
        }
        o.extend_from_slice(&encode_tree(&self.tree));
        for r in &self.records {
            o.extend_from_slice(&r.transfer.encode());
            if let Some(v) = &r.vout {
                o.extend_from_slice(v);
            }
            if r.transfer.value_balance < 0 {
                write_compact(&mut o, r.vin.len() as u64);
                for i in &r.vin {
                    o.extend_from_slice(&i.prevout.txid);
                    o.extend_from_slice(&i.prevout.index.to_le_bytes());
                    write_compact(&mut o, i.script_sig.len() as u64);
                    o.extend_from_slice(&i.script_sig);
                }
            }
        }
        o.extend_from_slice(&self.proof_hash[0]);
        o.extend_from_slice(&self.proof_hash[1]);
        o
    }

    /// Strict decoding with every static check of §15.1 (rule B1).
    pub fn decode(b: &[u8]) -> Result<Bundle, BundleError> {
        let mut r = Rd { b, p: 0 };
        if r.u8()? != BUNDLE_VERSION {
            return Err(BundleError::Version);
        }
        let na = r.u8()? as usize;
        if na == 0 || na > BUNDLE_ANCHORS_MAX {
            return Err(BundleError::AnchorCount);
        }
        let mut anchors = Vec::new();
        for _ in 0..na {
            anchors.push(AnchorEntry { slot: r.u8()?, anchor_root: r.b48()?, reg_root: r.b48()?, block_hash: r.b32()? });
        }
        // Ascending anchor heights, read off the slots alone: valid anchor heights
        // are consecutive grid points, so slots rise by 1 to 5 and span at most 5.
        let step = |a: u8, b: u8| b.wrapping_sub(a);
        if anchors.windows(2).any(|w| !(1..=5).contains(&step(w[0].slot, w[1].slot))) || step(anchors[0].slot, anchors[na - 1].slot) > 5 {
            return Err(BundleError::AnchorOrder);
        }
        let tree = read_tree(&mut r)?;
        check_tree(&tree)?;
        let (nf_star, _) = crate::tree::canary_nullifier();
        let mut used = vec![false; na];
        let mut records = Vec::new();
        for _ in 0..tree.transfers() {
            if r.b.len() - r.p < transfer::FIXED_LEN {
                return Err(BundleError::Truncated);
            }
            let flags = u16::from_le_bytes([r.b[r.p + 2], r.b[r.p + 3]]);
            let len = transfer_len(flags & transfer::FLAG_MASK);
            let t = Transfer::decode(r.take(len)?).map_err(BundleError::Transfer)?;
            if flags & FLAG_CANARY_ANY != 0 {
                return Err(BundleError::CanaryFlag);
            }
            if t.nf.contains(&nf_star) {
                return Err(BundleError::FundedCanary);
            }
            match anchors.iter().position(|a| a.slot == t.anchor_slot) {
                Some(i) => used[i] = true,
                None => return Err(BundleError::AnchorMissing),
            }
            let mut vout = None;
            let mut vin = Vec::new();
            if t.value_balance != 0 {
                let start = r.p;
                let outs = read_vout(&mut r)?;
                vout = Some(r.b[start..r.p].to_vec());
                if t.value_balance > 0 && outs.iter().map(|o| o.0).sum::<u64>() != t.value_balance as u64 {
                    return Err(BundleError::WithdrawalSum);
                }
            }
            if t.value_balance < 0 {
                let n = r.compact(BundleError::Vin)?;
                if n == 0 {
                    return Err(BundleError::Vin);
                }
                let mut seen = BTreeSet::new();
                for _ in 0..n {
                    let prevout = Outpoint { txid: r.b32()?, index: u32::from_le_bytes(r.take(4)?.try_into().unwrap()) };
                    if !seen.insert(prevout) {
                        return Err(BundleError::Vin);
                    }
                    let l = r.compact(BundleError::Vin)?;
                    if l > r.b.len() as u64 {
                        return Err(BundleError::Truncated);
                    }
                    vin.push(DepositInput { prevout, script_sig: r.take(l as usize)?.to_vec() });
                }
            }
            records.push(Record { transfer: t, vout, vin });
        }
        if used.iter().any(|u| !u) {
            return Err(BundleError::AnchorUnused);
        }
        // Since 0.4 (SPEC-139): one signature scheme per bundle.
        if records.windows(2).any(|w| (w[0].transfer.aux_flags ^ w[1].transfer.aux_flags) & transfer::FLAG_SCHEME2 != 0) {
            return Err(BundleError::SchemeMixed);
        }
        let proof_hash = [r.b32()?, r.b32()?];
        if r.p != b.len() {
            return Err(BundleError::TrailingBytes);
        }
        Ok(Bundle { anchors, tree, records, proof_hash })
    }
}

// ----------------------------------------------- the bundle statement (§15.3)

/// The 345 bytes of a leaf's public inputs P1 to P9, in order (281 in 0.3):
/// `anchor_root` 0, `nf_1` 48, `nf_2` 80, `cm_1` 112, `cm_2` 160, `fee` 208,
/// `vb_in` 216, `vb_out` 224, `m` 232, `auth_mode` 296, `reg_root` 297.
pub const LEAF_PI_LEN: usize = 345;
pub const PI_AUTH_MODE: usize = 296;
pub fn leaf_pi_bytes(p: &Public) -> Vec<u8> {
    let mut m = Vec::with_capacity(LEAF_PI_LEN);
    m.extend_from_slice(&p.anchor_root);
    for x in p.nf.iter() {
        m.extend_from_slice(x);
    }
    for x in p.cm.iter() {
        m.extend_from_slice(x);
    }
    for x in [p.fee, p.vb_in, p.vb_out] {
        m.extend_from_slice(&x.to_le_bytes());
    }
    m.extend_from_slice(&p.sig_digest);
    m.push(p.auth_mode);
    m.extend_from_slice(&p.reg_root);
    debug_assert_eq!(m.len(), LEAF_PI_LEN);
    m
}

pub fn leaf_pi_digest(p: &Public) -> B32 {
    h(Dom::LeafPi, &[&leaf_pi_bytes(p)])
}

/// System A's leaf public-input hash input, 0.4 layout (Appendix A.1, SPEC-144;
/// binding from the release that builds it): `anchor_root || nf_1 || nf_2 ||
/// cm_1 || cm_2 || reg_root || m || LE64(fee) || LE64(vb_in) || LE64(vb_out) ||
/// mode || tag`, 372 bytes, with the 27-byte tag of the mode byte.
pub fn ea_input(pi: &[u8]) -> Vec<u8> {
    assert_eq!(pi.len(), LEAF_PI_LEN);
    let mut x = Vec::with_capacity(372);
    x.extend_from_slice(&pi[0..208]); // anchor_root, nf_1, nf_2, cm_1, cm_2
    x.extend_from_slice(&pi[297..345]); // reg_root
    x.extend_from_slice(&pi[232..296]); // m
    x.extend_from_slice(&pi[208..232]); // fee, vb_in, vb_out
    x.push(pi[PI_AUTH_MODE]);
    x.extend_from_slice(format!("YugenProofA-wallet-mode{}-v1", pi[PI_AUTH_MODE]).as_bytes());
    assert_eq!(x.len(), 372);
    x
}

/// `E_A(pi) = SHAKE256(ea_input(pi))[0..32]`, unframed (§3.3, A.1).
pub fn ea(pi: &[u8]) -> B32 {
    let mut o = [0u8; 32];
    crate::hash::shake256(&[&ea_input(pi)], &mut o);
    o
}

/// System B's 44 public words (Appendix A.2): `pi[0..296] || pi[296] || 7 zero
/// bytes || pi[297..345]`, 352 bytes read as little-endian 64-bit words.
pub fn eb_bytes(pi: &[u8]) -> Vec<u8> {
    assert_eq!(pi.len(), LEAF_PI_LEN);
    let mut x = pi[..PI_AUTH_MODE + 1].to_vec();
    x.extend_from_slice(&[0u8; 7]);
    x.extend_from_slice(&pi[PI_AUTH_MODE + 1..]);
    assert_eq!(x.len(), 44 * 8);
    x
}

/// The record cell of one slot (§15.3 since 0.5.1, SPEC-208): 32 zero bytes when
/// the slot is unclaimed, else `H_host-rec(Hvar_host-script(script) || LE16(0))`
/// (the value 0.5.0 gave a claimed record).
pub fn rec_cell(script: &[u8]) -> B32 {
    if script.is_empty() { [0u8; 32] } else { h(Dom::HostRec, &[&hvar(Dom::HostScript, script), &[0, 0]]) }
}

/// The four record cells of a node in slot order `A`, `I1`, `I2`, `T`; an absent
/// slot (`I2` of a node of 1 or 2 inputs, every slot of a merge of one) is zero.
pub fn node_cells(node: &Node) -> [B32; 4] {
    let mut c = [[0u8; 32]; 4];
    for (slot, script) in node.records() {
        c[slot as usize] = rec_cell(script);
    }
    c
}

/// The `attr` cell of every node (§15.3 since 0.5.1, SPEC-208):
/// `H_node-recs(c_A || c_I1 || c_I2 || c_T)`.
pub fn node_attr(node: &Node) -> B32 {
    let c = node_cells(node);
    h(Dom::NodeRecs, &[&c[0], &c[1], &c[2], &c[3]])
}

/// `H_bundle-node` over the six cells (§15.3): `depth || auth_mode || LE16(count)
/// || content || attr || LE32(proofs)`, 72 bytes. The proof count is last so that
/// `content` and `attr` keep their 8-byte-aligned offsets in the absorbed block.
fn node_hash(depth: u8, mode: u8, count: u16, content: &B32, attr: &B32, proofs: u32) -> B32 {
    h(Dom::BundleNode, &[&[depth, mode], &count.to_le_bytes(), content, attr, &proofs.to_le_bytes()])
}

/// The digest of a node over the leaf digests it covers (`lpis` starts at the
/// node's first leaf). Returns the digest and the number of leaves consumed.
pub fn node_digest(node: &Node, lpis: &[B32], mode: u8) -> (B32, usize) {
    match node {
        Node::Sub { count, .. } => {
            let n = *count as usize;
            let list = hvar(Dom::BundleList, &lpis[..n].concat());
            (node_hash(0, mode, n as u16, &list, &node_attr(node), node.proofs()), n)
        }
        Node::Merge { kids, .. } => {
            let (mut at, mut ds) = (0, Vec::new());
            for k in kids {
                let (d, n) = node_digest(k, &lpis[at..], mode);
                ds.extend_from_slice(&d);
                at += n;
            }
            (node_hash(node.depth(), mode, kids.len() as u16, &hvar(Dom::BundleKids, &ds), &node_attr(node), node.proofs()), at)
        }
    }
}

/// `bstmt`: the one public input of the bundle proof in each system.
pub fn bundle_statement(tree: &Node, lpis: &[B32], mode: u8) -> B32 {
    let (d, n) = node_digest(tree, lpis, mode);
    assert_eq!(n, lpis.len());
    d
}

pub fn proof_hash(system: u8, proof: &[u8]) -> B32 {
    let mut x = vec![system];
    x.extend_from_slice(proof);
    hvar(Dom::Proof, &x)
}

/// What the node recomputes for one bundled transfer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LeafView {
    pub anchor_height: u32,
    pub transfer_hash: B48,
    pub public: Public,
    pub lpi: B32,
}

/// Rules B2 to B4: resolves the anchor table at height `h` and recomputes each
/// transfer's hash, public inputs and leaf digest, and the bundle statement.
/// The table's roots are compared with the chain's by the caller (`roots`
/// returns the note-tree root and the registry root at a height).
pub fn bundle_views(b: &Bundle, branch_id: u32, network: u8, h_block: u32, mode: u8) -> Result<(Vec<LeafView>, B32), BundleError> {
    let mut heights = Vec::new();
    for a in &b.anchors {
        heights.push(transfer::resolve_anchor(a.slot, h_block).ok_or(BundleError::AnchorExpired)?);
    }
    if heights.windows(2).any(|w| w[0] >= w[1]) {
        return Err(BundleError::AnchorOrder);
    }
    let mut views = Vec::new();
    for r in &b.records {
        let i = b.anchors.iter().position(|a| a.slot == r.transfer.anchor_slot).ok_or(BundleError::AnchorMissing)?;
        let ctx = TxContext {
            branch_id,
            network,
            anchor_height: heights[i],
            anchor_root: b.anchors[i].anchor_root,
            anchor_block_hash: b.anchors[i].block_hash,
            vout: r.vout.clone().unwrap_or_default(),
        };
        let th = transfer::transfer_hash(&r.transfer, &ctx);
        let (vb_in, vb_out) = r.transfer.vb_split();
        let public = Public {
            anchor_root: b.anchors[i].anchor_root,
            nf: r.transfer.nf,
            cm: r.transfer.cm,
            fee: r.transfer.fee(),
            vb_in,
            vb_out,
            sig_digest: crate::falcon::sig_digest(&th),
            auth_mode: mode,
            reg_root: b.anchors[i].reg_root,
        };
        let lpi = leaf_pi_digest(&public);
        views.push(LeafView { anchor_height: heights[i], transfer_hash: th, public, lpi });
    }
    let lpis: Vec<B32> = views.iter().map(|v| v.lpi).collect();
    let stmt = bundle_statement(&b.tree, &lpis, mode);
    Ok((views, stmt))
}

// ------------------------------------------------ deposit signatures (§15.5)

pub fn prevouts_hash(prevouts: &[Outpoint]) -> B32 {
    let mut x = Vec::new();
    for p in prevouts {
        x.extend_from_slice(&p.txid);
        x.extend_from_slice(&p.index.to_le_bytes());
    }
    hvar(Dom::DepPrevouts, &x)
}

/// The digest that every signature check of input `k` of a deposit signs.
/// 165-byte body since 0.4 (the 48-byte transfer hash).
pub fn deposit_sighash(branch_id: u32, network: u8, transfer_hash: &B48, prevouts: &[Outpoint], k: u32, amount: u64, script_code: &[u8]) -> B32 {
    let p = prevouts[k as usize];
    h(
        Dom::DepSig,
        &[
            &branch_id.to_le_bytes(),
            &[network],
            transfer_hash,
            &prevouts_hash(prevouts),
            &k.to_le_bytes(),
            &p.txid,
            &p.index.to_le_bytes(),
            &amount.to_le_bytes(),
            &hvar(Dom::DepScript, script_code),
        ],
    )
}

/// Since 0.5.4 (§15.5): the script of a coin that a deposit in a bundle may
/// spend: exactly P2PKH or `TX_PQPKH` (scheme 1 or 2), byte for byte. Any other
/// coin (P2SH among them) deposits by a leaf transfer.
pub fn deposit_script_ok(s: &[u8]) -> bool {
    matches!(s.len(), 25 | 35) && payout_template_ok(s)
}

/// Since 0.5.4 (§15.5): the transparent outputs a bundle creates, in list
/// order: `(transfer, index, value, script)`, the index counted over the
/// records of every transfer before it, applied or not.
pub fn record_outputs(b: &Bundle) -> Vec<(usize, u32, u64, Vec<u8>)> {
    let mut out = Vec::new();
    let mut at = 0u32;
    for (i, r) in b.records.iter().enumerate() {
        if let Some(v) = &r.vout {
            for (value, script) in parse_vout(v).expect("decoded") {
                out.push((i, at, value, script));
                at += 1;
            }
        }
    }
    out
}

// ------------------------------------------------- the envelope (§7.9, §15.1)

/// The fields of the transaction that holds a leaf transfer or a bundle,
/// outside its Yugen field: the counts of its own transparent inputs and
/// outputs, whether it has a Sprout or Sapling part, its lock time and its
/// expiry height.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Envelope {
    pub vin: usize,
    pub vout: usize,
    pub shielded: bool,
    pub lock_time: u32,
    pub expiry_height: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EnvelopeError {
    /// A transparent input or output of the transaction itself where none is allowed.
    Transparent,
    /// A Sprout or Sapling part.
    Shielded,
    LockTime,
    Expiry,
    /// The anchor that fixes the expiry resolves at no valid height (rule B2, §7.9 rule 2).
    Anchor,
}

/// Since 0.5.4: the bundle's anchor height `h_a`, the height its first anchor
/// table entry resolves to at `h` (the lowest of the table, rule B1).
pub fn bundle_anchor_height(b: &Bundle, h: u32) -> Option<u32> {
    transfer::resolve_anchor(b.anchors.first()?.slot, h)
}

/// §15.1 since 0.5.4 (rule B1a): a bundle transaction has no transparent input
/// or output of its own (its records carry them), no Sprout or Sapling part,
/// lock time 0, and expiry height `h_a + ANCHOR_WINDOW`.
pub fn check_bundle_envelope(b: &Bundle, h: u32, e: &Envelope) -> Result<(), EnvelopeError> {
    if e.vin != 0 || e.vout != 0 {
        return Err(EnvelopeError::Transparent);
    }
    if e.shielded {
        return Err(EnvelopeError::Shielded);
    }
    if e.lock_time != 0 {
        return Err(EnvelopeError::LockTime);
    }
    let ha = bundle_anchor_height(b, h).ok_or(EnvelopeError::Anchor)?;
    if e.expiry_height != transfer::expiry_height(ha) {
        return Err(EnvelopeError::Expiry);
    }
    Ok(())
}

/// §7.9 rule 1a (0.5.3): without flag `VB` the transaction has no transparent
/// input or output; with no transparent input its lock time is 0 and its expiry
/// height `h_a + ANCHOR_WINDOW`. No Sprout or Sapling part, as every Yugen
/// transaction.
pub fn check_leaf_envelope(t: &Transfer, h: u32, e: &Envelope) -> Result<(), EnvelopeError> {
    if t.value_balance == 0 && (e.vin != 0 || e.vout != 0) {
        return Err(EnvelopeError::Transparent);
    }
    if e.shielded {
        return Err(EnvelopeError::Shielded);
    }
    if e.vin == 0 {
        if e.lock_time != 0 {
            return Err(EnvelopeError::LockTime);
        }
        let ha = transfer::resolve_anchor(t.anchor_slot, h).ok_or(EnvelopeError::Anchor)?;
        if e.expiry_height != transfer::expiry_height(ha) {
            return Err(EnvelopeError::Expiry);
        }
    }
    Ok(())
}

// --------------------------------------------- the recursion canary (§13.2.2)

/// The public inputs of the canary leaf: `nf_1 = nf_2`, so precheck PC-2
/// refuses it and no bundle circuit can hold it.
pub fn recursion_canary_public(branch_id: u32, network: u8, system: u8, vout: &[u8], mode: u8) -> Public {
    let claim = h(Dom::CanaryClaim, &[&branch_id.to_le_bytes(), &[network, system], &hvar(Dom::Tout, vout)]);
    let mut m = [0u8; 64];
    m[..32].copy_from_slice(&claim);
    Public { anchor_root: h48(Dom::CanaryR, &[]), nf: [[0; 32]; 2], cm: [[0; 48]; 2], fee: 0, vb_in: 0, vb_out: 0, sig_digest: m, auth_mode: mode, reg_root: [0; 48] }
}

/// `bstmt` of a recursion canary claim: a sub-bundle of the one canary leaf with
/// the empty host record.
pub fn recursion_canary_statement(branch_id: u32, network: u8, system: u8, vout: &[u8], mode: u8) -> B32 {
    let lpi = leaf_pi_digest(&recursion_canary_public(branch_id, network, system, vout, mode));
    bundle_statement(&Node::sub(1, vec![]), &[lpi], mode)
}

// ------------------------------------- connecting and disconnecting (§15.6)

/// A transparent output as the model keeps it. `spendable_from` is the first
/// height at which it may be spent (coinbase maturity; since 0.6.0 no Yugen
/// rule locks an output). Since SPEC-235 (§15.6 S2, a statement of ycashd's
/// behaviour): `height` is the height of the block that created it when the
/// model created it (`None`: a coin of an earlier block given with the pool),
/// `coinbase` marks a coinbase coin, and `deposit_ok` whether its script is
/// P2PKH or `TX_PQPKH` (§15.5, `deposit_script_ok`). A provably unspendable
/// output (`script_unspendable`) is never a `Utxo`: it is dropped when it is
/// created, a bundle's record outputs included.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Utxo {
    pub value: u64,
    pub spendable_from: u32,
    pub height: Option<u32>,
    pub coinbase: bool,
    pub deposit_ok: bool,
}

impl Utxo {
    /// A P2PKH or `TX_PQPKH` coin of an earlier block, not a coinbase coin.
    pub fn plain(value: u64, spendable_from: u32) -> Utxo {
        Utxo { value, spendable_from, height: None, coinbase: false, deposit_ok: true }
    }
}

/// §15.6 S2 since SPEC-235 (ycashd: `CScript::IsUnspendable`, `src/script/script.h`):
/// a script is provably unspendable when its first byte is `OP_RETURN` (`0x6a`)
/// or it is longer than `MAX_SCRIPT_SIZE` (10,000 bytes). Such an output never
/// enters the coins view (`CCoins::ClearUnspendable`).
pub const MAX_SCRIPT_SIZE: usize = 10_000;
pub fn script_unspendable(s: &[u8]) -> bool {
    s.first() == Some(&0x6a) || s.len() > MAX_SCRIPT_SIZE
}

/// The pool. Since 0.6.0 (SPEC-226, SPEC-231) it holds no outflow totals, no
/// queue and no pause, frozen or halt state.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Pool {
    pub nullifiers: BTreeSet<B32>,
    /// Commitments appended to the note tree.
    pub commitments: u64,
    pub balance: u64,
    pub utxos: BTreeMap<Outpoint, Utxo>,
}

impl Pool {
    /// §13.3.2 since 0.6.0 (SPEC-231): the pool as the activation block leaves
    /// it, before that block's transfers: the constant `cm*` appended as leaf 0,
    /// with no value behind it, and `B = 0`. (0.3.4 to 0.5.5: `B = CANARY_VALUE`.)
    pub fn at_activation() -> Pool {
        Pool { commitments: 1, balance: 0, ..Pool::default() }
    }
}

/// One input of a deposit as rule B6 sees it. `sig_ok` is the result of
/// script verification with the deposit digest (§15.5), which is outside this
/// model; since 0.5.4 it is false also for a script signature that fails the
/// added verification flags of §15.5. (Since SPEC-235 the coin's script kind is
/// the coin's own `Utxo::deposit_ok`.)
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InView {
    pub prevout: Outpoint,
    pub sig_ok: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TView {
    pub nf: [B32; 2],
    pub fee: u64,
    /// `BASE_FEE * 2^fee_class` (§7.1): the fee without `LEAF_PROOF_FEE` (since 0.5.0, SPEC-202).
    pub class_fee: u64,
    pub vb_in: u64,
    pub vb_out: u64,
    pub vin: Vec<InView>,
    /// Values of the transfer's transparent outputs.
    pub vout: Vec<u64>,
    /// Since SPEC-235: the scripts of the outputs, one per value, or empty when
    /// the model does not need them (every output then an ordinary P2PKH output).
    /// An output whose script is provably unspendable is not created; its index
    /// is still counted.
    pub vout_scripts: Vec<Vec<u8>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BView {
    pub txid: B32,
    /// The tree (§15.2): its records and the ranges they cover (since 0.5.0).
    pub tree: Node,
    pub transfers: Vec<TView>,
}

/// Chain values the pool rules read: the height and `cap(h)`, the pool cap in
/// force at it (§13.3.6, `safety::CapSchedule::cap`).
#[derive(Clone, Copy, Debug)]
pub struct Env {
    pub h: u32,
    pub cap: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Applied,
    /// S1: a nullifier is already in the nullifier set.
    SkipNullifier,
    /// S2: a transparent input is missing, spent, provably unspendable (never
    /// created) or not yet spendable; in a bundle also a coinbase coin, mature or
    /// not, and a coin created in the same block (SPEC-216, SPEC-235).
    SkipInput,
    /// S3: the deposit would take the pool balance above `cap(h)`.
    SkipCap,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Invalid {
    /// The view is not one that rule B1 (a bundle) or §7.9 rules 1a to 1c (a
    /// leaf) let through: a withdrawal whose outputs do not sum to its value
    /// balance or that has an input, a deposit without an input.
    Malformed,
    /// A coin of deposit `i` in a bundle has a script other than P2PKH or
    /// `TX_PQPKH` (§15.5; ycashd `bad-yugen-bundle-deposit-coin`; SPEC-235).
    DepositCoin(usize),
    /// A signature of transfer `i` does not verify.
    Signature(usize),
    /// Inputs of deposit `i` do not equal `vb_in` plus its outputs (B6; a leaf:
    /// §7.9 rule 1c, `bad-yugen-leaf-deposit-balance`).
    DepositBalance(usize),
    /// Transfer `i` would take the pool balance outside `[0, MAX_MONEY]` or the
    /// block's running debit outside `[-MAX_MONEY, MAX_MONEY]` (§13.3.2, rule
    /// DR): `bad-yugen-turnstile`. (To 0.5.5: `PoolNegative`, the lower bound only.)
    Turnstile(usize),
    NoneApplied,
    /// A leaf transfer that a bundle would skip is invalid (S1 to S3 as
    /// failures; `Leaf(SkipCap)` is `bad-yugen-value-cap`).
    Leaf(Verdict),
}

/// Undo data of one bundle (§13.3.2): exactly what `disconnect_bundle` reverses.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Undo {
    pub applied: Vec<usize>,
    pub nullifiers: Vec<B32>,
    pub commitments: u64,
    pub spent: Vec<(Outpoint, Utxo)>,
    pub created: Vec<Outpoint>,
    pub balance_before: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Connected {
    pub verdicts: Vec<Verdict>,
    /// Fees of the applied transfers.
    pub fees: u64,
    /// Fees of the skipped transfers: not block fees (§13.3.2).
    pub skipped_fees: u64,
    /// The provers' pay (§13.3.3 since 0.5.0): every record in preorder.
    pub pay: BundlePay,
    pub undo: Undo,
}

/// Rule B6 to B8 for one bundle that is the first Yugen transaction of its
/// block (the running debit starts at 0). The pool is left unchanged when the
/// bundle is invalid.
pub fn connect_bundle(pool: &mut Pool, env: &Env, b: &BView) -> Result<Connected, Invalid> {
    connect_bundle_at(pool, env, b, &mut 0)
}

/// Rule B6 to B8 for one bundle at its place in the block: `debit` is the
/// block's running debit `D` (§13.3.2), advanced by every applied transfer and
/// left unchanged when the bundle is invalid.
pub fn connect_bundle_at(pool: &mut Pool, env: &Env, b: &BView, debit: &mut i64) -> Result<Connected, Invalid> {
    connect_transfers(pool, env, b, false, debit)
}

/// A leaf transfer that is the first Yugen transaction of its block.
pub fn connect_leaf(pool: &mut Pool, env: &Env, txid: B32, t: &TView) -> Result<Connected, Invalid> {
    connect_leaf_at(pool, env, txid, t, &mut 0)
}

/// A leaf transfer (§7.9, §13.3.2, §13.3.6): the rules of one transfer of a
/// bundle, with every skip condition a failure.
pub fn connect_leaf_at(pool: &mut Pool, env: &Env, txid: B32, t: &TView, debit: &mut i64) -> Result<Connected, Invalid> {
    connect_transfers(pool, env, &BView { txid, tree: Node::sub(1, vec![]), transfers: vec![t.clone()] }, true, debit)
}

fn connect_transfers(pool: &mut Pool, env: &Env, b: &BView, leaf: bool, debit: &mut i64) -> Result<Connected, Invalid> {
    let n = b.transfers.len();
    if n == 0 || b.tree.transfers() != n {
        return Err(Invalid::Malformed);
    }
    let mut p = pool.clone();
    let mut run = *debit;
    let mut undo = Undo { applied: vec![], nullifiers: vec![], commitments: 0, spent: vec![], created: vec![], balance_before: p.balance };
    let mut verdicts = Vec::with_capacity(n);
    let mut fee_of = vec![None; n];
    let mut skipped_fees = 0u64;
    let mut out_index = 0u32;
    for (i, t) in b.transfers.iter().enumerate() {
        let first_out = out_index;
        out_index += t.vout.len() as u32;
        // B1, and for a leaf §7.9 rules 1a to 1c: a transfer is a deposit with
        // inputs or has none; a withdrawal's outputs sum to exactly its value
        // balance (SPEC-219), and a transfer without a value balance has none.
        if (t.vb_in > 0 && t.vb_out > 0) || (t.vb_in > 0) != !t.vin.is_empty() || t.nf[0] == t.nf[1] {
            return Err(Invalid::Malformed);
        }
        if t.vb_in == 0 && t.vout.iter().map(|&v| v as u128).sum::<u128>() != t.vb_out as u128 {
            return Err(Invalid::Malformed);
        }
        let mut skip = None;
        // S1.
        if t.nf.iter().any(|x| p.nullifiers.contains(x)) {
            skip = Some(Verdict::SkipNullifier);
        }
        // S2.
        let coins: Vec<Option<Utxo>> = t.vin.iter().map(|x| p.utxos.get(&x.prevout).copied()).collect();
        if skip.is_none() && coins.iter().any(|c| !matches!(c, Some(u) if u.spendable_from <= env.h)) {
            skip = Some(Verdict::SkipInput);
        }
        // S2 in a bundle only (SPEC-216, SPEC-235): a coinbase coin, mature or not, and a
        // coin created in this block; a leaf spends either like any transaction.
        if skip.is_none() && !leaf && coins.iter().flatten().any(|u| u.coinbase || u.height.is_some_and(|x| x >= env.h)) {
            skip = Some(Verdict::SkipInput);
        }
        // S3 for a bundled deposit, before anything that needs the inputs' coins
        // and before the turnstile (§15.6); a leaf's cap is checked below.
        let d = transfer_debit(t.vb_in, t.vb_out, t.fee);
        let step = pool_step(p.balance, run, d, t.vb_in > 0, env.cap, leaf);
        if skip.is_none() && step == PoolStep::SkipCap {
            skip = Some(Verdict::SkipCap);
        }
        if let Some(v) = skip {
            if leaf {
                return Err(Invalid::Leaf(v));
            }
            verdicts.push(v);
            skipped_fees += t.fee;
            continue;
        }
        // The checks that need the inputs' coins (a deposit).
        if t.vb_in > 0 {
            if !leaf && coins.iter().any(|c| !c.unwrap().deposit_ok) {
                return Err(Invalid::DepositCoin(i));
            }
            if t.vin.iter().any(|x| !x.sig_ok) {
                return Err(Invalid::Signature(i));
            }
            let sum_in: u128 = coins.iter().map(|c| c.unwrap().value as u128).sum();
            if sum_in != t.vb_in as u128 + t.vout.iter().map(|&v| v as u128).sum::<u128>() {
                return Err(Invalid::DepositBalance(i));
            }
        }
        // Turnstile and rule DR, then the cap for a leaf deposit.
        let after = match step {
            PoolStep::Applied { balance, debit } => {
                run = debit;
                balance
            }
            PoolStep::Turnstile => return Err(Invalid::Turnstile(i)),
            PoolStep::ValueCap => return Err(Invalid::Leaf(Verdict::SkipCap)),
            PoolStep::SkipCap => unreachable!(),
        };
        // Apply.
        for x in &t.nf {
            p.nullifiers.insert(*x);
            undo.nullifiers.push(*x);
        }
        p.commitments += 2;
        undo.commitments += 2;
        p.balance = after;
        for x in &t.vin {
            undo.spent.push((x.prevout, p.utxos.remove(&x.prevout).unwrap()));
        }
        // Since 0.6.0 every output is an ordinary output, spendable from the
        // next transaction: a withdrawal is not classified, delayed or queued.
        // Since SPEC-235 a provably unspendable output is not created (its index is counted).
        for (j, &v) in t.vout.iter().enumerate() {
            let script = t.vout_scripts.get(j);
            if script.is_some_and(|x| script_unspendable(x)) {
                continue;
            }
            let o = Outpoint { txid: b.txid, index: first_out + j as u32 };
            let deposit_ok = script.map_or(true, |x| deposit_script_ok(x));
            p.utxos.insert(o, Utxo { value: v, spendable_from: env.h, height: Some(env.h), coinbase: false, deposit_ok });
            undo.created.push(o);
        }
        undo.applied.push(i);
        fee_of[i] = Some((t.fee, t.class_fee));
        verdicts.push(Verdict::Applied);
    }
    if undo.applied.is_empty() {
        return Err(Invalid::NoneApplied);
    }
    let pay = bundle_pay(&b.tree, &fee_of);
    let fees = pay.fees;
    assert!(pay.owed() <= fees);
    *pool = p;
    *debit = run;
    Ok(Connected { verdicts, fees, skipped_fees, pay, undo })
}

/// Reverses exactly what the undo record lists (T-2): never a nullifier, an
/// input or an output of a transfer that was skipped.
pub fn disconnect_bundle(pool: &mut Pool, undo: &Undo) {
    for x in &undo.nullifiers {
        assert!(pool.nullifiers.remove(x));
    }
    pool.commitments -= undo.commitments;
    for o in &undo.created {
        pool.utxos.remove(o);
    }
    for (o, u) in &undo.spent {
        pool.utxos.insert(*o, *u);
    }
    pool.balance = undo.balance_before;
}
