//! Host indexes (spec §17): the records hosts serve and wallets read. These
//! are host and wallet interface definitions; consensus does not read them.

use crate::hash::{h, B32, B48, Dom};
use crate::tree::Tree;

pub const KIND_ITAG: u8 = 0x01;
pub const KIND_ITAG_OVERFLOW: u8 = 0x02;
pub const KIND_OTAG: u8 = 0x03;
pub const KIND_OTAG_OVERFLOW: u8 = 0x04;
/// The incoming-tag bucket: four 60-byte slots and 16 zero bytes.
pub const BUCKET_LEN: usize = 256;

/// A bucket is four slots, padded with zeros to a multiple of 64 bytes: 256
/// for incoming tags, 320 for outgoing tags since 0.4.
pub fn bucket_len(slot_len: usize) -> usize {
    (SLOTS * slot_len).div_ceil(64) * 64
}
pub const SLOTS: usize = 4;
pub const ITAG_SLOT: usize = 60;
/// 80 bytes since 0.4 (`cm_j` at 48); its bucket is four slots, 320 bytes.
pub const OTAG_SLOT: usize = 80;
pub const OTAG_BUCKET_LEN: usize = 4 * OTAG_SLOT;
pub const PATH_GROUP: u64 = 64;
/// 64 leaves and 15 siblings of 48 bytes, then 48 zero bytes: 3,840 since 0.4.
pub const PATH_RECORD_LEN: usize = 3840;

fn le40(pos: u64) -> [u8; 5] {
    assert!(pos < 1 << 40);
    pos.to_le_bytes()[..5].try_into().unwrap()
}

/// `itag(6) || count(1) || LE40(position) || j(1) || nf_1(32) || iamt(8) || 7 zero bytes`.
pub fn itag_slot(itag: &[u8; 6], count: u8, pos: u64, j: u8, nf1: &B32, iamt: &[u8; 8]) -> Vec<u8> {
    let mut s = [&itag[..], &[count], &le40(pos), &[j], nf1, iamt].concat();
    s.resize(ITAG_SLOT, 0);
    s
}

/// `otag(8) || count(1) || LE40(position) || cm_j(48) || orec(12) || 6 zero bytes`.
pub fn otag_slot(otag: &[u8; 8], count: u8, pos: u64, cm: &B48, orec: &[u8; 12]) -> Vec<u8> {
    let mut s = [&otag[..], &[count], &le40(pos), cm, orec].concat();
    s.resize(OTAG_SLOT, 0);
    s
}

/// Candidate bucket `i` (0 or 1) of a tag in a table of `n` buckets.
pub fn bucket_index(kind: u8, i: u8, slice: u32, tag: &[u8], page: u16, n: u64) -> u64 {
    let mut t = [0u8; 8];
    t[..tag.len()].copy_from_slice(tag);
    let x = h(Dom::Idx, &[&[kind, i], &slice.to_le_bytes(), &t, &page.to_le_bytes()]);
    u64::from_le_bytes(x[..8].try_into().unwrap()) % n
}

/// One slice's main and overflow tables, each `n` buckets followed by `stash`
/// buckets, every bucket 256 bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tables {
    pub main: Vec<u8>,
    pub overflow: Vec<u8>,
    pub n: u64,
    pub stash: u64,
}

/// Builds the tables of one slice from `(tag, position, slot body after the
/// count byte)` entries. `slot_len` is 60 or 80. The reference places an entry
/// in the first of bucket 0, bucket 1 and the stash buckets that has a free
/// slot; a host MAY place differently within those buckets. Returns `None`
/// when the stash is full.
pub fn build_tables(kind_main: u8, slice: u32, slot_len: usize, tag_len: usize, n: u64, stash: u64, entries: &[(Vec<u8>, u64, Vec<u8>)]) -> Option<Tables> {
    let len = ((n + stash) as usize) * bucket_len(slot_len);
    let (mut main, mut overflow) = (vec![0u8; len], vec![0u8; len]);
    let mut sorted: Vec<&(Vec<u8>, u64, Vec<u8>)> = entries.iter().collect();
    sorted.sort_by(|a, b| (&a.0, a.1).cmp(&(&b.0, b.1)));
    let place = |table: &mut Vec<u8>, kind: u8, tag: &[u8], page: u16, slot: &[u8]| -> Option<()> {
        let cands = [bucket_index(kind, 0, slice, tag, page, n), bucket_index(kind, 1, slice, tag, page, n)];
        for b in cands.into_iter().chain(n..n + stash) {
            for s in 0..SLOTS {
                let at = b as usize * bucket_len(slot_len) + s * slot_len;
                // A free slot has a zero count byte.
                if table[at + tag_len] == 0 {
                    table[at..at + slot_len].copy_from_slice(slot);
                    return Some(());
                }
            }
        }
        None
    };
    let mut i = 0;
    while i < sorted.len() {
        let tag = &sorted[i].0;
        let group: Vec<_> = sorted[i..].iter().take_while(|e| &e.0 == tag).collect();
        for (o, e) in group.iter().enumerate() {
            // The first output's count is the group size; a later one's is its ordinal.
            let count = if o == 0 { group.len().min(255) } else { (o + 1).min(255) } as u8;
            let mut slot = [&tag[..], &[count], &le40(e.1), &e.2].concat();
            slot.resize(slot_len, 0);
            if o == 0 {
                place(&mut main, kind_main, tag, 0, &slot)?;
            } else {
                place(&mut overflow, kind_main + 1, tag, ((o - 1) / SLOTS) as u16, &slot)?;
            }
        }
        i += group.len();
    }
    Some(Tables { main, overflow, n, stash })
}

/// Wallet side: every output of the slice that carries `tag`, as slots.
pub fn lookup(t: &Tables, kind_main: u8, slice: u32, slot_len: usize, tag: &[u8]) -> Vec<Vec<u8>> {
    let scan = |table: &[u8], kind: u8, page: u16| -> Vec<Vec<u8>> {
        let cands = [bucket_index(kind, 0, slice, tag, page, t.n), bucket_index(kind, 1, slice, tag, page, t.n)];
        let mut seen = std::collections::BTreeSet::new();
        let mut out = Vec::new();
        for b in cands.into_iter().chain(t.n..t.n + t.stash) {
            if !seen.insert(b) {
                continue;
            }
            for s in 0..SLOTS {
                let at = b as usize * bucket_len(slot_len) + s * slot_len;
                let slot = &table[at..at + slot_len];
                if slot[tag.len()] != 0 && &slot[..tag.len()] == tag {
                    out.push(slot.to_vec());
                }
            }
        }
        out
    };
    let mut found = scan(&t.main, kind_main, 0);
    if let Some(first) = found.first() {
        let count = first[tag.len()] as usize;
        for page in 0..(count.saturating_sub(1)).div_ceil(SLOTS) {
            let mut more = scan(&t.overflow, kind_main + 1, page as u16);
            more.retain(|s| (s[tag.len()] as usize - 2) / SLOTS == page || s[tag.len()] == 255);
            more.sort_by_key(|s| s[tag.len()]);
            more.dedup();
            found.extend(more);
        }
    }
    found
}

/// The path record of leaf group `g` (§17.3): the 64 leaves of positions
/// `64g .. 64g + 63`, the three siblings at each of levels 4 to 8 in
/// increasing child index, and 32 zero bytes.
pub fn path_record(tree: &Tree, g: u64) -> Vec<u8> {
    let mut r = Vec::with_capacity(PATH_RECORD_LEN);
    for i in 0..PATH_GROUP {
        r.extend_from_slice(&tree.node(0, g * PATH_GROUP + i));
    }
    for l in 4..=8usize {
        let child = g >> (2 * (l - 4));
        for i in 0..4u64 {
            if i != child & 3 {
                r.extend_from_slice(&tree.node(l - 1, (child >> 2) * 4 + i));
            }
        }
    }
    r.resize(PATH_RECORD_LEN, 0);
    r
}

/// The node at level 8 above position `pos`, from the path record of its group.
pub fn subtree_root_from_record(rec: &[u8], pos: u64) -> B48 {
    let b = |i: usize| -> B48 { rec[48 * i..48 * i + 48].try_into().unwrap() };
    let mut level: Vec<B48> = (0..64).map(b).collect();
    for l in 1..=3u8 {
        level = level.chunks(4).map(|c| crate::tree::node_hash(l, c.try_into().unwrap())).collect();
    }
    let mut cur = level[0];
    for l in 4..=8usize {
        let g = ((pos >> (2 * (l - 1))) & 3) as usize;
        let mut kids = [[0u8; 48]; 4];
        let mut s = 0;
        for (i, k) in kids.iter_mut().enumerate() {
            if i == g {
                *k = cur;
            } else {
                *k = b(64 + (l - 4) * 3 + s);
                s += 1;
            }
        }
        cur = crate::tree::node_hash(l as u8, &kids);
    }
    cur
}

/// A mailbox entry, and the entry a host forms for an on-chain package (§17.4):
/// `cm_j(48) || j(1) || LE40(position) || package`.
pub fn mailbox_entry(cm: &B48, j: u8, pos: u64, package: &[u8]) -> Vec<u8> {
    [&cm[..], &[j], &le40(pos), package].concat()
}

/// The private-retrieval DPF's length-doubling PRG (§17.6, SPEC-142):
/// `G(s) = H_dpf-prg(s)`, 66 bytes read as `s_L(32) || s_R(32) || t_L || t_R`,
/// each control bit the low bit of its byte (bytes 64 and 65); the other bits
/// are discarded.
pub fn dpf_prg(s: &crate::B32) -> (crate::B32, crate::B32, u8, u8) {
    let g = crate::hash::h_any(crate::hash::Dom::DpfPrg, &[s]);
    (g[..32].try_into().unwrap(), g[32..64].try_into().unwrap(), g[64] & 1, g[65] & 1)
}

/// `Convert(s) = H_dpf-out(s)`, the 32-byte leaf output (§17.6).
pub fn dpf_convert(s: &crate::B32) -> crate::B32 {
    crate::hash::h(crate::hash::Dom::DpfOut, &[s])
}

/// One private-retrieval query of a sync (§17.8): a real index, or a cover query.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Query {
    Real(u64),
    Cover,
}

/// §17.8 (SPEC-177, L-2): the queries of one kind in one sync. Exactly `count`
/// queries are sent whatever the wallet needs: the oldest `count` pending
/// indices (duplicates merged, first occurrence kept), then cover queries up to
/// `count`. Returns the queries and the pending indices carried to the next sync.
pub fn sync_queries(pending: &[u64], count: usize) -> (Vec<Query>, Vec<u64>) {
    let mut uniq: Vec<u64> = Vec::new();
    for &x in pending {
        if !uniq.contains(&x) {
            uniq.push(x);
        }
    }
    let carry = uniq.split_off(uniq.len().min(count));
    let mut q: Vec<Query> = uniq.into_iter().map(Query::Real).collect();
    q.resize(count, Query::Cover);
    (q, carry)
}

// ---- the slim slice and slot queries (§17.1, §17.8; SPEC-184 to SPEC-187) ----

/// One slim entry: `itag_j(6) || n_j(8)`, 14 bytes, in the slice's position order.
pub const SLIM_ENTRY: usize = 14;

/// The slim entry of a full slot: its tag and `n_j = trunc_8(H_nonce(nf_1 || j))`.
pub fn slim_of_slot(slot: &[u8]) -> [u8; SLIM_ENTRY] {
    let (nf, j): (B32, u8) = (slot[13..45].try_into().unwrap(), slot[12]);
    let mut e = [0u8; SLIM_ENTRY];
    e[..6].copy_from_slice(&slot[..6]);
    e[6..].copy_from_slice(&crate::transfer::nonce(&nf, j));
    e
}

/// The slim slice: the slim entries of a slice's slots, in position order.
pub fn slim_slice(slots: &[Vec<u8>]) -> Vec<u8> {
    slots.iter().flat_map(|s| slim_of_slot(s)).collect()
}

/// `H_slim(slim slice)`: what a wallet compares between the two hosts (m-2).
pub fn slim_hash(slim: &[u8]) -> B32 {
    crate::hash::hvar(Dom::Slim, slim)
}

/// The holder's scan of a slim slice (§9.3): the offsets, in slice order, whose
/// tag equals `trunc_6(PRF_tag(k, LE32(asset) || n_j))`.
pub fn slim_scan(slim: &[u8], k: &B32, asset: u32) -> Vec<u64> {
    slim.chunks(SLIM_ENTRY)
        .enumerate()
        .filter(|(_, e)| e[..6] == crate::hash::prf(Dom::Itag, k, &[&asset.to_le_bytes(), &e[6..14]])[..6])
        .map(|(i, _)| i as u64)
        .collect()
}

/// m-2 (SPEC-187): a fetched slot is accepted only if it carries the slim
/// entry it was fetched for (its tag, and `n_j` recomputed from its `nf_1`
/// and `j`), the expected position, `count = 1` and zero padding. Anything
/// else is a host fault: the wallet reports it and asks the other host.
pub fn check_fetched(slot: &[u8], entry: &[u8], position: u64) -> bool {
    slot.len() == ITAG_SLOT
        && slim_of_slot(slot)[..] == entry[..]
        && slot[6] == 1
        && slot[7..12] == le40(position)
        && slot[53..].iter().all(|&b| b == 0)
}

/// M-1 (SPEC-185): the slot-query domain of a sync on day `t` is the nine
/// slices `t - 8 ..= t` (clamped at 0), concatenated in slice order.
pub fn slot_window(t: u32) -> std::ops::RangeInclusive<u32> {
    t.saturating_sub(crate::params::SLOT_WINDOW_SLICES - 1)..=t
}

/// The index, in the window's one database, of offset `i` of the window's
/// `w`-th slice (0 the oldest), given the slot counts of the window's slices.
pub fn window_index(sizes: &[u64], w: usize, i: u64) -> u64 {
    assert!(i < sizes[w]);
    sizes[..w].iter().sum::<u64>() + i
}

/// M-2 (SPEC-186): the slot queries of one sync. `pending` holds
/// `(request, index)` in the order the matches were found (oldest first).
/// Duplicates are merged; the queries serve the requests in turn (round
/// robin, requests in the order of their oldest pending match, oldest first
/// within one) up to `count`, and cover queries fill the rest. Returns the
/// queries, the carried needs (in their original order) and the requests
/// whose pending matches exceed `SLOT_FLOOD_BOUND` (shown as flooded).
pub fn slot_queries(pending: &[(u32, u64)], count: usize) -> (Vec<Query>, Vec<(u32, u64)>, Vec<u32>) {
    let mut uniq: Vec<(u32, u64)> = Vec::new();
    for &x in pending {
        if uniq.iter().all(|y| *y != x) {
            uniq.push(x);
        }
    }
    let mut reqs: Vec<u32> = Vec::new();
    for &(r, _) in &uniq {
        if !reqs.contains(&r) {
            reqs.push(r);
        }
    }
    let queues: Vec<Vec<(u32, u64)>> = reqs.iter().map(|r| uniq.iter().copied().filter(|x| x.0 == *r).collect()).collect();
    let mut chosen: Vec<(u32, u64)> = Vec::new();
    let mut round = 0;
    while chosen.len() < count && queues.iter().any(|q| q.len() > round) {
        for q in &queues {
            if chosen.len() < count && q.len() > round {
                chosen.push(q[round]);
            }
        }
        round += 1;
    }
    let carry: Vec<(u32, u64)> = uniq.iter().copied().filter(|x| !chosen.contains(x)).collect();
    let flagged: Vec<u32> = reqs.iter().zip(&queues).filter(|(_, q)| q.len() > crate::params::SLOT_FLOOD_BOUND).map(|(r, _)| *r).collect();
    let mut q: Vec<Query> = chosen.into_iter().map(|x| Query::Real(x.1)).collect();
    while q.len() < count {
        q.push(Query::Cover);
    }
    (q, carry, flagged)
}

// ---- sync-session rules from the models' re-check of 0.4.4 (§17.8; SPEC-188 to SPEC-191) ----

/// P-1 (SPEC-188): the fixed order of one sync session. Every query is sent at
/// the start, for the needs pending when the session began; the downloads come
/// after, and nothing sent depends on what they returned.
pub const SESSION_ORDER: [&str; 5] = ["path-queries", "address-queries", "slot-queries", "bucket-lists", "downloads"];

/// P-1 (SPEC-188): one session's queries of one kind. Needs found while this
/// session's downloads are processed join the queue only for the next session.
/// Returns this session's queries and the next session's pending needs.
pub fn sync_session(pending_at_start: &[u64], found_during: &[u64], count: usize) -> (Vec<Query>, Vec<u64>) {
    let (q, mut carry) = sync_queries(pending_at_start, count);
    for &x in found_during {
        if !carry.contains(&x) {
            carry.push(x);
        }
    }
    (q, carry)
}

/// One bucket-list key of an epoch (P-3): a receiving address, or a cover key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ListKey {
    Own(u32),
    Cover,
}

/// P-3 (SPEC-190): exactly `SYNC_ADDR_SLOTS` bucket lists per epoch, the
/// wallet's receiving addresses of the epoch first (in their order), cover keys
/// for the rest; the excess is returned, rotated to the following epochs.
pub fn bucket_list_keys(own: &[u32], slots: usize) -> (Vec<ListKey>, Vec<u32>) {
    let n = own.len().min(slots);
    let mut k: Vec<ListKey> = own[..n].iter().map(|&a| ListKey::Own(a)).collect();
    while k.len() < slots {
        k.push(ListKey::Cover);
    }
    (k, own[n..].to_vec())
}

/// P-5 (SPEC-191): syncs a need waits behind a backlog of `b` older needs of
/// its kind, served `count` a sync oldest first: `ceil((b + 1) / count)`.
pub fn backlog_wait(b: u64, count: u64) -> u64 {
    (b + 1).div_ceil(count)
}

// ---- the models' re-check of 0.4.5 (§17.1, §17.8; SPEC-192 to SPEC-195) ----

/// The kind of a retrieval answer, for the session's check (S-1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AnswerKind {
    Slot,
    Path,
    Address,
}

/// What a wallet does after a session's answers are checked (S-1, SPEC-192).
/// A fault, on any answer of any kind, real or cover, gives the one same
/// reaction, taken at the same point (after the session, the report as a post
/// of §17.8 item 6, the next sync with the other host), whichever answer failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reaction {
    None,
    FaultReportAndSwitch,
}

/// S-1 (SPEC-192): the reaction to one session's answers, each given as
/// `(kind, real, passed)`. Every answer is checked by the same rule whether it
/// was real or cover; neither the kind nor `real` changes the reaction.
pub fn session_reaction(answers: &[(AnswerKind, bool, bool)]) -> Reaction {
    if answers.iter().any(|&(_, _, passed)| !passed) {
        Reaction::FaultReportAndSwitch
    } else {
        Reaction::None
    }
}

/// S-2 (SPEC-193): the recovery of matches dropped from the carry queue (their
/// slice left the window before they were served): a full restore, every slice
/// from activation to the tip, the same transcript as any restore; never a
/// restore of the slices that held the dropped matches. `None` if none dropped.
pub fn dropped_recovery(dropped_slices: &[u32], activation: u32, tip: u32) -> Option<std::ops::RangeInclusive<u32>> {
    if dropped_slices.is_empty() {
        None
    } else {
        Some(activation..=tip)
    }
}

/// S-3 (SPEC-194): with a flooded request pending, the syncs within which each
/// of `r` other requests' oldest matches is served: the flooded request takes at
/// most one of the `count` slots a sync, so `ceil(r / (count - 1))`.
pub fn flood_other_wait(r: u64, count: u64) -> u64 {
    r.div_ceil(count - 1)
}

/// SPEC-195: the backlog warning: a payment is warned about when its request
/// expires in fewer syncs than the need's wait (`expiry < wait`); at equality
/// the need is served in the last sync before expiry and no warning is given.
pub fn backlog_warn(expiry_in_syncs: u64, wait_syncs: u64) -> bool {
    expiry_in_syncs < wait_syncs
}

// ---- the models' re-check of 0.4.6 (§17.5, §17.8; SPEC-196, SPEC-197) ----

use crate::params::{ADDR_ENTRY, ADDR_RECORD_MAX, ADDR_TREE_DEPTH};

/// §17.5 since 0.4.7 (SPEC-196): the leaf of a used index, `H_aleaf(locator || record)`;
/// an unused index has the leaf of 32 zero bytes.
pub fn addr_leaf(locator: &B32, record: &[u8]) -> B32 {
    if record.is_empty() && *locator == [0u8; 32] {
        return [0u8; 32];
    }
    crate::hash::hvar(Dom::AddrLeaf, &[&locator[..], record].concat())
}

/// `H_anode(level || left || right)`, `level` 1 to `ADDR_TREE_DEPTH` the level of the node made.
pub fn addr_node(level: u8, l: &B32, r: &B32) -> B32 {
    h(Dom::AddrNode, &[&[level], l, r])
}

/// The tree over `leaves` (index order, the rest unused): its top node and the
/// path of each given index (siblings from level 0 up).
pub fn addr_tree(leaves: &[B32]) -> (B32, Vec<Vec<B32>>) {
    let mut empty = [0u8; 32];
    let mut level: Vec<B32> = leaves.to_vec();
    let mut paths: Vec<Vec<B32>> = vec![Vec::new(); leaves.len()];
    for d in 0..ADDR_TREE_DEPTH {
        for (i, p) in paths.iter_mut().enumerate() {
            let k = (i >> d) ^ 1;
            p.push(*level.get(k).unwrap_or(&empty));
        }
        let mut next = Vec::new();
        for k in (0..level.len()).step_by(2) {
            next.push(addr_node(d as u8 + 1, &level[k], level.get(k + 1).unwrap_or(&empty)));
        }
        empty = addr_node(d as u8 + 1, &empty, &empty);
        if next.is_empty() {
            next.push(empty);
        }
        level = next;
    }
    (level[0], paths)
}

/// `locs_h = H_alocs(locs_prev || locators appended since)`; the first `locs_prev` is 32 zero bytes.
pub fn addr_locs(prev: &B32, appended: &[B32]) -> B32 {
    let mut d = prev.to_vec();
    for l in appended {
        d.extend_from_slice(l);
    }
    crate::hash::hvar(Dom::AddrLocs, &d)
}

/// `aroot_h = H_aroot(LE32(h) || LE32(n) || top || locs_h)`, published by each host of the pair.
pub fn addr_root(height: u32, n: u32, top: &B32, locs: &B32) -> B32 {
    h(Dom::AddrRoot, &[&height.to_le_bytes(), &n.to_le_bytes(), top, locs])
}

/// One served entry: `locator || LE16(len) || record || zeros to ADDR_RECORD_MAX || path`.
pub fn addr_entry(locator: &B32, record: &[u8], path: &[B32]) -> Vec<u8> {
    let mut e = locator.to_vec();
    e.extend_from_slice(&(record.len() as u16).to_le_bytes());
    e.extend_from_slice(record);
    e.resize(34 + ADDR_RECORD_MAX, 0);
    for s in path {
        e.extend_from_slice(s);
    }
    e
}

/// SPEC-196: the check of every address answer, real or cover, against the
/// root both hosts published: the format (length, `len` 0 for an unused index
/// and otherwise a §12.3 record length, zero padding), then the path folded at
/// index `i` and the root recomputed from the wallet's own `locs`. Returns the
/// entry's `(locator, record)` on a pass.
pub fn check_addr_answer(entry: &[u8], i: u32, height: u32, n: u32, locs: &B32, root: &B32) -> Option<(B32, Vec<u8>)> {
    if entry.len() != ADDR_ENTRY || i >= n || (i as u64) >= 1u64 << ADDR_TREE_DEPTH {
        return None;
    }
    let loc: B32 = entry[..32].try_into().unwrap();
    let len = u16::from_le_bytes([entry[32], entry[33]]) as usize;
    let used = loc != [0u8; 32];
    if (used && !(32 + 1651 + 1 + 16..=ADDR_RECORD_MAX).contains(&len)) || (!used && len != 0) {
        return None;
    }
    if entry[34 + len..34 + ADDR_RECORD_MAX].iter().any(|&b| b != 0) {
        return None;
    }
    let rec = entry[34..34 + len].to_vec();
    let mut x = addr_leaf(&loc, &rec);
    for d in 0..ADDR_TREE_DEPTH {
        let s: B32 = entry[34 + ADDR_RECORD_MAX + 32 * d..34 + ADDR_RECORD_MAX + 32 * d + 32].try_into().unwrap();
        x = if (i >> d) & 1 == 0 { addr_node(d as u8 + 1, &x, &s) } else { addr_node(d as u8 + 1, &s, &x) };
    }
    (addr_root(height, n, &x, locs) == *root).then_some((loc, rec))
}

/// The outcome of one address answer (SPEC-196, models S-5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AddrOutcome {
    /// failed the check of `check_addr_answer` (or, for a real one, a locator other than the
    /// need's, which only a pair serving one inconsistent snapshot can cause): a host fault,
    /// the one reaction of `session_reaction`
    Fault,
    /// a cover answer that passed: discarded
    Discarded,
    /// a real answer that passed and opened under §12.3: the address is resolved
    Resolved,
    /// a real answer that passed but does not open under §12.3: the record both hosts
    /// committed to is itself bad, the same for every wallet; the need is closed (no retry),
    /// the address shown as having an invalid record, no reaction a host can see
    RecordInvalid,
}

/// SPEC-196: the outcome of an address answer. `want` is the locator of a real
/// query's need (`None` for a cover query); `opens` is §12.3's client rule.
pub fn addr_outcome(passed: Option<&(B32, Vec<u8>)>, want: Option<&B32>, opens: impl Fn(&[u8]) -> bool) -> AddrOutcome {
    match (passed, want) {
        (None, _) => AddrOutcome::Fault,
        (Some(_), None) => AddrOutcome::Discarded,
        (Some((loc, _)), Some(w)) if loc != w => AddrOutcome::Fault,
        (Some((_, rec)), Some(_)) => {
            if opens(rec) {
                AddrOutcome::Resolved
            } else {
                AddrOutcome::RecordInvalid
            }
        }
    }
}

/// S-6 (SPEC-197): slots a flooded request takes in one sync when it is first
/// in the turn and `r` other requests each have `m` pending matches: one per
/// round, so at most `ceil(count / (r + 1))`.
pub fn flood_rounds(r: usize, m: usize, count: usize) -> (usize, usize) {
    let mut pending: Vec<(u32, u64)> = (0..200u64).map(|i| (1u32, i)).collect();
    for n in 0..r {
        for k in 0..m {
            pending.push((2 + n as u32, 1_000 + (n * m + k) as u64));
        }
    }
    let (q, _, _) = slot_queries(&pending, count);
    let flood = q.iter().filter(|x| matches!(x, Query::Real(i) if *i < 1_000)).count();
    (flood, q.len() - flood)
}

// ---- the models' re-check of 0.4.7 (§17.5, §17.8; SPEC-199, SPEC-200) ----

/// S-7 (SPEC-199): a catch-up over one or more missed boundaries. `prev` and
/// `n_prev` are the wallet's own `locs` and `n` at its last sync; `counts_a`,
/// `counts_b` the count `n` at every missed boundary, oldest first, from each
/// host of the pair (the last is the current `n_h`); `locators` the locators
/// appended since the last sync, from one host. The chain is rebuilt one
/// boundary at a time, as the hosts built it. Returns `locs` at every missed
/// boundary (the last is `locs_h`, checked by the current root), or `None`: a
/// host fault (counts that differ between the hosts, fall, or do not account
/// for the locators downloaded).
pub fn addr_catch_up(prev: &B32, n_prev: u32, counts_a: &[u32], counts_b: &[u32], locators: &[B32]) -> Option<Vec<B32>> {
    if counts_a != counts_b || counts_a.is_empty() {
        return None;
    }
    let mut at = n_prev;
    let mut locs = *prev;
    let mut out = Vec::with_capacity(counts_a.len());
    for &n in counts_a {
        if n < at || n as usize > n_prev as usize + locators.len() {
            return None;
        }
        locs = addr_locs(&locs, &locators[(at - n_prev) as usize..(n - n_prev) as usize]);
        out.push(locs);
        at = n;
    }
    (at as usize == n_prev as usize + locators.len()).then_some(out)
}

/// S-8 (SPEC-200): the indices of a sync's address queries. While `n == 0` no
/// address query is sent, real or cover (no record exists, so no real need has
/// an index), and there is no address check; the same for every wallet. Else
/// exactly `SYNC_ADDR_QUERIES`: the oldest pending indices, then covers drawn
/// uniformly from `[0, n)` (`draws` are uniform 64-bit values, reduced mod `n`:
/// bias below `2^-40` at `n ≤ 2^24`).
pub fn addr_query_indices(n: u32, pending: &[u64], draws: &[u64]) -> Vec<u64> {
    if n == 0 {
        return Vec::new();
    }
    let (q, _) = sync_queries(pending, crate::params::SYNC_ADDR_QUERIES);
    let mut d = draws.iter();
    q.into_iter().map(|x| match x {
        Query::Real(i) => i,
        Query::Cover => d.next().expect("a draw per cover query") % n as u64,
    }).collect()
}
