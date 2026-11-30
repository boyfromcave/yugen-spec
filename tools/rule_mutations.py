#!/usr/bin/env python3
"""Rule-mutation pass over yugen-ref: each mutation breaks one node rule in a copy of the
crate (or reverts one 0.3.1 fix to its 0.3 form, or, since 0.3.3, reads the exit registry of
C11 another way than SPEC-112 pins, or, since 0.3.4, puts back the rule a fix of SPEC-127 to
SPEC-132 replaced, or, since 0.4, breaks one rule of SPEC-133 to SPEC-140, and since 0.4's review one of SPEC-146 to SPEC-151: a 48-byte value compared or hashed on its first 32 bytes, the fee budget, the per-scheme modes, the transport key, the E_B and DPF layouts, and since 0.4.1 one of SPEC-156 to SPEC-160: the fee budget per block, the provisional fee permille, the canary pause's cool-down, the wallet's dropped rule, the forging miner's window, and since 0.4.2 one of SPEC-163 to SPEC-167: the release rule by BRANCH_ID, the re-armed canary and reserve, the wallet's resubmission and re-make rules, the fee excess counted to G, and since 0.4.3 one of SPEC-170 to SPEC-174: the maturity trigger less the excess over the blocks before the output's block, the re-make by transfer, the floor alone, and since 0.4.4 SPEC-176 and SPEC-177: the per-payment request tag, the fixed query count per sync, and since 0.4.5 SPEC-184 to SPEC-187: the tag keyed on n_j, the slot window, the fair carry queue and flood flag, the fetched-slot checks, and SPEC-188 to SPEC-191: queries first in a session, a fixed bucket-list count, the backlog wait, and since 0.4.6 SPEC-192 to SPEC-195: every answer checked with one reaction, recovery by full restore, the wait behind a flood, the warning at expiry < wait, and since 0.4.7 SPEC-196: the address answer checked against the pair's root, its padding, the committed bad record kept local, the locator list bound in the root, and since 0.4.8 SPEC-199 and SPEC-200: the catch-up chained per boundary with both hosts' counts compared, cover address indices in [0, n_h) and none at n_h = 0) and the test suite
must fail. Standard
library only. Run from the repository root:

Since 0.4.9 (SPEC-201) also each bound of the tree shape 4/4/5 widened or (depth) narrowed by one.
Since 0.5.0 (SPEC-202 to SPEC-205) also each rule of bundle mining: the pot, the density without
LEAFFEE, the fractional bits, U_b over unclaimed records, the merge of one, the unclaimed merge's
digest, the share 0, the payout templates, first-paid order, per-script aggregation, no zero outputs,
the run at the coinbase's tail, and W5's term for positive values only.
Since 0.5.1 (SPEC-207 to SPEC-211) also each rule of pay per proof: the record count by input count,
the slot of each record, the order and contents of the node-recs cell, the zero cell, the dropped
share field, each per-proof weight, L_n and F_n on every record of a node, the run's cap, and the
slot order behind first-paid order (M140 to M153; M130 to M132 restated), and each rule of the payee
table (SPEC-213, M154 to M161: the index range, first-use order, no unused entry, no duplicate, no
empty script, the count bound, the encoder's order, the cell over the script bytes).

    python3 -I tools/rule_mutations.py            # all mutations
    python3 -I tools/rule_mutations.py M7 M8      # some

The copy lives in target/mut/ (yugen-ref with an absolute path to yugen-falcon, and the
committed vectors beside it); cargo runs with -j 3 under nice -n 10 and a target directory of
its own, so the build of the crate itself is reused across mutations. A mutation whose text is
not found is reported as an error, never as caught.
Since 0.6.0 (free movement; SPEC-219, SPEC-220, SPEC-226 to SPEC-231): the mutations of the withdrawn
rules are removed with the code they broke (M3, M7 to M13, M17 to M19, M26 to M33, M61 to M63, M71
to M73, M77 to M84, M88 to M90, M92), M4 is restated for the schedule, and M170 to M190 break the
pool cap schedule (well-formedness, the lookup, the leaf and the bundled deposit), each bound of the
turnstile, the activation cap and balance, the skipped fee, the leaf shapes, the unscaled run, and
put back a per-withdrawal maximum and a maturity lock. Rule DR (the block's running debit within
+-MAX_MONEY) is implied by the turnstile, so a mutant that drops DR alone changes no result and is
not in the list; M173 and M174 drop one bound of the turnstile each with DR left in place. Retired at
0.6.0: M137 (zero-valued record outputs kept) and M139 (W5's term for zero-valued scripts): with the
run unscaled no listed script has the value 0, so neither changes a result.
M191 to M198 break 0.6.0's rule B1b (SPEC-234, a bundle mined once): the window one block short or
long, the window's last block left out, each clause dropped, clause (a) over any other transaction or
over earlier bundles only, and the rule applied to leaves too. M199 to M201 break the Merkle-mutation
guard before B1b (a 0.6.0 text correction, no new rule): the flag never set, set on an odd level's last
pair, and B1b's verdict taken before the guard. M202 to M208 break S2 and B6's coin rule as SPEC-235
states them: an unspendable output created, each half of the unspendable test, the coinbase and the
same-block clauses, the coin rule dropped or tested before S3.
"""
import os, shutil, signal, subprocess, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MUT = os.path.join(ROOT, "target", "mut")
FALCON = os.path.abspath(os.path.join(ROOT, "..", "yugen-falcon"))
TIMEOUT = int(os.environ.get("MUTATION_TIMEOUT", "900"))   # seconds per mutant: build and full test run

# (id, what it breaks, file, old text, new text)
MUTATIONS = [
    ("M1", "S1: a transfer whose nullifier is spent is applied, not skipped", "src/bundle.rs",
     "        if t.nf.iter().any(|x| p.nullifiers.contains(x)) {",
     "        if false && t.nf.iter().any(|x| p.nullifiers.contains(x)) {"),
    ("M2", "provers' pay (0.5.0): a sub-bundle's L_n counts its skipped transfers too", "src/safety.rs",
     "                (xs.iter().flatten().count() as u64,",
     "                (xs.len() as u64,"),
    ("M5", "B7: a bundle with no applied transfer is valid", "src/bundle.rs",
     "    if undo.applied.is_empty() {\n        return Err(Invalid::NoneApplied);\n    }",
     "    if undo.applied.is_empty() && false {\n        return Err(Invalid::NoneApplied);\n    }"),
    ("M6", "W5: bundles may take the leaf reserve's weight", "src/safety.rs",
     "    if heavy().map(|t| t.weight()).sum::<u64>() > BLOCK_WEIGHT_MAX - lim.reserve {",
     "    if heavy().map(|t| t.weight()).sum::<u64>() > BLOCK_WEIGHT_MAX {"),
    ("M14", "X-4 reverted: any earlier same-tag commit holds a claim", "src/exit.rs",
     "                Some((_, e)) => (*e).min(cl.commit),",
     "                Some((_, _e)) => cl.commit,"),
    ("M15", "W-1 reverted: no byte reserve beside the weight reserve", "src/safety.rs",
     "    if heavy().map(|t| t.bytes).sum::<u64>() > BLOCK_BYTES_MAX - lim.bytes {",
     "    if heavy().map(|t| t.bytes).sum::<u64>() > BLOCK_BYTES_MAX {"),
    ("M16", "W-2 reverted: a recursion claim is bounded by W4 like a leaf", "src/safety.rs",
     "    let leafish = |t: &TxWeight| matches!(t.kind, TxKind::Leaf | TxKind::ClaimA | TxKind::ClaimB);",
     "    let leafish = |t: &TxWeight| matches!(t.kind, TxKind::Leaf | TxKind::ClaimA | TxKind::ClaimB | TxKind::RecursionClaim);"),
    ("M20", "SPEC-103 entry: the registry position is not lowered by an earlier commit of the same payout", "src/exit.rs",
     "            Some((_, e)) if !replace => (*e).min(c.pos),",
     "            Some((_, e)) if !replace => *e,"),
    ("M21", "SPEC-109: the node does not refuse a tree above MAX_TREE_PROOFS", "src/bundle.rs",
     "    if tree.proofs() > MAX_TREE_PROOFS {\n        return Err(BundleError::Proofs);",
     "    if false && tree.proofs() > MAX_TREE_PROOFS {\n        return Err(BundleError::Proofs);"),
    ("M22", "SPEC-109: a sub-bundle does not count its own proof", "src/bundle.rs",
     "            Node::Sub { count, .. } => 1 + *count as u32,",
     "            Node::Sub { count, .. } => *count as u32,"),
    ("M23", "SPEC-112: C11 compares lo < t < hi as little-endian integers", "src/registry.rs",
     "        self.lo < *t\n            && *t < self.hi\n",
     "        ((|r: fn(&B32) -> B32| r(&self.lo) < r(t) && r(t) < r(&self.hi))(|x| { let mut y = *x; y.reverse(); y }))\n"),
    ("M24", "SPEC-112: the range leaf hashes its bounds byte-reversed", "src/registry.rs",
     "    h48(Dom::RegLeaf, &[lo, hi])",
     "    { let (mut a, mut b) = (*lo, *hi); a.reverse(); b.reverse(); h48(Dom::RegLeaf, &[&a, &b]) }"),
    ("M25", "C11: the comparison is not strict (a tag equal to an entry passes)", "src/registry.rs",
     "        self.lo < *t\n            && *t < self.hi\n",
     "        self.lo <= *t\n            && *t <= self.hi\n"),
    # 0.3.4: each fix of the models' findings put back (SPEC-127 to SPEC-131).
    ("M34", "SPEC-132 reverted: LEAF_RESERVE is the 0.3.3 constant, not derived from the leaf rows", "src/params.rs",
     "pub const LEAF_RESERVE: u64 = (LEAF_PROOF_MAX_A + LEAF_PROOF_MAX_B + LEAF_BYTES_RESERVE).div_ceil(1000) * 1000;",
     "pub const LEAF_RESERVE: u64 = 1_150_000;"),
    ("M35", "SPEC-132: W4 does not bound each leaf proof by its system's limit", "src/safety.rs",
     "    if let Some((max_a, max_b)) = lim.proof_max {",
     "    if let Some((max_a, max_b)) = lim.proof_max.filter(|_| false) {"),
    ("M36", "SPEC-132: a single-system claim of B is bounded by A's limit", "src/safety.rs",
     "                TxKind::ClaimB => (None, t.proofs.first()),",
     "                TxKind::ClaimB => (t.proofs.first(), None),"),
    # 0.4 (SPEC-133 to SPEC-140): every new rule broken once.
    ("M37", "SPEC-133: cm at 32 bytes (the 0.3 output length)", "src/hash.rs",
     "    Cm          = 0x14, Fixed, 172,  48, \"cm\";",
     "    Cm          = 0x14, Fixed, 172,  32, \"cm\";"),
    ("M38", "SPEC-133: the transfer hash at 32 bytes", "src/hash.rs",
     "    Xfer        = 0x40, Fixed, 424,  48, \"transfer\";",
     "    Xfer        = 0x40, Fixed, 424,  32, \"transfer\";"),
    ("M39", "SPEC-133/136: rho at 32 bytes, zero-padded", "src/note.rs",
     "    h48(Dom::Rho, &[nf1, &[j]])",
     "    { let mut r = [0u8; 48]; let o = h48(Dom::Rho, &[nf1, &[j]]); r[..32].copy_from_slice(&o[..32]); r }"),
    ("M40", "SPEC-134: the tree node without its alignment padding", "src/hash.rs",
     "            b.extend_from_slice(&[0u8; 24]);\n",
     ""),
    ("M41", "SPEC-135: the anchor block hash left out of the transfer hash", "src/transfer.rs",
     "    if t.flags() & FLAG_CANARY_ANY != 0 {\n        [0u8; 32]",
     "    if t.flags() & FLAG_CANARY_ANY != 0 || true {\n        [0u8; 32]"),
    ("M42", "SPEC-135: the block hash covered for canary claims too", "src/transfer.rs",
     "    if t.flags() & FLAG_CANARY_ANY != 0 {\n        [0u8; 32]",
     "    if t.flags() & FLAG_CANARY_ANY != 0 && false {\n        [0u8; 32]"),
    ("M43", "SPEC-135: anchors below the activation height accepted", "src/transfer.rs",
     "    ha >= ACTIVATION_HEIGHT && ha % ANCHOR_GRID == 0",
     "    ha % ANCHOR_GRID == 0"),
    ("M44", "SPEC-136: a commitment credited twice", "src/wallet.rs",
     "            Some(_) => false,",
     "            Some(_) => true,"),
    ("M45", "SPEC-138: a 128-bit seed counts as full", "src/params.rs",
     "pub const SEED_ENTROPY_MIN_BITS: u32 = 256;",
     "pub const SEED_ENTROPY_MIN_BITS: u32 = 128;"),
    ("M46", "SPEC-138: a generated short seed accepted under the label", "src/keys.rs",
     "    } else if !generated && accept_label {",
     "    } else if accept_label {"),
    ("M47", "SPEC-139: the scheme-2 flag accepted before it is enabled", "src/transfer.rs",
     "pub const FLAG_MASK: u16 = if SCHEME_FALCON1024_ENABLED { 0x03ff } else { 0x01ff };",
     "pub const FLAG_MASK: u16 = 0x03ff;"),
    ("M48", "SPEC-139: the scheme-2 address flag accepted before it is enabled", "src/address.rs",
     "    if SCHEME_FALCON1024_ENABLED { ADDR_FLAG_ONCHAIN | ADDR_FLAG_SCHEME2 } else { ADDR_FLAG_ONCHAIN }",
     "    ADDR_FLAG_ONCHAIN | ADDR_FLAG_SCHEME2"),
    ("M49", "SPEC-140/SPEC-214: LEAF_PROOF_MAX_B kept at 0.3.4's 642,560", "src/params.rs",
     "pub const LEAF_PROOF_MAX_B: u64 = 817_736;",
     "pub const LEAF_PROOF_MAX_B: u64 = 642_560;"),
    ("M50", "SPEC-137: the encapsulation-key check over 768's 1,152 coefficient bytes", "src/package.rs",
     "    ek[..KEM_EK_POLY_BYTES].chunks(3)",
     "    ek[..1152].chunks(3)"),
    ("M51", "SPEC-134: T1b's node hashed under T1's id", "src/tree.rs",
     "    hnode(Dom::NodeB, level, &[l, r])",
     "    { let _ = Dom::NodeB; let mut b = crate::hash::node_body(level, &[l, r]); b.splice(0..0, [0x59u8, 0x67, 0x00, 0x21]); let mut o = [0u8; 48]; crate::hash::shake256(&[&b], &mut o); o }"),
    # 0.4's review (SPEC-146 to SPEC-153). M52 to M60, SPEC-146 (M1): each 48-byte value
    # compared or bound on its first 32 bytes only.
    ("M52", "SPEC-146: C5 compares the root with P1 on the first 32 bytes only (T1 and T1b)", "src/statement.rs",
     "        if root != p.anchor_root {",
     "        if root[..32] != p.anchor_root[..32] {"),
    ("M53", "SPEC-146: C6 compares cm_j with P3 on the first 32 bytes only", "src/statement.rs",
     "        if commitment(ASSET_YEC, o.v as u64, &o.auth, &o.nkc, &rho, &o.rcm) != p.cm[idx] {",
     "        if commitment(ASSET_YEC, o.v as u64, &o.auth, &o.nkc, &rho, &o.rcm)[..32] != p.cm[idx][..32] {"),
    ("M54", "SPEC-146: C11 compares the registry root with P9 on the first 32 bytes only", "src/registry.rs",
     "            && reg_root_from_path(&reg_leaf(&self.lo, &self.hi), self.pos, &self.path) == *root",
     "            && reg_root_from_path(&reg_leaf(&self.lo, &self.hi), self.pos, &self.path)[..32] == root[..32]"),
    ("M55", "SPEC-146: C4 hashes rho_i's first 32 bytes only (the tail read as zero)", "src/statement.rs",
     "        let cm = commitment(ASSET_YEC, s.v as u64, &auth, &nkc, &s.rho, &s.rcm);\n        if nullifier(&s.nk_d, &s.rho, &cm) != p.nf[idx] {",
     "        let rho = { let mut r = s.rho; r[32..].fill(0); r };\n        let cm = commitment(ASSET_YEC, s.v as u64, &auth, &nkc, &rho, &s.rcm);\n        if nullifier(&s.nk_d, &rho, &cm) != p.nf[idx] {"),
    ("M56", "SPEC-146: C6 hashes onkc_j's first 32 bytes only", "src/statement.rs",
     "        if commitment(ASSET_YEC, o.v as u64, &o.auth, &o.nkc, &rho, &o.rcm) != p.cm[idx] {",
     "        if commitment(ASSET_YEC, o.v as u64, &o.auth, &{ let mut n = o.nkc; n[32..].fill(0); n }, &rho, &o.rcm) != p.cm[idx] {"),
    ("M57", "SPEC-146: a T1 node hashes its siblings' first 32 bytes only", "src/tree.rs",
     "                *slot = path[l - 1][s];",
     "                *slot = { let mut x = path[l - 1][s]; x[32..].fill(0); x };"),
    ("M58", "SPEC-146: a registry node hashes its siblings' first 32 bytes only", "src/registry.rs",
     "            reg_node(l as u8, &cur, &path[l - 1])",
     "            reg_node(l as u8, &cur, &{ let mut x = path[l - 1]; x[32..].fill(0); x })"),
    ("M59", "SPEC-146: m covers the transfer hash's first 32 bytes only", "src/falcon.rs",
     "    shake256(&[DIGEST_LABEL, &[TRANSFER_CONTEXT.len() as u8], TRANSFER_CONTEXT, transfer_hash], &mut m);",
     "    shake256(&[DIGEST_LABEL, &[TRANSFER_CONTEXT.len() as u8], TRANSFER_CONTEXT, &transfer_hash[..32], &[0u8; 16]], &mut m);"),
    ("M60", "SPEC-146: pi carries cm_1's first 32 bytes only", "src/bundle.rs",
     "    for x in p.cm.iter() {\n        m.extend_from_slice(x);\n    }",
     "    for (k, x) in p.cm.iter().enumerate() {\n        if k == 0 { m.extend_from_slice(&x[..32]); m.extend_from_slice(&[0u8; 16]); } else { m.extend_from_slice(x); }\n    }"),
    # SPEC-148 (O-4): the fee outflow.
    ("M64", "SPEC-150: PC-1 without the scheme offset (a scheme-1 proof replayable as scheme 2)", "src/statement.rs",
     "        (1 | 2, Some(m)) if m <= 1 => m + 2 * (scheme - 1),",
     "        (1 | 2, Some(m)) if m <= 1 => m,"),
    ("M65", "SPEC-150: PC-1 with one mode for both schemes", "src/statement.rs",
     "    let want = match (scheme, modes.get(scheme.wrapping_sub(1) as usize).copied().flatten()) {",
     "    let want = match (scheme, if scheme == 2 && modes[1].is_some() { modes[0] } else { modes.get(scheme.wrapping_sub(1) as usize).copied().flatten() }) {"),
    ("M66", "SPEC-150: the group left out of the scheme-0x02 key path", "src/keys.rs",
     "    Some(prf(Dom::FalSeedS, &sk_m, &[&path(network, account), &[scheme], &group.to_le_bytes()]))",
     "    Some(prf(Dom::FalSeedS, &sk_m, &[&path(network, account), &[scheme], &0u32.to_le_bytes()]))"),
    # SPEC-151 (S3) and S7.
    ("M67", "SPEC-151: the transport key accepts an all-zero X25519 secret", "src/package.rs",
     "    if ct_m.len() != KEM_CT_LEN || ss_x.iter().all(|&b| b == 0) {",
     "    if ct_m.len() != KEM_CT_LEN {"),
    ("M68", "SPEC-151: the transport key leaves the ML-KEM ciphertext out (zeroed)", "src/package.rs",
     "    Some(h(Dom::TransportKem, &[ss_m, ss_x, ct_m, ct_x, pk_x]))",
     "    Some(h(Dom::TransportKem, &[ss_m, ss_x, &vec![0u8; ct_m.len()], ct_x, pk_x]))"),
    ("M69", "S7: E_B without the seven zero bytes after the mode (the mode in the next word)", "src/bundle.rs",
     "    x.extend_from_slice(&[0u8; 7]);\n    x.extend_from_slice(&pi[PI_AUTH_MODE + 1..]);",
     "    x.extend_from_slice(&pi[PI_AUTH_MODE + 1..]);\n    x.extend_from_slice(&[0u8; 7]);"),
    ("M70", "S7: the DPF control bit read as the whole byte", "src/hostidx.rs",
     "g[64] & 1, g[65] & 1)",
     "g[64], g[65])"),
    # 0.4.1: the models' findings against 0.4 (SPEC-156 to SPEC-160).
    ("M74", "A-2 reverted: the wallet ignores the anchor block hash (waits on the mempool, expiry only)", "src/wallet.rs",
     "    expired || chain_hash_at_anchor.is_some_and(|h| h != committed_block_hash)",
     "    let _ = (chain_hash_at_anchor, committed_block_hash);\n    expired"),
    ("M75", "A-1 reverted: the forging miner's window stated as everyone's (reorganisations ignored)", "src/transfer.rs",
     "    anchor_window + reorg_depth.min(REORG_DEPTH_MAX) - 1",
     "    { let _ = reorg_depth; anchor_window - 1 }"),
    ("M76", "A-1: the reorganisation depth not capped at REORG_DEPTH_MAX", "src/transfer.rs",
     "    anchor_window + reorg_depth.min(REORG_DEPTH_MAX) - 1",
     "    anchor_window + reorg_depth - 1"),
    # 0.4.2 (SPEC-163 to SPEC-167)
    ("M85", "A-3 reverted: the wallet never resubmits (0.4.1)", "src/wallet.rs",
     "    !on_chain\n        && !mempool_holds", "    false && !on_chain\n        && !mempool_holds"),
    ("M86", "A-3: the wallet resubmits whatever its node's mempool holds", "src/wallet.rs",
     "        && !mempool_holds\n", ""),
    ("M87", "SPEC-165 reverted: the payment is made again when any version is dropped", "src/wallet.rs",
     "made.iter().all(|t| transfer_dropped", "made.iter().any(|t| transfer_dropped"),
    ("M91", "SPEC-173 reverted: re-make judged across the payment, not transfer by transfer", "src/wallet.rs",
     ".filter(|nf| payment_remake(&made.iter().filter(|(x, _)| x == nf)", ".filter(|_nf| payment_remake(&made.iter().filter(|_| true)"),
    ("M93", "SPEC-176 reverted: the request tag without nf_1 and j (one tag per request, 0.4.3)", "src/transfer.rs",
     "    prf(Dom::Itag, k, &[&asset.to_le_bytes(), &n])[..6].try_into().unwrap()",
     "    let _ = n; prf(Dom::Itag, k, &[&asset.to_le_bytes(), &[0u8; 8]])[..6].try_into().unwrap()"),
    ("M94", "SPEC-177 reverted: a sync sends only its real queries, no cover", "src/hostidx.rs",
     "    q.resize(count, Query::Cover);", "    let _ = Query::Cover;"),
    ("M95", "SPEC-177: duplicate needs not merged (a repeated need spends two queries)", "src/hostidx.rs",
     "        if !uniq.contains(&x) {", "        if true {"),
    ("M96", "SPEC-184 reverted in spirit: the tag keyed on bytes of nf_1 itself, not on the digest n_j", "src/transfer.rs",
     "    prf(Dom::Itag, k, &[&asset.to_le_bytes(), &n])[..6].try_into().unwrap()",
     "    let _ = n; prf(Dom::Itag, k, &[&asset.to_le_bytes(), &nf1[..8]])[..6].try_into().unwrap()"),
    ("M97", "SPEC-184: n_j without j (both outputs of one transfer share n_j)", "src/transfer.rs",
     "    crate::hash::h(Dom::Nonce, &[nf1, &[j]])[..8].try_into().unwrap()",
     "    let _ = j; crate::hash::h(Dom::Nonce, &[nf1, &[1]])[..8].try_into().unwrap()"),
    ("M98", "SPEC-186 (M-2) reverted: the carry queue oldest first across requests, not in turn", "src/hostidx.rs",
     "    let queues: Vec<Vec<(u32, u64)>> = reqs.iter().map(|r| uniq.iter().copied().filter(|x| x.0 == *r).collect()).collect();",
     "    let queues: Vec<Vec<(u32, u64)>> = reqs.iter().enumerate().map(|(n, _)| if n == 0 { uniq.clone() } else { Vec::new() }).collect();"),
    ("M99", "SPEC-186 (M-2): a flooded request is never flagged", "src/hostidx.rs",
     "filter(|(_, q)| q.len() > crate::params::SLOT_FLOOD_BOUND)", "filter(|(_, q)| q.len() > usize::MAX - 1)"),
    ("M100", "SPEC-187 (m-2): a fetched slot is not checked against n_j (tag only)", "src/hostidx.rs",
     "        && slim_of_slot(slot)[..] == entry[..]", "        && slot[..6] == entry[..6]"),
    ("M101", "SPEC-187 (m-2): a fetched slot's position is not checked", "src/hostidx.rs",
     "        && slot[7..12] == le40(position)", "        && slot[7..12].len() == 5"),
    ("M102", "SPEC-185 (M-1): the slot window is ten slices, not nine", "src/hostidx.rs",
     "    t.saturating_sub(crate::params::SLOT_WINDOW_SLICES - 1)..=t", "    t.saturating_sub(crate::params::SLOT_WINDOW_SLICES)..=t"),
    ("M103", "SPEC-184: a sync sends only its real slot queries, no cover", "src/hostidx.rs",
     "        q.push(Query::Cover);", "        break;"),
    ("M104", "SPEC-186: duplicate slot needs not merged", "src/hostidx.rs",
     "        if uniq.iter().all(|y| *y != x) {", "        if true {"),
    ("M105", "SPEC-188 (P-1) reverted: needs found during a session are queried in the same session", "src/hostidx.rs",
     "    let (q, mut carry) = sync_queries(pending_at_start, count);",
     "    let all: Vec<u64> = pending_at_start.iter().chain(found_during).copied().collect();\n    let (q, mut carry) = sync_queries(&all, count);"),
    ("M106", "SPEC-188 (P-1): a session downloads before it queries", "src/hostidx.rs",
     '["path-queries", "address-queries", "slot-queries", "bucket-lists", "downloads"]', '["downloads", "path-queries", "address-queries", "slot-queries", "bucket-lists"]'),
    ("M107", "SPEC-190 (P-3) reverted: bucket lists not padded with cover keys", "src/hostidx.rs",
     "        k.push(ListKey::Cover);", "        break;"),
    ("M108", "SPEC-190 (P-3) reverted: one bucket list per address held, no fixed count", "src/hostidx.rs",
     "    let n = own.len().min(slots);", "    let n = own.len();"),
    ("M109", "SPEC-191 (P-5): the backlog wait rounded down", "src/hostidx.rs",
     "    (b + 1).div_ceil(count)", "    (b + 1) / count"),
    ("M110", "SPEC-192 (models S-1) reverted: a cover answer's failure is ignored (only real answers react)", "src/hostidx.rs",
     "    if answers.iter().any(|&(_, _, passed)| !passed) {", "    if answers.iter().any(|&(_, real, passed)| real && !passed) {"),
    ("M111", "SPEC-193 (models S-2) reverted: dropped matches recovered by a partial restore of their slices", "src/hostidx.rs",
     "        Some(activation..=tip)", "        let _ = (activation, tip); Some(*dropped_slices.iter().min().unwrap()..=*dropped_slices.iter().max().unwrap())"),
    ("M112", "SPEC-194 (models S-3) reverted: the others' wait behind a flood taken as ceil(R / count)", "src/hostidx.rs",
     "    r.div_ceil(count - 1)", "    r.div_ceil(count)"),
    ("M113", "SPEC-195: the backlog warning at expiry <= wait, not expiry < wait", "src/hostidx.rs",
     "    expiry_in_syncs < wait_syncs", "    expiry_in_syncs <= wait_syncs"),
    ("M114", "SPEC-196 (models S-5): an address answer's path not checked against the pair's root (0.4.6's format-only check)", "src/hostidx.rs",
     "    (addr_root(height, n, &x, locs) == *root).then_some((loc, rec))", "    let _ = (x, root);\n    Some((loc, rec))"),
    ("M115", "SPEC-196: an address answer's padding not checked", "src/hostidx.rs",
     "    if entry[34 + len..34 + ADDR_RECORD_MAX].iter().any(|&b| b != 0) {", "    if false && entry[34 + len..34 + ADDR_RECORD_MAX].iter().any(|&b| b != 0) {"),
    ("M116", "SPEC-196: a committed record that does not open treated as a host fault (a reaction only real answers have)", "src/hostidx.rs",
     "                AddrOutcome::RecordInvalid\n", "                AddrOutcome::Fault\n"),
    ("M117", "SPEC-196: the locator list not bound in the published root", "src/hostidx.rs",
     "    h(Dom::AddrRoot, &[&height.to_le_bytes(), &n.to_le_bytes(), top, locs])", "    h(Dom::AddrRoot, &[&height.to_le_bytes(), &n.to_le_bytes(), top, &[0u8; 32]])"),
    ("M118", "SPEC-199 (models S-7): a catch-up hashes the whole delta once instead of chaining per boundary", "src/hostidx.rs",
     "        locs = addr_locs(&locs, &locators[(at - n_prev) as usize..(n - n_prev) as usize]);", "        locs = addr_locs(prev, &locators[..(n - n_prev) as usize]);"),
    ("M119", "SPEC-199: the two hosts' boundary counts not compared", "src/hostidx.rs",
     "    if counts_a != counts_b || counts_a.is_empty() {", "    if counts_a.is_empty() {"),
    ("M120", "SPEC-200 (models S-8): a cover address index drawn from all 2^24 indices, not [0, n_h)", "src/hostidx.rs",
     "        Query::Cover => d.next().expect(\"a draw per cover query\") % n as u64,", "        Query::Cover => d.next().expect(\"a draw per cover query\") % (1u64 << 24),"),
    ("M121", "SPEC-200: address queries sent while n_h = 0", "src/hostidx.rs",
     "    if n == 0 {\n        return Vec::new();\n    }\n    let (q, _) = sync_queries", "    let n = n.max(1);\n    let (q, _) = sync_queries"),
    ("M122", "SPEC-201: sub-bundles of 5 admitted (BUNDLE_LEAVES_MAX 4 -> 5)", "src/params.rs",
     "pub const BUNDLE_LEAVES_MAX: usize = 4;", "pub const BUNDLE_LEAVES_MAX: usize = 5;"),
    ("M123", "SPEC-201: merges of 5 admitted (BUNDLE_ARITY_MAX 4 -> 5)", "src/params.rs",
     "pub const BUNDLE_ARITY_MAX: usize = 4;", "pub const BUNDLE_ARITY_MAX: usize = 5;"),
    ("M124", "SPEC-201: a sixth merge level admitted (BUNDLE_DEPTH_MAX 5 -> 6)", "src/params.rs",
     "pub const BUNDLE_DEPTH_MAX: u8 = 5;", "pub const BUNDLE_DEPTH_MAX: u8 = 6;"),
    ("M125", "SPEC-201: the fifth merge level refused (the depth check one level short)", "src/bundle.rs",
     "    let tree = Node::decode(r, BUNDLE_DEPTH_MAX, &table, &mut seen)?;", "    let tree = Node::decode(r, BUNDLE_DEPTH_MAX - 1, &table, &mut seen)?;"),
    # Since 0.5.0 (SPEC-202 to SPEC-205): bundle mining.
    ("M126", "SPEC-202: the provers' pot at 500 permille, not 600", "src/params.rs",
     "pub const PROVER_PERMILLE: u64 = 600;", "pub const PROVER_PERMILLE: u64 = 500;"),
    ("M127", "SPEC-202: LEAFFEE counted in the fee density F_n", "src/safety.rs",
     "xs.iter().flatten().map(|x| x.1).sum::<u64>()", "xs.iter().flatten().map(|x| x.0).sum::<u64>()"),
    ("M128", "SPEC-202: u_n without the 16 fractional bits", "src/params.rs",
     "pub const PAY_FRAC_BITS: u32 = 16;", "pub const PAY_FRAC_BITS: u32 = 0;"),
    ("M129", "SPEC-202: unclaimed records left out of U_b", "src/safety.rs",
     "    let u_total: u128 = records.iter().map(|r| r.u).sum();", "    let u_total: u128 = records.iter().filter(|r| !r.script.is_empty()).map(|r| r.u).sum();"),
    ("M130", "SPEC-202, SPEC-207: a merge of one child carries a record list", "src/bundle.rs",
     "                let n = if k >= 2 { record_slots(k) } else { 0 };", "                let n = record_slots(k);"),
    ("M131", "SPEC-208: an unclaimed record hashed as a record (the zero cell lost)", "src/bundle.rs",
     "    if script.is_empty() { [0u8; 32] } else { h(Dom::HostRec, &[&hvar(Dom::HostScript, script), &[0, 0]]) }", "    h(Dom::HostRec, &[&hvar(Dom::HostScript, script), &[0, 0]])"),
    ("M132", "SPEC-213: a record index read as one byte", "src/bundle.rs",
     "    let i = u16::from_le_bytes(r.take(2)?.try_into().unwrap()) as usize;\n    if i == 0 {", "    let i = r.u8()? as usize;\n    if i == 0 {"),
    ("M133", "SPEC-203: a record script of an allowed length but not its template", "src/bundle.rs",
     "    if !payout_template_ok(&script) {", "    if false && !payout_template_ok(&script) {"),
    ("M134", "SPEC-203: TX_PQPKH with OP_3 accepted", "src/bundle.rs",
     "(s[33] == 0x51 || s[33] == 0x52)", "(0x51..=0x53).contains(&s[33])"),
    ("M135", "SPEC-204: a record paid 0 counts as first paid", "src/safety.rs",
     "        for r in b.records.iter().filter(|r| !r.script.is_empty() && r.pay > 0) {", "        for r in b.records.iter().filter(|r| !r.script.is_empty()) {"),
    ("M136", "SPEC-204: P_s not aggregated per script (one output per record)", "src/safety.rs",
     "            match out.iter_mut().find(|x| x.0 == r.script) {", "            match None::<&mut (Vec<u8>, u64, usize)> {"),
    ("M138", "SPEC-204: the run read from the head of the coinbase, not its tail", "src/safety.rs",
     "    let tail = &outputs[outputs.len() - run.len()..];", "    let tail = &outputs[..run.len()];"),
    ("M140", "SPEC-207: a node of 3 inputs has 3 records", "src/bundle.rs",
     "    if inputs <= 2 { 3 } else { 4 }", "    if inputs <= 3 { 3 } else { 4 }"),
    ("M141", "SPEC-207: a node of 2 inputs has 4 records", "src/bundle.rs",
     "    if inputs <= 2 { 3 } else { 4 }", "    if inputs <= 1 { 3 } else { 4 }"),
    ("M142", "SPEC-208: the Top record of a list of three sits in I2's cell", "src/bundle.rs",
     "    if n == 3 && i == 2 { SLOT_T } else { i as u8 }", "    i as u8"),
    ("M143", "SPEC-208: the cells hashed with A and T exchanged", "src/bundle.rs",
     "    h(Dom::NodeRecs, &[&c[0], &c[1], &c[2], &c[3]])", "    h(Dom::NodeRecs, &[&c[3], &c[1], &c[2], &c[0]])"),
    ("M144", "SPEC-208: the left Internal proof's record not bound in attr", "src/bundle.rs",
     "    h(Dom::NodeRecs, &[&c[0], &c[1], &c[2], &c[3]])", "    h(Dom::NodeRecs, &[&c[0], &[0u8; 32], &c[2], &c[3]])"),
    ("M145", "SPEC-209: System A's weight not by input count", "src/bundle.rs",
     "            SLOT_A => WORK_A[self.inputs() - 1],", "            SLOT_A => WORK_A[3],"),
    ("M146", "SPEC-209: a merge's Internal proof weighted as a sub-bundle's", "src/bundle.rs",
     "            SLOT_I1 | SLOT_I2 => if sub { WORK_BI_S } else { WORK_BI_M },", "            SLOT_I1 | SLOT_I2 => WORK_BI_S,"),
    ("M147", "SPEC-209: a sub-bundle's Top proof weighted as its Internal proof", "src/bundle.rs",
     "            _ => if sub { WORK_BT_S } else { WORK_BT_M },", "            _ => if sub { WORK_BI_S } else { WORK_BT_M },"),
    ("M148", "SPEC-209: WORK_A[1] = 5", "src/params.rs",
     "pub const WORK_A: [u64; 4] = [4, 9, 13, 17];", "pub const WORK_A: [u64; 4] = [5, 9, 13, 17];"),
    ("M149", "SPEC-209: WORK_BT_M = 40", "src/params.rs",
     "pub const WORK_BT_M: u64 = 41;", "pub const WORK_BT_M: u64 = 40;"),
    ("M150", "SPEC-209: only a node's first record gets its L_n, F_n and u", "src/safety.rs",
     "        for r in &mut out[at..end] {", "        for r in &mut out[at..end.min(at + 1)] {"),
    ("M151", "SPEC-211: the run's cap not checked", "src/safety.rs",
     "    if run.len() > RECORD_RUN_MAX {", "    if false && run.len() > RECORD_RUN_MAX {"),
    ("M152", "SPEC-211: RECORD_RUN_MAX = 5,461", "src/params.rs",
     "pub const RECORD_RUN_MAX: usize = 5460;", "pub const RECORD_RUN_MAX: usize = 5461;"),
    ("M153", "SPEC-207: a node's records taken in reverse slot order (first-paid order)", "src/safety.rs",
     "        for (slot, script) in n.records() {\n            out.push(RecordPay", "        for (slot, script) in n.records().into_iter().rev() {\n            out.push(RecordPay"),
    # Since 0.5.1 (SPEC-213): the payee table.
    ("M154", "SPEC-213: a record index beyond the table read as unclaimed", "src/bundle.rs",
     "    if i > table.len() {\n        return Err(BundleError::PayeeIndex);", "    if i > table.len() {\n        return Ok(vec![]);"),
    ("M155", "SPEC-213: the table need not be in first-use order", "src/bundle.rs",
     "    if i > *seen + 1 {", "    if false && i > *seen + 1 {"),
    ("M156", "SPEC-213: a table entry no record uses is accepted", "src/bundle.rs",
     "    if seen != table.len() {", "    if false && seen != table.len() {"),
    ("M157", "SPEC-213: a script twice in the table", "src/bundle.rs",
     "        if table.contains(&script) {", "        if false && table.contains(&script) {"),
    ("M158", "SPEC-213: an empty script as a table entry", "src/bundle.rs",
     "        if l == 0 || !PAYOUT_SCRIPT_LENS.contains(&l) {", "        if !PAYOUT_SCRIPT_LENS.contains(&l) {"),
    ("M159", "SPEC-213: the table's count not bounded", "src/bundle.rs",
     "    if n > RECORD_RUN_MAX {\n        return Err(BundleError::PayeeCount);", "    if false && n > RECORD_RUN_MAX {\n        return Err(BundleError::PayeeCount);"),
    ("M160", "SPEC-213: the encoder writes the table in another order", "src/bundle.rs",
     "        walk(self, &mut out);\n        out\n", "        walk(self, &mut out);\n        out.reverse();\n        out\n"),
    ("M161", "SPEC-213: a record cell binds the table index, not the script (a re-indexed tree changes its statement)", "src/bundle.rs",
     "        c[slot as usize] = rec_cell(script);", "        c[slot as usize] = if script.is_empty() { [0u8; 32] } else { rec_cell(&[script.len() as u8]) };"),
    # 0.5.2 (SPEC-214): the leaf limits restated at the revision-9 rows.
    ("M162", "SPEC-214: LEAF_PROOF_MAX_B kept at 0.5.1's 679,687 (below the measured 192-query leaves)", "src/params.rs",
     "pub const LEAF_PROOF_MAX_B: u64 = 817_736;", "pub const LEAF_PROOF_MAX_B: u64 = 679_687;"),
    ("M163", "SPEC-214: LEAF_PROOF_MAX_A kept at 0.5.1's 704,152", "src/params.rs",
     "pub const LEAF_PROOF_MAX_A: u64 = 719_116;", "pub const LEAF_PROOF_MAX_A: u64 = 704_152;"),
    # 0.6.0 (free movement; SPEC-219, SPEC-220, SPEC-226 to SPEC-231). M4 restated; the mutations of
    # the withdrawn rules (the queue, voiding, K, the fee budgets, canaries, the ratchet) are gone.
    ("M4", "S3 (0.6.0): a bundled deposit over the pool cap is applied", "src/safety.rs",
     "    if deposit && !leaf && after > cap as i128 {\n        return PoolStep::SkipCap;",
     "    if false && deposit && !leaf && after > cap as i128 {\n        return PoolStep::SkipCap;"),
    ("M170", "SPEC-227: a leaf deposit over the pool cap is accepted", "src/safety.rs",
     "    if deposit && leaf && after > cap as i128 {\n        return PoolStep::ValueCap;",
     "    if false && deposit && leaf && after > cap as i128 {\n        return PoolStep::ValueCap;"),
    ("M171", "SPEC-227: the cap refuses a leaf withdrawal too (it reads deposits only)", "src/safety.rs",
     "    if deposit && leaf && after > cap as i128 {", "    if leaf && after > cap as i128 {"),
    ("M172", "SPEC-227: a leaf deposit over the cap is skipped like a bundled one", "src/safety.rs",
     "    if deposit && !leaf && after > cap as i128 {", "    if deposit && after > cap as i128 {"),
    ("M173", "SPEC-228: the turnstile's upper bound dropped (at cap = MAX_MONEY the cap would answer)", "src/safety.rs",
     "    if after < 0 || after > max || run < -max || run > max {", "    if after < 0 || run < -max || run > max {"),
    ("M174", "SPEC-42: the turnstile's lower bound dropped (the pool pays out more than it holds)", "src/safety.rs",
     "    if after < 0 || after > max || run < -max || run > max {", "    if after > max || run < -max || run > max {"),
    ("M175", "SPEC-227: cap(h) reads the entries strictly below h", "src/safety.rs",
     "self.0.iter().rev().find(|e| e.0 <= h)", "self.0.iter().rev().find(|e| e.0 < h || e.0 == 0)"),
    ("M176", "SPEC-227: cap(h) is the first entry at or below h, not the last", "src/safety.rs",
     "self.0.iter().rev().find(|e| e.0 <= h)", "self.0.iter().find(|e| e.0 <= h)"),
    ("M177", "SPEC-227: a schedule with a falling cap is accepted", "src/safety.rs",
     "            if i > 0 && e.1 < entries[i - 1].1 {", "            if false && i > 0 && e.1 < entries[i - 1].1 {"),
    ("M178", "SPEC-227: a schedule with a repeated height is accepted", "src/safety.rs",
     "            if i > 0 && e.0 <= entries[i - 1].0 {", "            if i > 0 && e.0 < entries[i - 1].0 {"),
    ("M179", "SPEC-227: a schedule whose first height is not 0 is accepted", "src/safety.rs",
     "        if entries[0].0 != 0 {\n            return Err(ScheduleError::FirstHeight);\n        }", ""),
    ("M180", "SPEC-227: a cap above MAX_MONEY is accepted", "src/safety.rs",
     "            if e.1 > MAX_MONEY {", "            if false && e.1 > MAX_MONEY {"),
    ("M181", "SPEC-227: the cap at activation is 0.5.5's 21,000 YEC", "src/params.rs",
     "pub const POOL_CAP_AT_ACTIVATION: u64 = 1_000_000 * 100_000_000;", "pub const POOL_CAP_AT_ACTIVATION: u64 = 21_000 * 100_000_000;"),
    ("M182", "SPEC-233: a skipped transfer's fee counted as a block fee", "src/safety.rs",
     "            PoolStep::SkipCap => r.skipped_fees += t.fee,", "            PoolStep::SkipCap => r.fees += t.fee,"),
    ("M183", "SPEC-231: B at activation is CANARY_VALUE (0.5.5), with no funding behind it", "src/bundle.rs",
     "        Pool { commitments: 1, balance: 0, ..Pool::default() }", "        Pool { commitments: 1, balance: CANARY_VALUE, ..Pool::default() }"),
    ("M184", "SPEC-219: a leaf withdrawal's outputs need not sum to its value balance", "src/bundle.rs",
     "        if t.vb_in == 0 && t.vout.iter().map(|&v| v as u128).sum::<u128>() != t.vb_out as u128 {",
     "        if false && t.vb_in == 0 && t.vout.iter().map(|&v| v as u128).sum::<u128>() != t.vb_out as u128 {"),
    ("M185", "SPEC-220: a deposit's inputs need not equal its outputs plus the deposit", "src/bundle.rs",
     "            if sum_in != t.vb_in as u128 + t.vout.iter().map(|&v| v as u128).sum::<u128>() {",
     "            if false && sum_in != t.vb_in as u128 + t.vout.iter().map(|&v| v as u128).sum::<u128>() {"),
    ("M186", "SPEC-230: the run scaled by 0.5.5's reserve share (980 permille)", "src/safety.rs",
     "    record_run(owed, &owed.iter().map(|o| o.1).collect::<Vec<_>>())",
     "    record_run(owed, &owed.iter().map(|o| o.1 * 980 / 1000).collect::<Vec<_>>())"),
    ("M187", "SPEC-226: a withdrawal's outputs locked for 0.5.5's maturity", "src/bundle.rs",
     "            p.utxos.insert(o, Utxo { value: v, spendable_from: env.h, height: Some(env.h), coinbase: false, deposit_ok });",
     "            p.utxos.insert(o, Utxo { value: v, spendable_from: env.h + if t.vb_out > 0 { 1152 } else { 0 }, height: Some(env.h), coinbase: false, deposit_ok });"),
    ("M188", "SPEC-226: a per-withdrawal maximum put back (0.5.5's K at the vectors' cap)", "src/bundle.rs",
     "        let mut skip = None;\n",
     "        if t.vb_out > env.cap / 8 {\n            return Err(Invalid::Malformed);\n        }\n        let mut skip = None;\n"),
    ("M189", "SPEC-228: the block's running debit not carried from one item to the next", "src/block.rs",
     "            Item::Bundle(b) => connect_bundle_at(&mut c.pool, &env, b, &mut debit),",
     "            Item::Bundle(b) => connect_bundle_at(&mut c.pool, &env, b, &mut 0),"),
    ("M190", "S3 after the signature check: a bad signature behind the cap fails the bundle", "src/bundle.rs",
     "        if skip.is_none() && step == PoolStep::SkipCap {", "        if skip.is_none() && step == PoolStep::SkipCap && t.vin.iter().all(|x| x.sig_ok) {"),    ("M191", "SPEC-234: B1b's window one block short (94)", "src/block.rs",
     "    let recent: BTreeSet<&B32> = chain.range(h.saturating_sub(BUNDLE_ONCE_WINDOW)..h).flat_map(|(_, ts)| ts.iter()).collect();",
     "    let recent: BTreeSet<&B32> = chain.range(h.saturating_sub(BUNDLE_ONCE_WINDOW - 1)..h).flat_map(|(_, ts)| ts.iter()).collect();"),
    ("M192", "SPEC-234: B1b's window one block long (96)", "src/block.rs",
     "    let recent: BTreeSet<&B32> = chain.range(h.saturating_sub(BUNDLE_ONCE_WINDOW)..h).flat_map(|(_, ts)| ts.iter()).collect();",
     "    let recent: BTreeSet<&B32> = chain.range(h.saturating_sub(BUNDLE_ONCE_WINDOW + 1)..h).flat_map(|(_, ts)| ts.iter()).collect();"),
    ("M193", "SPEC-234: B1b's window leaves out the block before", "src/block.rs",
     "    let recent: BTreeSet<&B32> = chain.range(h.saturating_sub(BUNDLE_ONCE_WINDOW)..h).flat_map(|(_, ts)| ts.iter()).collect();",
     "    let recent: BTreeSet<&B32> = chain.range(h.saturating_sub(BUNDLE_ONCE_WINDOW)..h.saturating_sub(1)).flat_map(|(_, ts)| ts.iter()).collect();"),
    ("M194", "SPEC-234: B1b clause (a) dropped (the same bundle twice in one block)", "src/block.rs",
     "        if *bundle && (block[..i].iter().any(|(u, _)| u == t) || recent.contains(t)) {",
     "        if *bundle && (recent.contains(t)) {"),
    ("M195", "SPEC-234: B1b clause (b) dropped (a copy in an earlier block)", "src/block.rs",
     "        if *bundle && (block[..i].iter().any(|(u, _)| u == t) || recent.contains(t)) {",
     "        if *bundle && (block[..i].iter().any(|(u, _)| u == t)) {"),
    ("M196", "SPEC-234: B1b clause (a) reads any other transaction of the block, not an earlier one", "src/block.rs",
     "        if *bundle && (block[..i].iter().any(|(u, _)| u == t) || recent.contains(t)) {",
     "        if *bundle && (block.iter().enumerate().any(|(j, (u, _))| j != i && u == t) || recent.contains(t)) {"),
    ("M197", "SPEC-234: B1b applied to every transaction, the bundle flag ignored", "src/block.rs",
     "        if *bundle && (block[..i].iter().any(|(u, _)| u == t) || recent.contains(t)) {",
     "        if (block[..i].iter().any(|(u, _)| u == t) || recent.contains(t)) {"),
    ("M198", "SPEC-234: B1b clause (a) reads earlier bundles only", "src/block.rs",
     "        if *bundle && (block[..i].iter().any(|(u, _)| u == t) || recent.contains(t)) {",
     "        if *bundle && (block[..i].iter().any(|(u, b)| *b && u == t) || recent.contains(t)) {"),
    ("M199", "B1b's guard: the Merkle-mutation flag never set", "src/block.rs",
     "        mutated |= (0..n - 1).step_by(2).any(|i| level[i] == level[i + 1]);", "        mutated |= false && (0..n - 1).step_by(2).any(|i| level[i] == level[i + 1]);"),
    ("M200", "B1b's guard: narrowed to the last pair of an even level", "src/block.rs",
     "        mutated |= (0..n - 1).step_by(2).any(|i| level[i] == level[i + 1]);", "        mutated |= n % 2 == 0 && level[n - 2] == level[n - 1];"),
    ("M201", "B1b's guard: B1b's hash-level verdict taken before the guard", "src/block.rs",
     "    if merkle_root_mutated(&txids).1 {", "    if merkle_root_mutated(&txids).1 && bundle_once(h, block, chain).is_ok() {"),
    ("M202", "SPEC-235: an unspendable output is created", "src/bundle.rs",
     "            if script.is_some_and(|x| script_unspendable(x)) {", "            if false && script.is_some_and(|x| script_unspendable(x)) {"),
    ("M203", "SPEC-235: OP_RETURN not unspendable", "src/bundle.rs",
     "    s.first() == Some(&0x6a) || s.len() > MAX_SCRIPT_SIZE", "    s.len() > MAX_SCRIPT_SIZE"),
    ("M204", "SPEC-235: the size bound one byte short (10,000 bytes unspendable)", "src/bundle.rs",
     "    s.first() == Some(&0x6a) || s.len() > MAX_SCRIPT_SIZE", "    s.first() == Some(&0x6a) || s.len() >= MAX_SCRIPT_SIZE"),
    ("M205", "SPEC-235: S2 without the coinbase clause", "src/bundle.rs",
     "any(|u| u.coinbase || u.height.is_some_and(|x| x >= env.h))", "any(|u| u.height.is_some_and(|x| x >= env.h))"),
    ("M206", "SPEC-235: S2 without the same-block clause", "src/bundle.rs",
     "any(|u| u.coinbase || u.height.is_some_and(|x| x >= env.h))", "any(|u| u.coinbase)"),
    ("M207", "SPEC-235: B6 without the coin rule", "src/bundle.rs",
     "            if !leaf && coins.iter().any(|c| !c.unwrap().deposit_ok) {", "            if false && coins.iter().any(|c| !c.unwrap().deposit_ok) {"),
    ("M208", "SPEC-235: the coin rule tested before S3 (a P2SH deposit the cap skips fails the bundle)", "src/bundle.rs",
     "        if skip.is_none() && step == PoolStep::SkipCap {", "        if skip.is_none() && !leaf && t.vb_in > 0 && coins.iter().any(|c| !c.unwrap().deposit_ok) {\n            return Err(Invalid::DepositCoin(i));\n        }\n        if skip.is_none() && step == PoolStep::SkipCap {"),
]



def run(mid, what, rel, old, new):
    dst = os.path.join(MUT, "yugen-ref")
    if os.path.exists(dst):
        shutil.rmtree(dst)
    shutil.copytree(os.path.join(ROOT, "yugen-ref"), dst, ignore=shutil.ignore_patterns("target"))
    vdst = os.path.join(MUT, "vectors")
    if os.path.exists(vdst):
        shutil.rmtree(vdst)
    shutil.copytree(os.path.join(ROOT, "vectors"), vdst)
    toml = os.path.join(dst, "Cargo.toml")
    t = open(toml).read().replace('path = "../../yugen-falcon"', f'path = "{FALCON}"')
    open(toml, "w").write(t)
    f = os.path.join(dst, rel)
    src = open(f).read()
    if src.count(old) != 1:
        return "ERROR (text not found once)", ""
    open(f, "w").write(src.replace(old, new))
    env = dict(os.environ, CARGO_TARGET_DIR=os.path.join(MUT, "target"))
    # Per-mutant timeout: a mutant that makes a test loop (M61 once did, in the bounded-search
    # vector generator of 0.4.1 before it was bounded) is killed with its whole process group and
    # counted as caught (timeout): the suite does not pass.
    p = subprocess.Popen(["nice", "-n", "19", "cargo", "test", "-j", "3", "--release", "--no-fail-fast"],
                         cwd=dst, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, start_new_session=True)
    try:
        out, _ = p.communicate(timeout=TIMEOUT)
    except subprocess.TimeoutExpired:
        os.killpg(p.pid, signal.SIGKILL)
        p.communicate()
        return "caught (timeout)", f"no result after {TIMEOUT} s; the test run's process group was killed"
    if "could not compile" in out or "error[E" in out:
        return "ERROR (does not compile)", out[-2000:]
    failed = sorted({l.split()[1] for l in out.splitlines() if l.startswith("test ") and l.rstrip().endswith("FAILED")})
    return ("caught" if p.returncode != 0 and failed else "NOT CAUGHT"), ", ".join(failed)


def main():
    want = set(sys.argv[1:])
    os.makedirs(MUT, exist_ok=True)
    bad = 0
    for m in MUTATIONS:
        if want and m[0] not in want:
            continue
        verdict, detail = run(*m)
        print(f"{m[0]:4} {verdict:12} {m[1]}\n       failing: {detail if verdict == 'caught' else detail[-600:]}", flush=True)
        bad += not verdict.startswith("caught")
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
