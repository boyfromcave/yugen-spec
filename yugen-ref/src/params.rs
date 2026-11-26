//! Parameters (spec §2). Values marked PROVISIONAL are explicit parameters
//! that a later step fixes; the specification names the step.

/// Yugen consensus branch ID. PROVISIONAL ("YGN0"); fixed at step 1.2.
pub const BRANCH_ID: u32 = 0x5947_4e30;

pub const NET_MAIN: u8 = 0x00;
pub const NET_TEST: u8 = 0x01;
pub const NET_REGTEST: u8 = 0x02;

pub const ASSET_YEC: u32 = 0;
/// Reserved for phase 3; rejected by statement version 0.
pub const ASSET_YED: u32 = 1;

/// The note-tree hash is a named parameter (§6, SPEC-134): `TREE_HASH` is
/// SHAKE256 with a 384-bit output in one of two shapes, T1 (4-ary, depth 20,
/// two Keccak-f a node) or T1b (binary, depth 40, one Keccak-f a node). The
/// choice between them is open (task F-2's in-circuit counts); the reference's
/// vectors use T1 throughout and give T1b's tree and statement vectors beside
/// them (`tree.json`, `statement_t1b.json`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TreeHash {
    T1,
    T1b,
}
pub const TREE_HASH: TreeHash = TreeHash::T1;
pub const TREE_ARITY: usize = 4;
pub const TREE_DEPTH: usize = 20;
/// Depth of the T1b note tree: 40 binary levels, the same 2^40 positions.
pub const TREE_DEPTH_T1B: usize = 40;

/// Activation height of Yugen. PROVISIONAL: the value the reference and the
/// vectors use; the release sets it per network (step 1.2). Since 0.4 no anchor
/// height below it is valid (§8.1, SPEC-135).
pub const ACTIVATION_HEIGHT: u32 = 4096;

pub const ANCHOR_GRID: u32 = 16;
pub const ANCHOR_WINDOW: u32 = 96;
/// Wallet rule for choosing the anchor. PROVISIONAL; fixed at step 1.8.
pub const ANCHOR_MIN_DEPTH: u32 = 3;

/// Base fee `f` in zatoshi. PROVISIONAL; decision SQ-3 after E2.
pub const BASE_FEE: u64 = 100_000;
/// Ycash's money supply limit, `MAX_MONEY` (21,000,000 YEC).
pub const MAX_MONEY: u64 = 21_000_000 * 100_000_000;
pub const MAX_FEE_CLASS: u8 = 3;

/// Outgoing-tag epoch length in blocks. PROVISIONAL; fixed at step 1.8.
pub const OTAG_EPOCH_BLOCKS: u32 = 8064;
/// Restore gap limits. PROVISIONAL; fixed at step 1.8.
pub const OTAG_GAP: u32 = 20;
pub const REQ_GAP: u32 = 20;
/// Blocks per request day, request lifetime in days, and the per-day scan
/// bound used when no high-water mark is known (R-21). PROVISIONAL; step 1.8.
pub const DAY_BLOCKS: u32 = 1152;
pub const REQ_LIFETIME_DAYS: u32 = 7;
pub const REQ_SCAN_PER_DAY: u32 = 256;

pub const MEMO_LEN: usize = 512;
/// Since 0.4 (SPEC-137): ML-KEM-1024 (FIPS 203 sizes, to be verified against
/// FIPS 203: encapsulation key 1568, decapsulation key 3168, ciphertext 1568).
pub const KEM_EK_LEN: usize = 1568;
pub const KEM_DK_LEN: usize = 3168;
pub const KEM_CT_LEN: usize = 1568;
/// The encapsulation key's coefficient bytes: k = 4 polynomials of 256
/// twelve-bit coefficients (FIPS 203 §7.2 check), then the 32-byte `rho`.
pub const KEM_EK_POLY_BYTES: usize = 1536;
/// `LE64(v) || rho(48) || rseed(32)`: 88 bytes since 0.4 (`rho` at 48).
pub const PKG_PLAIN_BASE: usize = 88;
pub const PKG_SHORT_LEN: usize = KEM_CT_LEN + PKG_PLAIN_BASE + 16; // 1672
pub const PKG_LONG_LEN: usize = PKG_SHORT_LEN + MEMO_LEN; // 2184
/// The on-chain package field (§7.1 since 0.3, SPEC-92): `LE16(pkg_bucket)` then
/// the package. The bucket has PKG_BUCKET_BITS bits. PROVISIONAL, step 1.10.
pub const PKG_BUCKET_BITS: u32 = 8;
/// Since 0.3.1 (SPEC-108), wallet rule for small networks: the addresses a
/// bucket should hold (review R-26) and the on-chain packages per receiving
/// address the width estimate assumes. PROVISIONAL, step 1.10.
pub const PKG_BUCKET_FLOOR: u64 = 64;
pub const PKG_PACKAGES_PER_ADDRESS: u64 = 2;
/// §17.8 (SPEC-177, L-2): private-retrieval queries of each kind in every sync, real or cover.
pub const SYNC_PATH_QUERIES: usize = 8;
pub const SYNC_ADDR_QUERIES: usize = 2;
/// §17.5 since 0.4.7 (SPEC-196): depth of the address-record tree (provisional, step 1.10).
pub const ADDR_TREE_DEPTH: usize = 24;
/// §17.5 since 0.4.7: the longest record of §12.3: `del_hash(32)` and the sealed full address
/// (1,651 + a hosts field of at most 769 bytes, + the 16-byte tag).
pub const ADDR_RECORD_MAX: usize = 32 + 1651 + 769 + 16;
/// §17.5 since 0.4.7: one address answer: `locator(32) || LE16(len) || record padded to
/// ADDR_RECORD_MAX || path(32 × ADDR_TREE_DEPTH)`: 3,270 bytes.
pub const ADDR_ENTRY: usize = 32 + 2 + ADDR_RECORD_MAX + 32 * ADDR_TREE_DEPTH;
/// §17.8 (SPEC-184, SPEC-186): slot queries in every sync, real or cover, over the
/// slot window; PROVISIONAL, step 1.10. A request with more pending matches than
/// `SLOT_FLOOD_BOUND` is shown to the user as flooded (M-2).
pub const SYNC_SLOT_QUERIES: usize = 4;
pub const SLOT_FLOOD_BOUND: usize = 4 * SYNC_SLOT_QUERIES;
/// §17.8 (SPEC-185, M-1): slices in the slot-query window of one sync.
pub const SLOT_WINDOW_SLICES: u32 = 9;
/// §17.8 item 2 (SPEC-190, models P-3): bucket lists fetched per epoch, own
/// receiving addresses first, cover keys for the rest. PROVISIONAL, step 1.10.
pub const SYNC_ADDR_SLOTS: usize = 4;
/// §17.8 item 1: blocks between syncs; syncs at heights h = 0 mod it (SPEC-188). PROVISIONAL, step 1.10.
pub const SYNC_PERIOD_BLOCKS: u32 = 16;
pub const PKG_FIELD_SHORT: usize = PKG_SHORT_LEN + 2; // 1674
pub const PKG_FIELD_LONG: usize = PKG_LONG_LEN + 2; // 2186

/// Since 0.4 (SPEC-138): the least entropy of a wallet seed, in bits. A seed
/// with less (a 12-word mnemonic carries 128 bits) caps every key derived
/// from it at NIST category 1 by key search.
pub const SEED_ENTROPY_MIN_BITS: u32 = 256;

pub const FALCON_N: usize = 512;
pub const FALCON_Q: u32 = 12289;
pub const FALCON_PK_LEN: usize = 897;
pub const FALCON_SIG_LEN: usize = 666;
pub const FALCON_NONCE_LEN: usize = 40;
/// floor(beta^2) for Falcon-512.
pub const FALCON_BOUND: u64 = 34_034_726;
pub const FALCON_S2_MAX: i32 = 2047;
/// Fixed number of 16-bit samples the hash-to-point reads (10 SHAKE256 blocks).
pub const HTP_SAMPLES: usize = 680;
pub const SCHEME_FALCON512: u8 = 0x01;
/// Falcon-1024 (SPEC-139): fully specified, NOT enabled at launch. A decoder
/// refuses its flag and its address and request bits until the release that
/// enables it.
pub const SCHEME_FALCON1024: u8 = 0x02;
pub const SCHEME_FALCON1024_ENABLED: bool = false;
pub const FALCON1024_N: usize = 1024;
pub const FALCON1024_PK_LEN: usize = 1793;
pub const FALCON1024_SK_LEN: usize = 2305;
pub const FALCON1024_SIG_LEN: usize = 1280;
/// floor(beta^2) for Falcon-1024.
pub const FALCON1024_BOUND: u64 = 70_265_242;
/// Hash-to-point draws at n = 1024 (19 SHAKE256 blocks, `yugen-falcon`
/// docs/circuit-notes.md, "The hash-to-point draw budget, derived").
pub const HTP_SAMPLES_1024: usize = 1292;

/// Hash-only exit. PROVISIONAL; decisions SQ-19, SQ-21, SQ-27 and step 1.7.
/// Deepest reorganisation the node lines accept (Ycash's `MAX_REORG_LENGTH`).
pub const REORG_DEPTH_MAX: u32 = 99;
/// Earliest reveal after the commit height, in both eras (SPEC-58). It exceeds
/// REORG_DEPTH_MAX, so no reorganisation can move a commit after a reveal that
/// opened it (SPEC-39, E-3), and it is at least ANCHOR_WINDOW + 16, so every anchor
/// valid when a reveal makes `rk_d` public is later than the address's commit (SPEC-28).
pub const EXIT_REVEAL_MIN: u32 = 112;
const _: () = assert!(EXIT_REVEAL_MIN > REORG_DEPTH_MAX);
const _: () = assert!(EXIT_REVEAL_MIN >= ANCHOR_WINDOW + 16);
/// A refresh is valid only in the last EXIT_REFRESH_LEAD blocks before expiry
/// (SPEC-57, model X-3). PROVISIONAL, step 1.7.
pub const EXIT_REFRESH_LEAD: u32 = 1152;
pub const EXIT_REVEAL_MAX: u32 = 40_320;
pub const EXIT_PAYOUT_MAX: usize = 520;
const _: () = assert!(EXIT_REFRESH_LEAD < EXIT_REVEAL_MAX);
/// Depth of the binary exit-registry tree.
pub const REG_DEPTH: usize = 40;
/// Burned by every exit commit (SPEC-63): exit tags are permanent, so registry
/// growth must cost real value. PROVISIONAL, step 1.7.
pub const EXIT_COMMIT_FEE: u64 = 100_000;

/// Minimum public withdrawal of a canary-root claim (R-2). PROVISIONAL; SQ-21.
pub const CANARY_CLAIM_MIN: u64 = 100_000_000;

/// Canary note value in zatoshi. PROVISIONAL; decision SQ-21.
pub const CANARY_VALUE: u64 = 100_000_000_000;

/// Mailbox bucket parameters (phase P3). PROVISIONAL; step 3.1.
pub const MAILBOX_EPOCH_BLOCKS: u32 = 1152;
pub const BUCKET_BITS: u32 = 16;

pub const ADDR_VERSION: u8 = 0x00;
pub const ADDR_FLAG_ONCHAIN: u8 = 0x01;
/// Since 0.4 (SPEC-139): the address's notes are authorised under scheme
/// `0x02` (Falcon-1024). Refused until the release that enables the scheme.
pub const ADDR_FLAG_SCHEME2: u8 = 0x02;
pub const ADDR_MAX_HOSTS: usize = 3;
pub const REQ_VERSION: u8 = 0x00;
pub const REQ_SINGLE_PAYER: u8 = 0x80;
/// Since 0.4 (SPEC-139): request version bit 0, scheme `0x02`. Refused until enabled.
pub const REQ_SCHEME2: u8 = 0x01;

pub fn hrp_address(network: u8) -> &'static str {
    match network {
        NET_MAIN => "yug",
        NET_TEST => "yugtest",
        _ => "yugregtest",
    }
}
pub fn hrp_request(network: u8) -> &'static str {
    match network {
        NET_MAIN => "yugreq",
        NET_TEST => "yugreqtest",
        _ => "yugreqregtest",
    }
}

// Consensus safety rules (§13.3). PROVISIONAL; step 1.7 and decisions SQ-11, SQ-19,
// SQ-20, SQ-21. YEC amounts in zatoshi.
/// Value-cap ratchet: start value (0.1% of 21M YEC), doubling period (three months
/// of 75-second blocks) and ceiling (raised only by a release).
pub const RATCHET_C0: u64 = 2_100_000_000_000;
pub const RATCHET_P: u32 = 103_680;
pub const RATCHET_CMAX: u64 = 64 * RATCHET_C0;
/// Outflow window, its gross cap `K`, its immediate budget `Ks`, and the largest
/// withdrawal that may be immediate (`tau`).
pub const OUTFLOW_WINDOW: u32 = 1152;
/// Since 0.3 (SPEC-83, model S-5) the cap and the budget are fractions: `K` is
/// this many permille of `cap` at the first height of the window, and `Ks` this
/// many permille of `K`. At activation they equal the fixed amounts of 0.2.2.
pub const OUTFLOW_CAP_PERMILLE: u64 = 125;
pub const OUTFLOW_IMMEDIATE_PERMILLE: u64 = 250;
pub const SMALL_WITHDRAWAL_MAX: u64 = 10_000_000_000;
/// Since 0.4 (SPEC-148, model O-4): the window's fee budget is
/// `Kf = floor(K * OUTFLOW_FEE_PERMILLE / 1000)`; since 0.4.1 (SPEC-156, model
/// finding O-5) the pool pays out at most `floor(Kf / OUTFLOW_WINDOW)` of fee
/// income a block, and a block's fee income beyond it goes to the canary
/// reserve. A safety parameter, provisional: 250 since 0.4.1 (SPEC-158, was
/// 1000), so a forger who broke both systems extracts at most `1.25 K` a
/// window. Since 0.4.2 (SPEC-166) the fee constraint of §13.3.1 reads
/// `kf + af >= x_h`, `x_h` the fee income of the fullest block at the design
/// load; step 1.7 calibrates it.
pub const OUTFLOW_FEE_PERMILLE: u64 = 250;
/// Since 0.4.2 (SPEC-167, the lead architect's ruling on the models' option (v)):
/// a block's fee income above `kf` is paid up to `af = floor(floor(K * φ / 1000) /
/// OUTFLOW_WINDOW)` more, within the room the gross cap has left (`K - G`), and
/// counted to `G`; `φ` = this parameter. Provisional.
pub const OUTFLOW_FEE_EXCESS_PERMILLE: u64 = 500;
/// Exit maturity, doubled once when the trigger outflow (§13.3.5 since 0.4.3: what
/// the `OUTFLOW_WINDOW` blocks before the output's block counted to `G`, less the
/// fee excess) exceeds this many permille of the pool at the start of that block.
pub const EXIT_MATURITY: u32 = 1152;
pub const MATURITY_DOUBLE_PERMILLE: u64 = 50;
/// Miner-signalled pause.
pub const HALT_SIGNAL_WINDOW: u32 = 288;
pub const HALT_SIGNAL_NEED: u32 = 231;
pub const PAUSE_BLOCKS: u32 = 1152;
pub const PAUSE_COOLDOWN: u32 = 1152;
/// Bundle mining (§13.3.3, §15.2, since 0.5.0, SPEC-202 to SPEC-204): the provers'
/// pot per bundle, in permille of the bundle's applied fees, and the least part of
/// the block's fee outflow the includer keeps. `HOST_SHARE_MAX_PERMILLE` (500) and
/// `HOST_SCRIPT_MAX` (64) of 0.4.9 are retired.
pub const PROVER_PERMILLE: u64 = 600;
pub const MINER_MIN_PERMILLE: u64 = 200;
/// Since 0.5.1 (SPEC-209): work weights per proof, in units of 0.05 s on the
/// reference card. `WORK_A[k - 1]`: System A's one proof of a node of `k` inputs
/// (sub-bundle or merge). `WORK_BI_*`, `WORK_BT_*`: System B's Internal and Top
/// proof of a sub-bundle (`_S`) or a merge (`_M`), whatever the input count.
/// PROVISIONAL: B measured on one GPU (1.755 / 1.860 / 2.036 / 2.036 s), A
/// 0.85 s a full job scaled linearly in `k`; to be re-derived on one reference
/// card before activation. `WORK_S` / `WORK_M` of 0.5.0 are retired.
pub const WORK_A: [u64; 4] = [4, 9, 13, 17];
pub const WORK_BI_S: u64 = 35;
pub const WORK_BT_S: u64 = 37;
pub const WORK_BI_M: u64 = 41;
pub const WORK_BT_M: u64 = 41;
/// Release constraint (§13.3.1): every weight is at most 63, so `w F_n 2^16 < 2^54`.
pub const WORK_MAX: u64 = 63;
const _: () = assert!(WORK_A[3] <= WORK_MAX && WORK_BI_S <= WORK_MAX && WORK_BT_S <= WORK_MAX && WORK_BI_M <= WORK_MAX && WORK_BT_M <= WORK_MAX);
/// Since 0.5.1 (SPEC-211): the most entries a block's record run may have, the
/// records of one full tree (1,365 record nodes of 4 records).
pub const RECORD_RUN_MAX: usize = 5460;
/// Fractional bits of the fee density in `u_n` (§13.3.3).
pub const PAY_FRAC_BITS: u32 = 16;
/// The payout script lengths a record may carry: none, P2SH, P2PKH, `TX_PQPKH`.
pub const PAYOUT_SCRIPT_LENS: [usize; 4] = [0, 23, 25, 35];
/// Canary bounties: the canary-root bounty output (outside the pool) and the
/// settlement bounty paid last in frozen mode.
pub const CANARY_ROOT_BOUNTY: u64 = RATCHET_C0 / 20;
/// Since 0.3 (SPEC-84, review R-15) a bounty entitlement is a share of the pool
/// with a floor: `max(min, floor(B * permille / 1000))`.
pub const BOUNTY_MIN: u64 = RATCHET_C0 / 20;
pub const BOUNTY_FREEZE_PERMILLE: u64 = 100;
pub const BOUNTY_SYSTEM_PERMILLE: u64 = 50;
pub const BOUNTY_RECURSION_PERMILLE: u64 = 50;
/// Since 0.3.1 (SPEC-105, model I-1): what a canary claim is paid at its own
/// transaction (enough for fees; the rest is paid at a settlement or a
/// confirming release), and the factor by which the measured over-claim is
/// taken off the deferred part.
pub const BOUNTY_AT_CLAIM: u64 = 100_000_000;
pub const BOUNTY_NET_LAMBDA: u64 = 2;
/// Since 0.3.1 (SPEC-106): the canary reserve outside the pool pays the four
/// pausing canaries (systems A and B, recursion A and B). It starts at the sum
/// of the four 0.3 bounty outputs it replaces and accrues this many permille of
/// the applied Yugen fees of every block.
pub const CANARY_RESERVE_INIT: u64 = RATCHET_C0 / 10;
pub const CANARY_RESERVE_PERMILLE: u64 = 20;
const _: () = assert!(CANARY_CLAIM_MIN <= BOUNTY_AT_CLAIM && BOUNTY_NET_LAMBDA > 1);
const _: () = assert!(PROVER_PERMILLE + CANARY_RESERVE_PERMILLE + MINER_MIN_PERMILLE <= 1000);
const _: () = assert!(CANARY_RESERVE_INIT >= 4 * BOUNTY_AT_CLAIM);
/// Frozen mode: claim window, then the late window.
pub const FROZEN_CLAIM_WINDOW: u32 = 8064;
pub const FROZEN_LATE_WINDOW: u32 = 40_320;
const _: () = assert!(OUTFLOW_CAP_PERMILLE < 1000 && OUTFLOW_IMMEDIATE_PERMILLE <= 1000 && OUTFLOW_FEE_PERMILLE <= 1000 && OUTFLOW_FEE_EXCESS_PERMILLE <= 1000);
const _: () = assert!(HALT_SIGNAL_NEED * 10 >= HALT_SIGNAL_WINDOW * 8);

// Bundles, fees and weight (§15, §16). PROVISIONAL where marked in spec §2.
/// Leaves of one sub-bundle, children of one merge, merge levels (since 0.4.9,
/// SPEC-201: the shape 4/4/5, at most 4 * 4^5 = 4,096 transfers), and the most
/// transfers of one bundle tree, a limit of its own, kept at 16,384 and now
/// unreachable (SQ-40 as amended).
pub const BUNDLE_LEAVES_MAX: usize = 4;
pub const BUNDLE_ARITY_MAX: usize = 4;
pub const BUNDLE_DEPTH_MAX: u8 = 5;
pub const BUNDLE_TRANSFERS_MAX: usize = 16_384;
/// Since 0.3.2 (SPEC-109): the most proofs one bundle tree may hold, counted by
/// the proof-count cell of every node digest (a leaf 1, a sub-bundle or merge 1
/// plus its children's). The soundness parameter rows of both proof systems are
/// certified for exactly this many proofs. Since 0.4.9 (SPEC-201) it is
/// unreachable: the full 4/4/5 tree holds 5,461. Kept so that neither system's
/// rows need re-certifying.
pub const MAX_TREE_PROOFS: u32 = 20_000;
pub const BUNDLE_ANCHORS_MAX: usize = 6;
/// The first byte of a bundle's Yugen field (§15.1). Since 0.5.3 it is `0x80` and
/// marks the kind: a Yugen field whose first byte is `0x80` is a bundle, any other a
/// leaf transfer, whose first byte is `fee_class` (at most 3, §7.1).
pub const BUNDLE_VERSION: u8 = 0x80;
/// Proof systems as hashed into a proof hash.
pub const SYSTEM_A: u8 = 0x01;
pub const SYSTEM_B: u8 = 0x02;
/// Block bytes, block weight (block bytes plus proof bytes), the longest proof
/// (1.75 MiB), and the weight kept for one leaf transfer.
pub const BLOCK_BYTES_MAX: u64 = 2_000_000;
pub const BLOCK_WEIGHT_MAX: u64 = 4_000_000;
pub const PROOF_BYTES_MAX: u64 = 1_835_008;
/// Since 0.3.4 (SPEC-132): the longest leaf proof of each system at its
/// certified consensus leaf rows (Appendix A), every mode and admitted shape.
/// PROVISIONAL, restated when the security profile's rows are fixed: system A's
/// row 8 leaf with 64-byte salts (measured), system B's category-1 row with
/// 512-bit salts and salted fold trees (`yugen-proofs` decision-security-profile
/// task W-1, profile-study S1).
///
/// Since 0.4 (SPEC-140), profile Y's leaf rows: system A's row 8 leaf with an
/// 80-byte leaf salt (measured 692,504 at 64 bytes plus the counted 11,648 of
/// the longer salts, `yugen-proofs` profile-study S2), system B's category-1 row
/// with 96-byte leaf salts, salted fold trees and the `2^18` leaf of the 48-byte
/// binding set (the calculator's 679,687, above the measured-plus-deltas
/// 666,112). Each is the larger of the two known figures for its system.
///
/// Since 0.5.2 (SPEC-214), restated at the revision-9 rows (SPEC-168): system A's
/// row 8 leaf at the built counts 234, 166, 169, 186 (rate 1/4, mode 0, 80-byte
/// salt): measured 692,504 plus the calculator's 26,612 from the 0.4 counts and
/// salt (719,116, above the calculator's 711,871); system B's category-1 row at
/// 192 queries, rate 1/8: the largest measured leaf (766,192, T1b) plus the
/// calculator's worst-case margin (every position distinct) at the 2^18 leaf,
/// 51,544.
pub const LEAF_PROOF_MAX_A: u64 = 719_116;
pub const LEAF_PROOF_MAX_B: u64 = 817_736;
/// The 0.3.4 values, kept for the vectors that compare.
pub const LEAF_PROOF_MAX_A_0_3_4: u64 = 692_504;
pub const LEAF_PROOF_MAX_B_0_3_4: u64 = 642_560;
/// Since 0.3.1 (SPEC-104, model W-1): the block bytes kept free of bundles and
/// recursion claims, and the most bytes a leaf transfer transaction may have:
/// two long packages (3,588 bytes) and 13,868 bytes of envelope and
/// transparent parts. PROVISIONAL, restated with the package sizes.
///
/// Since 0.4 (SPEC-140): the transfer with two long ML-KEM-1024 packages and
/// the 48-byte binding set is 4,612 bytes (232 + 8 + 2 x 2,186), so the
/// reserve is 4,612 + 13,868 = 18,480.
pub const LEAF_BYTES_RESERVE: u64 = 18_480;
pub const LEAF_BYTES_RESERVE_0_3_4: u64 = 17_456;
/// Since 0.3.4 (SPEC-132): derived, never set on its own: the two longest leaf
/// proofs and the leaf transaction's own bytes, rounded up to whole thousands.
/// 0.3.3 set 1,150,000 from the plan's E1 size targets, below every real leaf.
pub const LEAF_RESERVE: u64 = (LEAF_PROOF_MAX_A + LEAF_PROOF_MAX_B + LEAF_BYTES_RESERVE).div_ceil(1000) * 1000;
/// The 0.3.3 constant, kept for the vectors that show it refusing real leaves.
pub const LEAF_RESERVE_0_3_3: u64 = 1_150_000;
/// Zatoshi per 1,000 weight bytes (the node lines' minimum relay rate) and the
/// leaf surcharge it gives on the reserved weight.
pub const WEIGHT_RATE: u64 = 100;
pub const LEAF_PROOF_FEE: u64 = WEIGHT_RATE * LEAF_RESERVE / 1000;
const _: () = assert!(LEAF_RESERVE < BLOCK_WEIGHT_MAX);
const _: () = assert!(LEAF_PROOF_MAX_A <= PROOF_BYTES_MAX && LEAF_PROOF_MAX_B <= PROOF_BYTES_MAX);
const _: () = assert!(LEAF_BYTES_RESERVE < LEAF_RESERVE && LEAF_BYTES_RESERVE < BLOCK_BYTES_MAX);
