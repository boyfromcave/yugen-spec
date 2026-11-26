//! Property tests named by step 0.1, and the cases the step 0.9 review added.

use proptest::prelude::*;
use yugen_ref::exit::{ClaimState, ExitError, ExitState, RevealOutcome};
use yugen_ref::falcon::{self, FalconSigner, FalconVerifier, SpecVerifier, YugenFalconVerifier};
use yugen_ref::hash::{Mode, DOMAINS};
use yugen_ref::keys::AddrId;
use yugen_ref::package::{self, Plain};
use yugen_ref::params::*;
use yugen_ref::registry::{self, Registry};
use yugen_ref::statement::check_statement;
use yugen_ref::transfer::{self, Transfer};
use yugen_ref::tree::{self, Tree};
use yugen_ref::vectors::{b32, b48, bytes, scenario, test_wallet};
use yugen_ref::wallet::{is_applied, Output, Spend};
use yugen_ref::{exit, keys, note, request};

fn cfg(cases: u32) -> ProptestConfig {
    ProptestConfig { cases, failure_persistence: None, ..ProptestConfig::default() }
}

#[test]
fn registry_ids_and_labels_are_unique() {
    for (i, a) in DOMAINS.iter().enumerate() {
        for b in &DOMAINS[i + 1..] {
            assert_ne!(a.1, b.1);
            assert_ne!(a.2, b.2);
        }
        assert!(a.3 != Mode::Prf || a.4 >= 32);
    }
}

/// §3.2, §3.3, Appendix A.1 (SPEC-110, SPEC-144): no fixed or keyed entry has the 304- or
/// 368-byte body that would make its framed input as long as system A's unframed leaf
/// public-input hash (0.3: 281 bytes of `pi` and a 27-byte tag; 0.4: 345 and 27), and the
/// tree-node mode is used by `node`, `node-b` and `reg-node` only.
#[test]
fn registry_reserves_the_proof_system_length() {
    const SYSTEM_A_LEAF_TAG: &[u8] = b"YugenProofA-wallet-mode0-v1";
    assert_eq!(281 + SYSTEM_A_LEAF_TAG.len(), 4 + 304);
    assert_eq!(yugen_ref::bundle::LEAF_PI_LEN + SYSTEM_A_LEAF_TAG.len(), 4 + 368);
    assert_eq!(b"YugenProofA-wallet-mode1-v1".len(), SYSTEM_A_LEAF_TAG.len());
    for d in DOMAINS {
        assert!(!(matches!(d.3, Mode::Fixed | Mode::Prf) && (d.4 == 304 || d.4 == 368)), "{}", d.2);
        assert_eq!(d.3 == Mode::Node, d.1 == 0x21 || d.1 == 0x2c || d.1 == 0x74, "{}", d.2);
    }
}

proptest! {
    #![proptest_config(cfg(64))]

    /// A spend of a note created by the code verifies, for every shape, and
    /// the transfer survives an encode/decode round trip.
    #[test]
    fn built_transfers_verify(n in 0u32..10_000, shape in 0u32..10) {
        let mut sc = scenario(n);
        let b = sc.build(shape);
        prop_assert_eq!(check_statement(&b.public, &b.witness), Ok(()));
        let enc = b.transfer.encode();
        let dec = Transfer::decode(&enc).unwrap();
        prop_assert_eq!(&dec, &b.transfer);
        prop_assert_eq!(transfer::transfer_hash(&dec, &b.ctx), b.transfer_hash);
        prop_assert_eq!(falcon::sig_digest(&b.transfer_hash), b.public.sig_digest);
        let fixed = 232 + if b.transfer.value_balance != 0 { 8 } else { 0 };
        let pk: usize = b.transfer.pkg.iter().flatten().map(|p| p.len()).sum();
        prop_assert_eq!(enc.len(), fixed + pk);
    }

    /// Tampering any single field of the public inputs or the witness fails,
    /// in Falcon mode and in recovery mode.
    #[test]
    fn single_field_tampering_fails(n in 0u32..10_000, mode in 0u32..2, field in 0usize..52, byte in 0usize..32, bit in 0u8..8) {
        let mut sc = scenario(n);
        let b = sc.build(if mode == 0 { 1 } else { 6 }); // two real spends
        let (mut p, mut w) = (b.public.clone(), b.witness.clone());
        let m = 1u8 << bit;
        let (i, level, sib) = (field % 2, byte % 20, bit as usize % 3);
        // Fields the statement reads only in one mode.
        let falcon_only = (8..=8).contains(&field) || (36..=39).contains(&field);
        let recovery_only = (40..=51).contains(&field);
        match field {
            0 => p.anchor_root[byte] ^= m,
            1 | 2 => p.nf[i][byte] ^= m,
            3 | 4 => p.cm[i][byte] ^= m,
            5 => p.fee ^= 1u64 << (byte + bit as usize),
            6 => p.vb_in ^= 1u64 << (byte + bit as usize),
            7 => p.vb_out ^= 1u64 << (byte + bit as usize),
            8 => p.sig_digest[byte * 2] ^= m,
            9 => p.auth_mode = if bit % 2 == 0 { p.auth_mode ^ 1 } else { p.auth_mode + 2 },
            10 | 11 => w.spends[i].v ^= 1u128 << (byte * 2 + bit as usize),
            12 | 13 => w.spends[i].nk_d[byte] ^= m,
            14 | 15 => w.spends[i].rho[byte] ^= m,
            16 | 17 => w.spends[i].rcm[byte] ^= m,
            18 | 19 => w.spends[i].pos ^= 1u64 << (byte + bit as usize),
            20 | 21 => w.spends[i].path[level][sib][byte] ^= m,
            22 | 23 => w.spends[i].salt[byte] ^= m,
            24 | 25 => w.spends[i].rkh[byte] ^= m,
            26 | 27 => w.outputs[i].v ^= 1u128 << (byte * 2 + bit as usize),
            28 | 29 => w.outputs[i].auth[byte] ^= m,
            30 | 31 => w.outputs[i].nkc[byte] ^= m,
            32 | 33 => w.outputs[i].rcm[byte] ^= m,
            34 | 35 => w.pk_h[byte * 16 + bit as usize] ^= 1 << (bit % 14),
            36 | 37 => w.sig.nonce[byte] ^= m,
            38 | 39 => w.sig.s2[byte * 16 + bit as usize] ^= 1 << (bit % 11),
            40 | 41 => w.spends[i].rk[byte] ^= m,
            42 | 43 => w.spends[i].reg.path[byte][bit as usize] ^= 1,
            44 | 45 => w.spends[i].reg.pos ^= 1u64 << (byte + 4 * bit as usize),
            46 | 47 => w.spends[i].reg.lo = w.spends[i].reg.hi,
            48 | 49 => w.spends[i].reg.hi = w.spends[i].reg.lo,
            _ => p.reg_root[byte] ^= m,
        }
        let unread = (mode == 0 && recovery_only) || (mode == 1 && falcon_only);
        // `rpos` exists in mode 1 only (§11.2, §11.3 C2, SPEC-64): in mode 0 no value of it is read,
        // in or out of range. (Until 0.3 this test expected a mode-0 `rpos` at or above 2^40 to
        // fail, against the text; it met that case only for some seeds.)
        prop_assert_eq!(check_statement(&p, &w).is_err(), !unread, "field {} mode {}", field, mode);
        // The spend selector: flipping is_dummy on a real spend fails.
        let mut w2 = b.witness.clone();
        w2.spends[i].is_dummy ^= 1 + (bit % 2) * 2;
        prop_assert!(check_statement(&b.public, &w2).is_err());
    }

    /// Tampering any on-chain byte of the transfer, or any context field,
    /// changes the transfer hash, so the signature no longer verifies.
    #[test]
    fn transfer_hash_covers_every_byte(n in 0u32..10_000, shape in 0u32..10, at in any::<prop::sample::Index>(), bit in 0u8..8, c in 0u8..5) {
        let mut sc = scenario(n);
        let b = sc.build(shape);
        let mut enc = b.transfer.encode();
        let i = at.index(enc.len());
        if i != 1 { // byte 1 is the anchor slot: covered through the anchor height below
            enc[i] ^= 1 << bit;
            if let Ok(t) = Transfer::decode(&enc) {
                prop_assert_ne!(transfer::transfer_hash(&t, &b.ctx), b.transfer_hash);
            }
        }
        let mut ctx = b.ctx.clone();
        match c {
            0 => ctx.branch_id ^= 1 << bit,
            1 => ctx.network ^= 1,
            2 => ctx.anchor_height += 16,
            3 => ctx.anchor_root[i % 32] ^= 1 << bit,
            _ => ctx.vout.push(0),
        }
        let covered = c != 4 || b.transfer.value_balance != 0;
        prop_assert_eq!(transfer::transfer_hash(&b.transfer, &ctx) != b.transfer_hash, covered);
        let mut p = b.public.clone();
        p.sig_digest = falcon::sig_digest(&transfer::transfer_hash(&b.transfer, &ctx));
        // P7 is read by the Falcon constraints only; in recovery mode the proof
        // system binds it as a public input (specification section 11.5).
        prop_assert_eq!(check_statement(&p, &b.witness).is_err(), covered && b.public.auth_mode == 0);
    }

    /// Payment-request restore from the seed alone recovers the note, the
    /// note is credited only as an applied output, and it is spendable.
    #[test]
    fn request_restore_from_seed(n in 0u32..10_000, back in 0u32..REQ_LIFETIME_DAYS, c in 0u16..40, v in 1u64..2_000_000_000, j in 1u8..=2) {
        let mut sc = scenario(n);
        let day = sc.day() - back;
        let req = sc.b.request(day, c);
        prop_assert!(req.single_payer && req.payable(sc.anchor_height));
        prop_assert!(!req.payable((day + REQ_LIFETIME_DAYS) * DAY_BLOCKS));
        // SPEC-62: the recipient credits a late payment (live and on restore alike).
        prop_assert!(req.credits((day + REQ_LIFETIME_DAYS) * DAY_BLOCKS) && req.credits(day * DAY_BLOCKS));
        prop_assert!(day < 2 || !req.credits((day - 1) * DAY_BLOCKS - 16));
        prop_assert_eq!(request::issue_day(day * DAY_BLOCKS + 1), day - 1);
        prop_assert_eq!(request::issue_day(day * DAY_BLOCKS + ANCHOR_MIN_DEPTH), day);
        prop_assert!(!req.payable(day * DAY_BLOCKS - 16));
        let total = sc.notes[0].1.v + sc.notes[1].1.v - BASE_FEE;
        let pay = Output::Request { req: req.clone(), v };
        let change = Output::Change { n: 1, v: total - v };
        let outs = if j == 1 { [pay, change] } else { [change, pay] };
        let (spends, bp0) = ([sc.spend(0), sc.spend(1)], sc.params(0, 0, 0));
        let built = sc.a.build(&mut sc.signer, &spends, &outs, &bp0);
        prop_assert_eq!(check_statement(&built.public, &built.witness), Ok(()));
        // The chain holds only the encoded transfer.
        let onchain = Transfer::decode(&built.transfer.encode()).unwrap();
        // Recipient: a wallet rebuilt from the seed bytes alone.
        let (restored, mut signer_b) = test_wallet("wallet-b", n, sc.b.keys.network);
        let (rc, rnote) = restored.recover_request(&onchain, j, day, 40).expect("request payment found");
        prop_assert_eq!(rc, c);
        prop_assert_eq!(&rnote, &built.out_notes[j as usize - 1]);
        prop_assert_eq!(rnote.v, v);
        prop_assert!(restored.recover_request(&onchain, 3 - j, day, 40).is_none());
        prop_assert!(restored.recover_request(&onchain, j, day + 1, 40).is_none());
        // Requests have unlinkable addresses (R-6).
        let other = sc.b.request(day, c + 1);
        prop_assert!(other.auth != req.auth && other.nkc != req.nkc && other.k != req.k);
        // Sender restore: the change note comes back through the outgoing tag.
        let (restored_a, _) = test_wallet("wallet-a", n, sc.a.keys.network);
        let epoch = transfer::otag_epoch(sc.anchor_height);
        let oc = bp0.otag_counter[2 - j as usize];
        let (cn, cnote) = restored_a.recover_change(&onchain, 3 - j, epoch, oc).expect("change found");
        prop_assert_eq!(cn, 1);
        prop_assert_eq!(&cnote, &built.out_notes[2 - j as usize]);
        // Applied-output rule (R-7): credited only with a path to a committed
        // root. If the transfer was skipped, its outputs were never appended.
        let mut t2 = sc.tree.clone();
        t2.append(&onchain.cm[0]);
        t2.append(&onchain.cm[1]);
        let pos = sc.tree.len() + j as u64 - 1;
        prop_assert!(is_applied(&rnote, pos, &t2.path(pos), &t2.root()));
        let mut skipped = sc.tree.clone();
        skipped.append(&b48("other-cm", n));
        skipped.append(&b48("other-cm", n + 1));
        prop_assert!(!is_applied(&rnote, pos, &skipped.path(pos), &skipped.root()));
        // The recipient spends the recovered note.
        let spend = Spend::Note { d: AddrId::req(day, c), note: rnote, pos, path: Box::new(t2.path(pos)) };
        let mut bp = sc.params(0, 0, 0);
        bp.anchor_root = t2.root();
        bp.anchor_height += 16;
        if v >= BASE_FEE {
            let b2 = restored.build(&mut signer_b, &[spend, Spend::Dummy { c: 0 }],
                &[Output::Change { n: 0, v: v - BASE_FEE }, Output::Change { n: 0, v: 0 }], &bp);
            prop_assert_eq!(check_statement(&b2.public, &b2.witness), Ok(()));
        }
    }

    /// The package decrypts to what was sealed; it is deterministic; any
    /// change to the package or its associated data fails.
    #[test]
    fn package_round_trip(n in 0u32..10_000, v in any::<u64>(), memo in any::<bool>(), j in 1u8..=2, at in any::<prop::sample::Index>(), bit in 0u8..8) {
        let (rsk, d, z, cm) = (b32("pp-rsk", n), b32("pp-d", n), b32("pp-z", n), b48("pp-cm", n));
        let (dk, ek) = keys::kem_keypair(&d, &z);
        prop_assert!(package::ek_check(&ek));
        let plain = Plain { v, rho: b48("pp-rho", n), rseed: b32("pp-rseed", n), memo: if memo { bytes("pp-memo", n, MEMO_LEN) } else { vec![] } };
        let pkg = package::seal(&rsk, &ek, &cm, j, BRANCH_ID, NET_MAIN, &plain).unwrap();
        prop_assert_eq!(pkg.len(), if memo { PKG_LONG_LEN } else { PKG_SHORT_LEN });
        prop_assert_eq!(&package::seal(&rsk, &ek, &cm, j, BRANCH_ID, NET_MAIN, &plain).unwrap(), &pkg);
        prop_assert_eq!(package::open(&dk, &cm, j, BRANCH_ID, NET_MAIN, &pkg), Some(plain.clone()));
        // An arbiter re-creates the package from the disclosed coins.
        let ad = package::associated_data(&cm, j, BRANCH_ID, NET_MAIN);
        let coins = package::kem_coins(&rsk, &ad, &plain.encode());
        prop_assert_eq!(&package::seal_with_coins(&ek, &coins, &ad, &plain.encode()).unwrap(), &pkg);
        // Failures.
        let mut bad = pkg.clone();
        bad[at.index(pkg.len())] ^= 1 << bit;
        prop_assert_eq!(package::open(&dk, &cm, j, BRANCH_ID, NET_MAIN, &bad), None);
        prop_assert_eq!(package::open(&dk, &cm, 3 - j, BRANCH_ID, NET_MAIN, &pkg), None);
        prop_assert_eq!(package::open(&dk, &cm, j, BRANCH_ID ^ 1, NET_MAIN, &pkg), None);
        prop_assert_eq!(package::open(&dk, &cm, j, BRANCH_ID, NET_TEST, &pkg), None);
        prop_assert_eq!(package::open(&dk, &b48("pp-other", n), j, BRANCH_ID, NET_MAIN, &pkg), None);
        let (dk2, _) = keys::kem_keypair(&z, &d);
        prop_assert_eq!(package::open(&dk2, &cm, j, BRANCH_ID, NET_MAIN, &pkg), None);
        // A changed memo never reuses the coins.
        let mut p2 = plain.clone();
        p2.v ^= 1;
        prop_assert_ne!(package::kem_coins(&rsk, &ad, &p2.encode()), coins);
    }

    /// A static-address payment with the package on chain is received and its
    /// memo returned.
    #[test]
    fn static_payment_received(n in 0u32..10_000, with_memo in any::<bool>()) {
        let mut sc = scenario(n);
        let b = sc.build(if with_memo { 2 } else { 1 });
        let onchain = Transfer::decode(&b.transfer.encode()).unwrap();
        let (note_b, memo) = sc.b.recover_static(&onchain, 1, 0, BRANCH_ID).expect("package opens");
        prop_assert_eq!(&note_b, &b.out_notes[0]);
        prop_assert_eq!(memo.len(), if with_memo { MEMO_LEN } else { 0 });
        prop_assert!(sc.a.recover_static(&onchain, 1, 0, BRANCH_ID).is_none());
        prop_assert!(sc.b.recover_static(&onchain, 1, 1, BRANCH_ID).is_none());
    }

    /// Hash-only exit: the honest commit and reveal are accepted; a front-run
    /// built from the revealed keys is rejected or superseded.
    #[test]
    fn exit_commit_reveal(n in 0u32..10_000, which in 0usize..2, gap in 1u32..50, attacker_first in any::<bool>()) {
        let sc = scenario(n);
        let (d, note, pos) = sc.notes[which].clone();
        let root = sc.tree.root();
        let ah = sc.anchor_height;
        let root_at = move |h: u32| (h == ah).then_some(root);
        let honest_payout = bytes("payout-honest", n, 25);
        let thief_payout = bytes("payout-thief", n, 25);
        let r = sc.a.exit_reveal(d, &note, pos, &sc.tree.path(pos), ah, &honest_payout);
        prop_assert_eq!(exit::Reveal::decode(&r.encode()), Some(r.clone()));
        prop_assert_eq!(r.cm(), note.cm());
        let nf = r.nf();
        let hc = ah + 10;
        let mut st = ExitState::default();

        // No commit, then a commit that is too recent.
        prop_assert_eq!(st.clone().reveal(&r, hc + 500, &root_at), Err(ExitError::NoCommit));
        let (xc, tag) = exit::commit_decode(&exit::commit_encode(&r.xc(), &r.tag())).unwrap();
        st.commit(xc, tag, (hc, 3));
        prop_assert!(st.registry.contains(&tag));
        prop_assert_eq!(st.clone().reveal(&r, hc + EXIT_REVEAL_MIN - 1, &root_at), Err(ExitError::CommitTooRecent));
        // SPEC-39 (E-3): the former minimum of 16 is inside the reorganisation depth and is refused.
        prop_assert_eq!(st.clone().reveal(&r, hc + 16, &root_at), Err(ExitError::CommitTooRecent));
        prop_assert_eq!(st.clone().reveal(&r, hc + REORG_DEPTH_MAX, &root_at), Err(ExitError::CommitTooRecent));
        prop_assert_eq!(st.clone().reveal(&r, hc + EXIT_REVEAL_MAX + 1, &root_at), Err(ExitError::NoCommit)); // pruned
        // SPEC-58: one minimum of 112 in both eras; the former mode-0 value of 100 is refused.
        prop_assert_eq!(st.clone().reveal(&r, hc + 100, &root_at), Err(ExitError::CommitTooRecent));
        prop_assert_eq!(st.clone().reveal(&r, hc + 111, &root_at), Err(ExitError::CommitTooRecent));

        // The thief learns everything in the honest reveal and commits later.
        let mut thief = r.clone();
        thief.payout_script = thief_payout.clone();
        prop_assert_eq!(thief.nf(), nf);
        prop_assert_eq!(st.clone().reveal(&thief, hc + 500, &root_at), Err(ExitError::NoCommit));
        let h_thief_commit = hc + gap;
        st.commit(thief.xc(), thief.tag(), (h_thief_commit, 0));

        let h1 = h_thief_commit + EXIT_REVEAL_MIN;
        if attacker_first {
            // Miners include the thief's reveal first. Its payout is held while
            // the earlier (honest) commitment is pending; the honest reveal voids it.
            prop_assert_eq!(st.reveal(&thief, h1, &root_at), Ok(RevealOutcome::Opened));
            prop_assert!(st.release(h1).is_empty());
            prop_assert!(st.release(h1 + 5000).is_empty());
            prop_assert_eq!(st.reveal(&r, h1 + 5001, &root_at), Ok(RevealOutcome::Superseded));
        } else {
            prop_assert_eq!(st.reveal(&r, h1, &root_at), Ok(RevealOutcome::Opened));
            prop_assert_eq!(st.reveal(&thief, h1 + 1, &root_at), Err(ExitError::PayoutMismatch));
        }
        prop_assert_eq!(st.release(h1 + 5001), vec![nf]);
        let claim = &st.claims[&nf];
        prop_assert_eq!(claim.state, ClaimState::Released);
        prop_assert_eq!(&claim.payout_script, &honest_payout);
        prop_assert_eq!(claim.v, note.v);
        prop_assert!(st.nullifiers.contains(&nf));
        prop_assert!(st.registry.contains(&tag));

        // Tampered reveals.
        let mut fresh = ExitState::default();
        fresh.commit(r.xc(), r.tag(), (hc, 0));
        let h = hc + EXIT_REVEAL_MIN;
        let mut x = r.clone(); x.v += 1;
        prop_assert_eq!(fresh.reveal(&x, h, &root_at), Err(ExitError::NoCommit));
        let mut x = r.clone(); x.rk[0] ^= 1;
        prop_assert_eq!(fresh.reveal(&x, h, &root_at), Err(ExitError::NoCommit));
        let mut x = r.clone(); x.sigd[0] ^= 1;
        prop_assert_eq!(fresh.reveal(&x, h, &root_at), Err(ExitError::NoCommit));
        let mut x = r.clone(); x.path[7][1][0] ^= 1;
        prop_assert_eq!(fresh.reveal(&x, h, &root_at), Err(ExitError::NotInTree));
        let mut x = r.clone(); x.pos ^= 1;
        prop_assert_eq!(fresh.reveal(&x, h, &root_at), Err(ExitError::NotInTree));
        let mut x = r.clone(); x.anchor_height += 16;
        prop_assert_eq!(fresh.reveal(&x, h, &root_at), Err(ExitError::BadAnchor));
        let mut x = r.clone(); x.anchor_height += 1;
        prop_assert_eq!(fresh.reveal(&x, h, &root_at), Err(ExitError::BadAnchor));
        let mut spent = fresh.clone(); spent.nullifiers.insert(nf);
        prop_assert_eq!(spent.reveal(&r, h, &root_at), Err(ExitError::Spent));
        // SPEC-55 (X-1): a copy of xc with another tag, mined first, is inert:
        // it cannot be revealed and does not stop the honest commit.
        let mut wrong_tag = ExitState::default();
        wrong_tag.commit(r.xc(), b32("junk-tag", n), (hc - 1, 0));
        prop_assert_eq!(wrong_tag.clone().reveal(&r, h, &root_at), Err(ExitError::NoCommit));
        wrong_tag.commit(r.xc(), r.tag(), (hc, 0));
        prop_assert_eq!(wrong_tag.commits.len(), 2);
        prop_assert_eq!(wrong_tag.reveal(&r, h, &root_at), Ok(RevealOutcome::Opened));
        // SPEC-56 (X-2): an earlier pending commit with another tag does not hold the claim.
        prop_assert_eq!(wrong_tag.release(h), vec![nf]);
        // Refresh (SPEC-57, X-3): once, only in the last EXIT_REFRESH_LEAD blocks; the position is kept.
        let mut rf = fresh.clone();
        prop_assert_eq!(rf.refresh(&r.xc(), hc + 1), Err(ExitError::RefreshRefused));
        prop_assert_eq!(rf.refresh(&r.xc(), hc + EXIT_REVEAL_MAX - EXIT_REFRESH_LEAD - 1), Err(ExitError::RefreshRefused));
        prop_assert_eq!(rf.refresh(&r.xc(), hc + EXIT_REVEAL_MAX + 1), Err(ExitError::RefreshRefused));
        prop_assert_eq!(rf.refresh(&r.xc(), hc + EXIT_REVEAL_MAX), Ok(()));
        prop_assert_eq!(rf.refresh(&r.xc(), hc + EXIT_REVEAL_MAX + 5), Err(ExitError::RefreshRefused));
        prop_assert_eq!(rf.commits[&(r.xc(), r.tag())].pos, (hc, 0));
        prop_assert_eq!(rf.reveal(&r, hc + 2 * EXIT_REVEAL_MAX, &|_| Some(root)), Ok(RevealOutcome::Opened));
        // SPEC-63: an expired commitment leaves the pending set, its tag stays;
        // the holder commits again and exits.
        let mut ex = fresh.clone();
        let he = hc + EXIT_REVEAL_MAX + 1;
        ex.prune(he);
        prop_assert!(ex.registry.contains(&r.tag()) && ex.commits.is_empty());
        prop_assert_eq!(ex.clone().reveal(&r, he + EXIT_REVEAL_MIN, &|_| Some(root)), Err(ExitError::NoCommit));
        ex.commit(r.xc(), r.tag(), (he, 0));
        prop_assert_eq!(ex.reveal(&r, he + EXIT_REVEAL_MIN, &|_| Some(root)), Ok(RevealOutcome::Opened));
        prop_assert_eq!(ex.release(he + EXIT_REVEAL_MIN), vec![nf]);
        prop_assert_eq!(fresh.reveal(&r, h, &root_at), Ok(RevealOutcome::Opened));
        prop_assert_eq!(fresh.release(h), vec![nf]);
        prop_assert_eq!(fresh.reveal(&r, h + 1, &root_at), Err(ExitError::NoCommit));
    }

    /// R-3: after an address's first exit, a former payer who knows another
    /// note's opening can neither exit it to a different payout nor spend it
    /// through the recovery-key branch.
    #[test]
    fn exit_registry_stops_former_payers(n in 0u32..10_000) {
        let mut sc = scenario(n);
        // Two notes at one address of wallet A: N1 known to Alice only, N2 paid by Carol.
        let d = AddrId::stat(9);
        let mk = |sc: &yugen_ref::vectors::Scenario, tag: u32| note::Note {
            asset: ASSET_YEC, v: 1_000_000 + tag as u64, auth: sc.a.auth(d), nkc: sc.a.address_keys(d).nkc_d,
            rho: b48("r3-rho", n * 2 + tag), rcm: b32("r3-rcm", n * 2 + tag),
        };
        let (n1, n2) = (mk(&sc, 0), mk(&sc, 1));
        let (p1, p2) = (sc.tree.append(&n1.cm()), sc.tree.append(&n2.cm()));
        let root = sc.tree.root();
        let ah = sc.anchor_height;
        let root_at = move |h: u32| (h == ah).then_some(root);
        let alice_payout = bytes("payout-alice", n, 25);
        let carol_payout = bytes("payout-carol", n, 23);
        let mut st = ExitState::default();
        let r1 = sc.a.exit_reveal(d, &n1, p1, &sc.tree.path(p1), ah, &alice_payout);
        st.commit(r1.xc(), r1.tag(), (ah + 1, 0));
        // The registry root of every anchor that is still valid at the reveal
        // already holds the address's tag (commit before the anchor window).
        let reg_at_anchor = st.registry.clone();
        prop_assert_eq!(st.reveal(&r1, ah + 1 + EXIT_REVEAL_MIN, &root_at), Ok(RevealOutcome::Opened));
        // Carol now knows nk_d, rk_d and sig_d from the reveal, and N2's opening.
        let mut r2 = r1.clone();
        r2.v = n2.v; r2.rho = n2.rho; r2.rcm = n2.rcm; r2.pos = p2; r2.path = sc.tree.path(p2);
        r2.payout_script = carol_payout.clone();
        prop_assert_eq!(r2.cm(), n2.cm());
        st.commit(r2.xc(), r2.tag(), (ah + 30, 0));
        prop_assert_eq!(st.reveal(&r2, ah + 30 + EXIT_REVEAL_MIN, &root_at), Err(ExitError::PayoutMismatch));
        // Paying Alice's registered payout is allowed (it only helps Alice).
        let mut r2a = r2.clone();
        r2a.payout_script = alice_payout.clone();
        st.commit(r2a.xc(), r2a.tag(), (ah + 31, 0));
        prop_assert_eq!(st.reveal(&r2a, ah + 31 + EXIT_REVEAL_MIN, &root_at), Ok(RevealOutcome::Opened));
        // Recovery-key branch: the address is in the registry, so no witness exists.
        let mut bp = sc.params(0, 0, 1);
        bp.registry = reg_at_anchor;
        bp.anchor_root = root;
        let spends = [Spend::Note { d, note: n2.clone(), pos: p2, path: Box::new(sc.tree.path(p2)) }, Spend::Dummy { c: 0 }];
        let outs = [Output::Change { n: 0, v: n2.v - BASE_FEE }, Output::Change { n: 1, v: 0 }];
        let b = sc.a.build(&mut sc.signer, &spends, &outs, &bp);
        prop_assert_eq!(check_statement(&b.public, &b.witness).unwrap_err().code(), "C11.1");
        // Against a registry without the tag the same spend verifies.
        bp.registry = Registry::default();
        let b = sc.a.build(&mut sc.signer, &spends, &outs, &bp);
        prop_assert_eq!(check_statement(&b.public, &b.witness), Ok(()));
    }

    /// Registry non-membership: witnesses verify for absent tags only.
    #[test]
    fn registry_non_membership(size in 0u32..40, seed in 0u32..1000, q in 0u32..40) {
        let mut r = Registry::default();
        let tags: Vec<_> = (0..size).map(|i| b32("rg", seed * 100 + i)).collect();
        for t in &tags { r.insert(*t); }
        let root = r.root();
        let absent = b32("rg-absent", seed * 100 + q);
        let nm = r.non_member(&absent).unwrap();
        prop_assert!(nm.verify(&absent, &root));
        for t in &tags {
            prop_assert!(r.non_member(t).is_none());
            prop_assert!(!nm.verify(t, &root));
        }
        let mut r2 = r.clone();
        r2.insert(absent);
        prop_assert!(!nm.verify(&absent, &r2.root()));
        prop_assert_eq!(Registry::default().root(), {
            let e = registry::reg_empty_roots();
            let mut cur = registry::reg_leaf(&registry::REG_MIN, &registry::REG_MAX);
            for l in 1..=REG_DEPTH { cur = registry::reg_node(l as u8, &cur, &e[l - 1]); }
            cur
        });
    }

    /// The specification's Falcon verifier and yugen-falcon's agree, on valid
    /// signatures and on corrupted ones.
    #[test]
    fn falcon_verifiers_agree(n in 0u32..10_000, at in any::<prop::sample::Index>(), bit in 0u8..8, what in 0u8..4) {
        let (w, mut signer) = test_wallet("fv", n % 4, NET_MAIN);
        let m = falcon::sig_digest(&b48("fv-th", n));
        let sig = signer.sign_digest(&m);
        prop_assert!(SpecVerifier.verify(&w.pk, &m, &sig));
        prop_assert!(YugenFalconVerifier.verify(&w.pk, &m, &sig));
        let dec = falcon::sig_decode(&sig).unwrap();
        prop_assert_eq!(falcon::sig_encode(&dec).unwrap(), sig.clone());
        let (mut pk, mut m2, mut s2) = (w.pk.clone(), m, sig.clone());
        match what {
            0 => pk[at.index(897)] ^= 1 << bit,
            1 => m2[at.index(64)] ^= 1 << bit,
            2 => s2[at.index(666)] ^= 1 << bit,
            _ => s2[41 + at.index(40)] ^= 1 << bit,
        }
        let a = SpecVerifier.verify(&pk, &m2, &s2);
        prop_assert_eq!(a, YugenFalconVerifier.verify(&pk, &m2, &s2));
        prop_assert!(!a);
    }

    /// Tree paths verify for every position, and only for the right leaf.
    #[test]
    fn tree_paths(size in 1u32..70, seed in 0u32..1000) {
        let mut t = Tree::new();
        let cms: Vec<_> = (0..size).map(|i| b48("tp", seed * 100 + i)).collect();
        for c in &cms { t.append(c); }
        let root = t.root();
        for pos in [0u64, (size as u64) / 2, size as u64 - 1] {
            let p = t.path(pos);
            prop_assert_eq!(tree::root_from_path(&tree::leaf_hash(&cms[pos as usize]), pos, &p), root);
            prop_assert_ne!(tree::root_from_path(&cms[pos as usize], pos, &p), root);
            prop_assert_ne!(tree::root_from_path(&tree::leaf_hash(&cms[pos as usize]), pos ^ 1, &p), root);
        }
        prop_assert_ne!(root, tree::canary_root());
    }
}

/// SPEC-40: "earlier" between commit positions is height first, then index in the block.
#[test]
fn commit_positions_order_by_height_then_index() {
    let a: exit::CommitPos = (100, 7);
    assert!(a < (100, 8) && a < (101, 0) && (99, u32::MAX) < a);
}

#[test]
fn empty_tree_and_canary() {
    let e = tree::empty_roots();
    assert_eq!(Tree::new().root(), e[TREE_DEPTH]);
    assert_ne!(e[TREE_DEPTH], tree::canary_root());
    let (nk_d, n) = tree::canary_note();
    assert_eq!(n.nkc, yugen_ref::hash::h48(yugen_ref::hash::Dom::Nkc, &[&nk_d]));
    assert_eq!(n.v, CANARY_VALUE);
    let _ = note::nullifier(&nk_d, &n.rho, &n.cm());
}

#[test]
fn canary_root_claim_needs_a_forged_membership() {
    // R-2: a claim is a withdrawal of at least CANARY_CLAIM_MIN against the
    // canary root. Dummies carry no value, so two dummies cannot balance it;
    // a real spend needs a path to the canary root.
    let mut sc = scenario(3);
    let mut b = sc.build(3); // two dummies, a deposit
    b.public.anchor_root = tree::canary_root();
    b.transfer.canary = true;
    assert!(!transfer::canary_claim_valid(&b.transfer)); // a deposit is not a claim
    b.public.vb_in = 0;
    b.public.vb_out = CANARY_CLAIM_MIN;
    assert_eq!(check_statement(&b.public, &b.witness).unwrap_err().code(), "C7");
    for s in b.witness.spends.iter_mut() {
        s.v = (CANARY_CLAIM_MIN / 2 + BASE_FEE) as u128; // dummies with value
    }
    assert_eq!(check_statement(&b.public, &b.witness).unwrap_err().code(), "C3.1");
    let mut sc = scenario(4);
    let mut b = sc.build(4); // a real note and a dummy, a withdrawal
    assert!(b.public.vb_in == 0 && b.public.vb_out >= CANARY_CLAIM_MIN);
    assert!(!transfer::canary_claim_valid(&b.transfer));
    b.transfer.canary = true;
    assert!(transfer::canary_claim_valid(&b.transfer));
    assert_eq!(Transfer::decode(&b.transfer.encode()).unwrap(), b.transfer);
    // The flag is covered by the transfer hash, so the wallet's signature
    // on the unflagged transfer does not carry over.
    assert_ne!(transfer::transfer_hash(&b.transfer, &b.ctx), b.transfer_hash);
    b.public.anchor_root = tree::canary_root();
    assert_eq!(check_statement(&b.public, &b.witness).unwrap_err().code(), "C5.1");
}

#[test]
fn dummy_nullifiers_are_seed_derived_and_disjoint_from_real_ones() {
    let mut sc = scenario(11);
    let b = sc.build(0);
    let dx = note::dummy_preimage(&sc.a.keys.rsk, &sc.a.keys.nk, sc.anchor_height, 0);
    assert_eq!(b.public.nf[1], note::nullifier_dummy(&dx));
    assert_ne!(note::dummy_preimage(&sc.a.keys.rsk, &sc.a.keys.nk, sc.anchor_height, 1), dx);
    assert_ne!(note::dummy_preimage(&sc.a.keys.rsk, &sc.a.keys.nk, sc.anchor_height + 16, 0), dx);
    // The same 32 bytes hashed in the real domain give another value.
    assert_ne!(note::nullifier(&dx, &[0; 48], &[0; 48]), b.public.nf[1]);
}

#[test]
fn anchors() {
    // Since 0.4 (SPEC-135) no anchor below the activation height is valid.
    for h in 1u32..ACTIVATION_HEIGHT + 400 {
        let valid: Vec<u32> = (0..h).filter(|&a| transfer::anchor_valid(a, h)).collect();
        let grid_points = if h <= ACTIVATION_HEIGHT { 0 } else { ((h - 1 - ACTIVATION_HEIGHT) as usize / 16 + 1).min(6) };
        assert_eq!(valid.len(), grid_points, "h = {h}");
        assert!(valid.iter().all(|&a| a >= ACTIVATION_HEIGHT));
        for a in valid {
            assert_eq!(transfer::resolve_anchor(transfer::anchor_slot(a), h), Some(a));
            assert!(transfer::anchor_valid(a, transfer::expiry_height(a)));
            assert!(!transfer::anchor_valid(a, transfer::expiry_height(a) + 1));
        }
        let w = transfer::wallet_anchor(h);
        assert!(transfer::anchor_valid(w, h + 1) || w < ACTIVATION_HEIGHT);
    }
}

#[test]
fn addresses_and_requests_round_trip_and_refuse_unknown_flags() {
    use yugen_ref::address;
    let (w, _) = test_wallet("ar", 1, NET_TEST);
    let a = w.full_address(7, ADDR_FLAG_ONCHAIN, vec![b"h1.example".to_vec()]);
    let tok = w.address_keys(AddrId::stat(7)).del_token;
    let dh = address::del_hash(&tok);
    let s = a.short_string();
    assert_eq!(address::parse_short(&s), Some((NET_TEST, ADDR_FLAG_ONCHAIN, a.short())));
    assert!(s.starts_with("yugtest1"));
    // A different flag byte gives a different string prefix and a different hash.
    let b = w.full_address(7, 0, vec![b"h1.example".to_vec()]);
    assert_ne!(a.short(), b.short());
    assert_ne!(&s[..12], &b.short_string()[..12]);
    assert!(address::parse_short(&address::short_string(NET_TEST, 0x02, &a.short())).is_none());
    // Record: opens only under its own short address; a substituted record fails.
    let (loc, blob) = address::record_seal(&a, &dh);
    assert_eq!(loc, address::locator(&a.short()));
    assert_eq!(address::record_open(NET_TEST, ADDR_FLAG_ONCHAIN, &a.short(), &blob), Some(a.clone()));
    let (_, blob_b) = address::record_seal(&b, &dh);
    // R-27: first writer wins; a later blob needs to be identical or carry the token.
    assert!(address::host_accepts(None, &blob, None));
    assert!(address::host_accepts(Some(&blob), &blob, None));
    assert!(!address::host_accepts(Some(&blob), &blob_b, None));
    assert!(!address::host_accepts(Some(&blob), &blob_b, Some(&[7u8; 32])));
    assert!(address::host_accepts(Some(&blob), &blob_b, Some(&tok)));
    // A record re-posted under another deletion hash does not open.
    let mut forged = blob.clone();
    forged[0] ^= 1;
    assert_eq!(address::record_open(NET_TEST, ADDR_FLAG_ONCHAIN, &a.short(), &forged), None);
    assert_eq!(address::record_open(NET_TEST, ADDR_FLAG_ONCHAIN, &a.short(), &blob_b), None);
    assert_eq!(address::FullAddress::from_bytes(&a.to_bytes()), Some(a.clone()));
    let r = w.request(2, 9);
    let mut multi = r.clone();
    multi.single_payer = false;
    assert_eq!(r.to_bytes()[0], 0x80);
    assert_eq!(multi.to_bytes()[0], 0x00);
    assert_eq!(yugen_ref::request::PaymentRequest::parse(&multi.to_string()), Some(multi));
    let mut yed = r.clone();
    yed.asset = ASSET_YED;
    assert!(!yed.payable(2 * DAY_BLOCKS) && r.payable(2 * DAY_BLOCKS));
    let nf0 = [7u8; 32];
    assert_ne!(transfer::itag(&r.k, ASSET_YEC, &nf0, 1), transfer::itag(&r.k, ASSET_YED, &nf0, 1));
    // SPEC-176 (L-1): two payments to one request carry unrelated tags.
    assert_ne!(transfer::itag(&r.k, ASSET_YEC, &nf0, 1), transfer::itag(&r.k, ASSET_YEC, &[8u8; 32], 1));
    assert_ne!(transfer::itag(&r.k, ASSET_YEC, &nf0, 1), transfer::itag(&r.k, ASSET_YEC, &nf0, 2));
    assert_eq!(yugen_ref::request::PaymentRequest::parse(&r.to_string()), Some(r.clone()));
    assert_eq!(r.to_bytes().len(), 122);
    let mut t = r.to_string();
    t.pop();
    t.push('q');
    assert!(yugen_ref::request::PaymentRequest::parse(&t).is_none() || t == r.to_string());
}

/// §13.3.6 (S-7): the ratchet is monotone, exact at period boundaries, never above
/// its ceiling, rises at most ceil(cap/P) + 1 per block, and stops at a freeze.
#[test]
fn ratchet_properties() {
    use yugen_ref::safety::ratchet_cap;
    for (c0, p, cmax, frozen) in [(100u64, 16u32, 1600u64, None), (7, 16, 10_000, None), (7, 16, 10_000, Some(37u32)),
        (RATCHET_C0, RATCHET_P, RATCHET_CMAX, None)] {
        let step = if p > 1000 { 997 } else { 1 };
        let mut prev: Option<u64> = None;
        let mut h = 0u32;
        while h < 7 * p {
            let c = ratchet_cap(h, 0, c0, p, cmax, frozen);
            assert!(c <= cmax);
            if h % p == 0 && frozen.map_or(true, |f| h <= f) && (c0 << (h / p)) <= cmax {
                assert_eq!(c, c0 << (h / p), "boundary h={h}");
            }
            if let Some(q) = prev {
                assert!(c >= q);
                if step == 1 {
                    assert!(c - q <= q.div_ceil(p as u64) + 1, "rise at h={h}");
                    if let Some(f) = frozen { if h > f { assert_eq!(c, q) } }
                }
            }
            prev = Some(c);
            h += step;
        }
    }
}

proptest! {
    #![proptest_config(cfg(256))]
    /// §13.3.9 (E-6): a settlement never pays a claim above its face value, never
    /// pays more than the balance, pays every claim in full when the balance
    /// covers them all, and never pays a younger bucket before an older one is full.
    #[test]
    fn frozen_settlement(bal in 0u64..1000, cut in 0u32..10, raw in prop::collection::vec((0u64..300, 0u32..15, any::<bool>()), 0..8), bc in 0u64..100) {
        use yugen_ref::safety::{settle_frozen, FrozenClaim};
        let claims: Vec<FrozenClaim> = raw.iter().map(|&(v, c, l)| FrozenClaim { value: v, created: c, late: l }).collect();
        use yugen_ref::{params::BOUNTY_NET_LAMBDA, safety::bounty_shares};
        let (paid, rest, over) = settle_frozen(bal, cut, &claims);
        let b: u64 = bounty_shares(&[bc], over, BOUNTY_NET_LAMBDA, rest as u128).iter().sum();
        let total: u64 = claims.iter().map(|c| c.value).sum();
        prop_assert!(paid.iter().sum::<u64>() + rest <= bal && b <= rest);
        prop_assert_eq!(over, (total as u128).saturating_sub(bal as u128));
        for (p, c) in paid.iter().zip(&claims) { prop_assert!(*p <= c.value); }
        if total <= bal { prop_assert_eq!(paid.iter().sum::<u64>(), total); prop_assert_eq!(b, bc.min(bal - total)); }
        for (i, a) in claims.iter().enumerate() {
            for (j, z) in claims.iter().enumerate() {
                let older = (a.late, a.created.min(cut)) < (z.late, z.created.min(cut));
                if older && paid[j] > 0 { prop_assert_eq!(paid[i], a.value, "younger paid before older full"); }
            }
        }
    }
}

/// SPEC-52: the money range at decoding is inclusive at both ends and signed.
#[test]
fn value_balance_money_range() {
    use yugen_ref::transfer::{DecodeError, Transfer};
    let mut sc = scenario(3);
    let b = sc.build(4);
    for (vb, ok) in [(MAX_MONEY as i64, true), (-(MAX_MONEY as i64), true), (MAX_MONEY as i64 + 1, false), (i64::MIN, false), (i64::MAX, false)] {
        let mut t = b.transfer.clone();
        t.value_balance = vb;
        let r = Transfer::decode(&t.encode());
        if ok { assert_eq!(r.unwrap().value_balance, vb) } else { assert_eq!(r, Err(DecodeError::ValueBalanceRange)) }
    }
}

/// SPEC-134, §3.1: a tree-node call is a framed SHAKE256 call whose body puts
/// the level first and every child on a 16-byte boundary of its Keccak block;
/// the 0.3 SHA3-256 call is retired.
#[test]
fn tree_node_calls_are_framed_and_aligned() {
    use yugen_ref::hash::{self, Dom};
    let c = [b48("sep", 0), b48("sep", 1), b48("sep", 2), b48("sep", 3)];
    let body = hash::node_body(7, &[&c[0], &c[1], &c[2], &c[3]]);
    assert_eq!(body.len(), 228);
    let mut input = vec![0x59u8, 0x67, 0x00, 0x21];
    input.extend_from_slice(&body);
    assert_eq!(input.len(), 232);
    // c0 at 16, c1 at 64, zeros to the end of the first 136-byte block, c2 and c3
    // at offsets 0 and 48 of the second.
    assert_eq!(input[4], 7);
    assert!(input[5..16].iter().all(|&b| b == 0) && input[112..136].iter().all(|&b| b == 0));
    for (k, at) in [(0usize, 16usize), (1, 64), (2, 136), (3, 184)] {
        assert_eq!(&input[at..at + 48], &c[k][..]);
        assert_eq!(at % 136 % 16, 0, "child {k} on a 16-byte boundary of its block");
    }
    let mut out = [0u8; 48];
    hash::shake256(&[&input], &mut out);
    assert_eq!(tree::node_hash(7, &c), out);
    // Registry and T1b nodes: one block, children at 16 and 64.
    let rb = hash::node_body(9, &[&c[0], &c[1]]);
    assert_eq!(rb.len(), 108);
    let mut rin = vec![0x59u8, 0x67, 0x00, 0x74];
    rin.extend_from_slice(&rb);
    assert_eq!(&rin[16..64], &c[0][..]);
    assert_eq!(&rin[64..112], &c[1][..]);
    hash::shake256(&[&rin], &mut out);
    assert_eq!(registry::reg_node(9, &c[0], &c[1]), out);
    rin[3] = 0x2c;
    hash::shake256(&[&rin], &mut out);
    assert_eq!(tree::node_hash_b(9, &c[0], &c[1]), out);
    // The retired 0.3 call gives another value on the same first 32 bytes of each child.
    let c32 = c.map(|x| <[u8; 32]>::try_from(&x[..32]).unwrap());
    assert_ne!(&tree::node_hash(7, &c)[..32], &tree::node_hash_0_3(7, &c32)[..]);
    let _ = Dom::Node;
}

/// §3.2, §3.3 (SPEC-133, SPEC-134): every identifier has one output length, 48
/// exactly for the binding set; no fixed or keyed body has a reserved length;
/// and the unframed SHAKE256 inputs of §3.3 have pairwise distinct lengths.
#[test]
fn registry_lengths_and_length_separation() {
    let binding = ["nkc", "cm", "rho", "leaf", "node", "node-b", "yugen-empty", "yugen-canary", "canary-rho", "canary-a", "canary-b", "canary-r",
        "transfer", "reg-leaf", "reg-node", "reg-empty"];
    for (_, _, label, mode, len, out) in DOMAINS.iter() {
        let want = if binding.contains(label) { 48 } else if *label == "dpf-prg" { 66 } else { 32 };
        assert_eq!(*out, want, "{label}");
        if matches!(mode, Mode::Fixed | Mode::Prf) {
            assert!(!yugen_ref::hash::RESERVED_BODY_LENGTHS.contains(len), "{label} has a reserved body length");
        }
    }
    // Unframed SHAKE256 inputs (§3.3): Falcon hash-to-point, system A's leaf
    // public-input hash (0.4 layout), ML-KEM-1024's J and PRF_eta, and the spBCS
    // stream points of A (16-byte tag as built) and B (1-byte tag), with 80-byte
    // proof salts. Distinct lengths, so none equals another.
    // Since 0.4's S3 (SPEC-151) also: Falcon's labelled calls (key seed 48, digest 80,
    // signing streams 16 + 1,281 + 64 and 16 + 2,305 + 64), fn-dsa's internal
    // generators (32-byte key-generation seed, 56-byte sampler seed), the
    // self-test hashes (Falcon-512 key 897 and signature 666, Falcon-1024 1,793
    // and 1,280) and system A's salt generator (64-byte seed, tag, two counters: 88).
    let lens = [("htp", 104usize), ("A leaf pi", 372), ("J", 32 + KEM_CT_LEN), ("PRF_eta", 33), ("stream A", 16 + 32 + 80), ("stream B", 1 + 32 + 80),
        ("falcon key seed", 48), ("falcon digest", 80), ("falcon-512 signing stream", 16 + 1281 + 64), ("falcon-1024 signing stream", 16 + 2305 + 64),
        ("fn-dsa keygen", 32), ("fn-dsa sampler", 56), ("self-test pk 512", 897), ("self-test sig 512", 666), ("self-test pk 1024", 1793),
        ("self-test sig 1024", 1280), ("A salt generator", 64 + 8 + 8 + 8)];
    for (i, a) in lens.iter().enumerate() {
        for b in &lens[i + 1..] {
            assert_ne!(a.1, b.1, "{} and {}", a.0, b.0);
        }
    }
    // An 8-byte tag would make A's stream point 8 + 32 + 64 = 104 bytes under
    // 0.3's 64-byte salt: Falcon's hash-to-point length (finding O-65).
    assert_eq!(8 + 32 + 64, 104);
}

// ---------------------------------------------------------------- 0.4 rules

/// SPEC-135 (F-1): the transfer hash, hence P7, covers the hash of the anchor
/// block for every transfer without a canary flag, and 32 zero bytes for a
/// canary claim, whose statement stays precomputable; two transfers equal but
/// for the block hash have different `m`.
#[test]
fn fresh_statements_cover_the_anchor_block_hash() {
    let mut sc = scenario(4);
    let b = sc.build(1);
    let mut ctx = b.ctx.clone();
    ctx.anchor_block_hash[0] ^= 1;
    let th2 = transfer::transfer_hash(&b.transfer, &ctx);
    assert_ne!(th2, b.transfer_hash);
    assert_ne!(falcon::sig_digest(&th2), b.public.sig_digest);
    // A canary claim ignores the block hash.
    let mut t = b.transfer.clone();
    t.canary = true;
    let (c1, c2) = (transfer::transfer_hash(&t, &b.ctx), transfer::transfer_hash(&t, &ctx));
    assert_eq!(c1, c2);
    let mut zero = b.ctx.clone();
    zero.anchor_block_hash = [0; 32];
    assert_eq!(c1, transfer::transfer_hash(&t, &zero));
    for flag in [transfer::FLAG_CANARY_A, transfer::FLAG_CANARY_B] {
        let mut t = b.transfer.clone();
        t.aux_flags |= flag;
        assert_eq!(transfer::transfer_hash(&t, &b.ctx), transfer::transfer_hash(&t, &zero));
    }
}

/// SPEC-135: no anchor below the activation height, so the constant root E_20
/// is never an anchor root; the first grid point at or above activation is.
#[test]
fn anchors_below_activation_are_refused() {
    let first = ACTIVATION_HEIGHT.div_ceil(ANCHOR_GRID) * ANCHOR_GRID;
    for h in first + 1..first + ANCHOR_WINDOW + 1 {
        assert!(transfer::anchor_valid(first, h));
        assert!(!transfer::anchor_valid(first - ANCHOR_GRID, h));
    }
    assert_eq!(transfer::resolve_anchor(transfer::anchor_slot(first - ANCHOR_GRID), first + 1), None);
}

/// SPEC-133: a 48-byte identifier refuses a body of its 0.3 length, and a
/// 32-byte read of its output is not the call.
#[test]
fn binding_set_lengths_are_enforced() {
    use yugen_ref::hash::{self, Dom};
    // Bodies of the 0.3 lengths are not calls (no unwinding: wasm32-wasip1 aborts on panic).
    for (dom, old_len) in [(Dom::Cm, 140usize), (Dom::Xfer, 344), (Dom::Rid, 64), (Dom::LeafPi, 281), (Dom::Leaf, 32), (Dom::RegTag, 64), (Dom::Opad, 64), (Dom::Nf, 96)] {
        assert!(!hash::is_call(dom, old_len, dom.out_len()), "{dom:?} accepts its 0.3 body length {old_len}");
        assert!(hash::is_call(dom, dom.info().3, dom.out_len()));
    }
    // A 48-byte identifier read at 32 bytes is not a call.
    for dom in [Dom::Cm, Dom::Nkc, Dom::Rho, Dom::Leaf, Dom::Node, Dom::NodeB, Dom::Xfer, Dom::RegLeaf, Dom::RegNode] {
        assert_eq!(dom.out_len(), 48);
        assert!(!hash::is_call(dom, dom.info().3, 32), "{dom:?} read at 32");
    }
}

/// SPEC-136 (finding R-2): a commitment is credited once, at its earliest
/// applied position.
#[test]
fn credit_once() {
    use yugen_ref::wallet::Credited;
    let mut c = Credited::default();
    let (a, b) = (b48("co", 0), b48("co", 1));
    assert!(c.offer(&a, 10));
    assert!(c.offer(&a, 10), "a re-scan of the same position");
    assert!(!c.offer(&a, 11), "a second applied output with the same commitment");
    assert!(c.offer(&b, 11));
    assert!(c.offer(&a, 3), "an earlier position takes the credit");
    assert_eq!(c.position(&a), Some(3));
    assert!(!c.offer(&a, 10));
}

/// SPEC-138: a seed of fewer than 256 bits is never generated, and imported
/// only under the category-1 label.
#[test]
fn seed_entropy_rule() {
    use yugen_ref::keys::{seed_verdict, SeedSource, SeedVerdict};
    assert_eq!(seed_verdict(SeedSource::Random, 32, true, false), SeedVerdict::Full);
    assert_eq!(seed_verdict(SeedSource::Mnemonic(24), 64, true, false), SeedVerdict::Full);
    assert_eq!(seed_verdict(SeedSource::Mnemonic(12), 64, true, true), SeedVerdict::Refused);
    assert_eq!(seed_verdict(SeedSource::Mnemonic(12), 64, false, false), SeedVerdict::Refused);
    assert_eq!(seed_verdict(SeedSource::Mnemonic(12), 64, false, true), SeedVerdict::LabelledCategory1);
    assert_eq!(seed_verdict(SeedSource::Mnemonic(18), 64, false, true), SeedVerdict::LabelledCategory1);
    assert_eq!(seed_verdict(SeedSource::Declared(255), 32, false, false), SeedVerdict::Refused);
    assert_eq!(SeedSource::Mnemonic(12).entropy_bits(64), 128);
    assert_eq!(SeedSource::Mnemonic(24).entropy_bits(64), 256);
    assert_eq!(seed_verdict(SeedSource::Random, 31, true, false), SeedVerdict::Refused);
}

/// SPEC-139: scheme 0x02 is specified and refused everywhere until enabled:
/// the transfer flag, the address flag, the request version bit, a mixed bundle.
#[test]
fn scheme_2_is_refused_until_enabled() {
    assert!(!SCHEME_FALCON1024_ENABLED);
    let mut sc = scenario(2);
    let b = sc.build(1);
    let mut e = b.transfer.encode();
    e[3] |= 0x02;
    assert_eq!(Transfer::decode(&e), Err(transfer::DecodeError::Flags));
    let (w, _) = test_wallet("s2", 1, NET_TEST);
    let a = w.full_address(7, ADDR_FLAG_ONCHAIN, vec![]);
    assert!(yugen_ref::address::parse_short(&yugen_ref::address::short_string(NET_TEST, ADDR_FLAG_ONCHAIN | ADDR_FLAG_SCHEME2, &a.short())).is_none());
    let r = w.request(2, 9);
    let mut bytes_r = r.to_bytes();
    bytes_r[0] |= REQ_SCHEME2;
    assert!(yugen_ref::request::PaymentRequest::from_bytes(&bytes_r).is_none());
    // The key hash of scheme 0x02 is its own call: 1,826-byte body, another id.
    let pk = falcon::public_key_1024(&b32("s2-seed", 0));
    assert_eq!(pk.len(), FALCON1024_PK_LEN);
    assert_eq!(pk[0], 0x0a);
    assert_ne!(yugen_ref::keys::sigd_1024(&pk, &[1; 32])[..], yugen_ref::keys::sigd(&w.pk, &[1; 32])[..]);
}

/// SPEC-134: T1 and T1b over the same leaves are both full trees; their paths
/// verify for every probed position and only under their own shape.
#[test]
fn tree_hash_t1b_paths() {
    let mut t = Tree::new();
    let mut tb = tree::TreeB::new();
    let cms: Vec<_> = (0..37).map(|i| b48("tb", i)).collect();
    for c in &cms {
        t.append(c);
        tb.append(c);
    }
    assert_eq!(tree::TreeB::from_leaves(t.leaves()).root(), tb.root());
    assert_ne!(t.root(), tb.root());
    assert_eq!(tree::TreeB::new().root(), tree::empty_roots_b()[TREE_DEPTH_T1B]);
    for pos in [0u64, 17, 36] {
        let p = tb.path(pos);
        assert_eq!(tree::root_from_path_b(&tree::leaf_hash(&cms[pos as usize]), pos, &p), tb.root());
        assert_ne!(tree::root_from_path_b(&tree::leaf_hash(&cms[pos as usize]), pos ^ 1, &p), tb.root());
    }
}

/// S1 (SPEC-150): with one consensus mode per scheme, a mode byte is accepted
/// for exactly one scheme, and only the one `auth_mode[scheme] + 2(scheme − 1)`.
#[test]
fn scheme_mode_bytes_are_never_replayed_across_schemes() {
    let mut sc = scenario(1);
    let b = sc.build(1);
    for m1 in [0u8, 1] {
        for m2 in [None, Some(0u8), Some(1)] {
            for byte in 0u8..5 {
                let mut p = b.public.clone();
                p.auth_mode = byte;
                let ok1 = yugen_ref::statement::precheck_scheme(&p, [Some(m1), m2], 1).is_ok();
                let ok2 = yugen_ref::statement::precheck_scheme(&p, [Some(m1), m2], 2).is_ok();
                assert_eq!(ok1, byte == m1);
                assert_eq!(ok2, m2.map_or(false, |m| byte == m + 2));
                assert!(!(ok1 && ok2));
            }
        }
    }
}

/// S3 (SPEC-151): the hybrid transport key refuses an all-zero X25519 secret and
/// a ciphertext of the wrong length, and depends on every input.
#[test]
fn transport_key_binds_every_input() {
    let ss = [7u8; 32];
    let ct = vec![9u8; KEM_CT_LEN];
    let k = yugen_ref::package::transport_key(&ss, &ss, &ct, &ss, &ss).unwrap();
    assert!(yugen_ref::package::transport_key(&ss, &[0u8; 32], &ct, &ss, &ss).is_none());
    assert!(yugen_ref::package::transport_key(&ss, &ss, &ct[1..], &ss, &ss).is_none());
    let mut ct2 = ct.clone();
    ct2[1567] ^= 1;
    assert_ne!(yugen_ref::package::transport_key(&ss, &ss, &ct2, &ss, &ss).unwrap(), k);
    let mut ss2 = ss;
    ss2[31] ^= 1;
    for alt in [
        yugen_ref::package::transport_key(&ss2, &ss, &ct, &ss, &ss),
        yugen_ref::package::transport_key(&ss, &ss2, &ct, &ss, &ss),
        yugen_ref::package::transport_key(&ss, &ss, &ct, &ss2, &ss),
        yugen_ref::package::transport_key(&ss, &ss, &ct, &ss, &ss2),
    ] {
        assert_ne!(alt.unwrap(), k);
    }
}

/// §7.6, §17.8 (SPEC-176, SPEC-177; findings L-1, L-2): payments to one request carry
/// pairwise distinct tags that the holder still recognises, and every sync sends a
/// fixed number of queries whatever the wallet needs.
#[test]
fn l1_per_payment_tags_and_l2_fixed_sync_counts() {
    use yugen_ref::hostidx::{sync_queries, Query};
    let k = [3u8; 32];
    let mut seen = std::collections::HashSet::new();
    for i in 0..64u8 {
        let nf = [i; 32];
        for j in 1..=2u8 {
            assert!(seen.insert(yugen_ref::transfer::itag(&k, 0, &nf, j)));
        }
    }
    for need in 0..20u64 {
        let pending: Vec<u64> = (0..need).collect();
        let (q, carry) = sync_queries(&pending, 8);
        assert_eq!(q.len(), 8);
        assert_eq!(q.iter().filter(|x| matches!(x, Query::Real(_))).count() + carry.len(), need as usize);
        assert_eq!(q.iter().filter(|x| **x == Query::Cover).count(), 8usize.saturating_sub(need as usize));
    }
}

/// §7.6, §17.1, §17.8 (SPEC-184 to SPEC-187; the slim-slice referee's M-1, M-2, m-2):
/// two payments to one request give unrelated `(itag, n_j)`; the holder finds every
/// payment from the slim layer alone; a fixed slot-query count serves requests in
/// turn, so a flood through one request delays no other; a fetched slot is checked.
#[test]
fn slim_slice_scan_fair_slot_queries_and_fetched_checks() {
    use yugen_ref::hostidx::*;
    use yugen_ref::params::{SLOT_FLOOD_BOUND, SYNC_SLOT_QUERIES};
    let (k, asset) = ([5u8; 32], 0u32);
    let mut slots = Vec::new();
    let mut want = Vec::new();
    for i in 0..40u8 {
        let nf = [i; 32];
        let j = 1 + i % 2;
        let tag = if i % 7 == 3 { want.push(i as u64); yugen_ref::transfer::itag(&k, asset, &nf, j) } else { [i, 1, 2, 3, 4, 5] };
        slots.push(itag_slot(&tag, 1, i as u64, j, &nf, &[0; 8]));
    }
    let a = (yugen_ref::transfer::itag(&k, 0, &[1; 32], 1), yugen_ref::transfer::nonce(&[1; 32], 1));
    let b = (yugen_ref::transfer::itag(&k, 0, &[2; 32], 1), yugen_ref::transfer::nonce(&[2; 32], 1));
    assert!(a.0 != b.0 && a.1 != b.1);
    let slim = slim_slice(&slots);
    assert_eq!(slim.len(), 14 * slots.len());
    let found = slim_scan(&slim, &k, asset);
    assert_eq!(found, want);
    for &o in &found {
        let e = &slim[o as usize * SLIM_ENTRY..][..SLIM_ENTRY];
        assert!(check_fetched(&slots[o as usize], e, o));
        assert!(!check_fetched(&slots[(o as usize + 1) % slots.len()], e, o));
        assert!(!check_fetched(&slots[o as usize], e, o + 1));
    }
    // A flood of 50 matches through request 1, one genuine match each for 2 and 3.
    let mut pending: Vec<(u32, u64)> = (0..50u64).map(|i| (1, i)).collect();
    pending.extend([(2, 900), (3, 901)]);
    let (q, carry, flagged) = slot_queries(&pending, SYNC_SLOT_QUERIES);
    assert_eq!(q.len(), SYNC_SLOT_QUERIES);
    assert!(q.contains(&Query::Real(900)) && q.contains(&Query::Real(901)));
    assert_eq!(flagged, vec![1]);
    assert_eq!(carry.len(), 52 - SYNC_SLOT_QUERIES);
    assert!(SLOT_FLOOD_BOUND >= SYNC_SLOT_QUERIES);
    assert_eq!(slot_window(40), 32..=40);
    assert_eq!(window_index(&[3, 4, 5], 2, 1), 8);
}

/// §17.8 (SPEC-188 to SPEC-191; yugen-models findings P-1, P-3, P-5 at 0.4.4): a
/// session's queries depend only on the needs pending at its start; bucket lists
/// are a fixed count; the backlog wait is `ceil((B + 1) / count)`.
#[test]
fn sync_session_order_fixed_bucket_lists_and_backlog_wait() {
    use yugen_ref::hostidx::*;
    use yugen_ref::params::{SYNC_ADDR_SLOTS, SYNC_PATH_QUERIES};
    for found in [vec![], vec![1u64], (0..30).collect()] {
        let (q, next) = sync_session(&[100], &found, SYNC_PATH_QUERIES);
        assert_eq!(q, sync_session(&[100], &[], SYNC_PATH_QUERIES).0);
        assert_eq!(next.len(), found.len());
    }
    assert_eq!(SESSION_ORDER.last(), Some(&"downloads"));
    for n in 0..10u32 {
        let own: Vec<u32> = (0..n).collect();
        let (k, rot) = bucket_list_keys(&own, SYNC_ADDR_SLOTS);
        assert_eq!(k.len(), SYNC_ADDR_SLOTS);
        assert_eq!(rot.len() + k.iter().filter(|x| **x != ListKey::Cover).count(), n as usize);
    }
    assert_eq!((backlog_wait(0, 8), backlog_wait(7, 8), backlog_wait(8, 8)), (1, 1, 2));
}

/// §17.1, §17.8 (SPEC-192 to SPEC-195; yugen-models findings S-1 to S-3 at 0.4.5):
/// every answer, real or cover, is checked and any failure gives one reaction;
/// dropped matches are recovered by a full restore; a flood leaves the other
/// requests `SYNC_SLOT_QUERIES - 1` slots a sync; the warning is `expiry < wait`.
#[test]
fn answer_checks_full_restore_flood_wait_and_warning() {
    use yugen_ref::hostidx::*;
    use yugen_ref::params::SYNC_SLOT_QUERIES;
    let kinds = [AnswerKind::Slot, AnswerKind::Path, AnswerKind::Address];
    let mut reactions = Vec::new();
    for (n, &k) in kinds.iter().enumerate() {
        for real in [true, false] {
            let a: Vec<(AnswerKind, bool, bool)> = kinds.iter().flat_map(|&x| [(x, true, true), (x, false, true)]).map(|(x, r, _)| (x, r, !(x == k && r == real))).collect();
            reactions.push(session_reaction(&a));
            let _ = n;
        }
    }
    assert!(reactions.iter().all(|r| *r == Reaction::FaultReportAndSwitch));
    assert_eq!(session_reaction(&[(AnswerKind::Slot, false, true), (AnswerKind::Path, true, true)]), Reaction::None);
    // A cover slot answer is checked against the slim entry at its index.
    let slots: Vec<Vec<u8>> = (0..6u8).map(|i| itag_slot(&[i; 6], 1, i as u64, 1, &[i; 32], &[0; 8])).collect();
    let slim = slim_slice(&slots);
    let mut bad = slots[3].clone();
    bad[20] ^= 1;
    assert!(check_fetched(&slots[3], &slim[3 * SLIM_ENTRY..4 * SLIM_ENTRY], 3));
    assert!(!check_fetched(&bad, &slim[3 * SLIM_ENTRY..4 * SLIM_ENTRY], 3));
    assert_eq!(dropped_recovery(&[], 0, 9), None);
    assert_eq!(dropped_recovery(&[7, 8], 2, 9), Some(2..=9));
    for r in 0..12u64 {
        let mut pending: Vec<(u32, u64)> = (0..100u64).map(|i| (1u32, i)).chain((0..r).map(|n| (2 + n as u32, 1_000 + n))).collect();
        let mut syncs = 0;
        while pending.iter().any(|x| x.0 != 1) {
            let (q, carry, _) = slot_queries(&pending, SYNC_SLOT_QUERIES);
            let others = pending.iter().filter(|x| x.0 != 1).count();
            let served = q.iter().filter(|x| matches!(x, Query::Real(i) if *i >= 1_000)).count();
            assert_eq!(served, others.min(SYNC_SLOT_QUERIES - 1));
            pending = carry;
            syncs += 1;
        }
        assert_eq!(syncs, flood_other_wait(r, SYNC_SLOT_QUERIES as u64));
    }
    assert!(!backlog_warn(2, 2) && backlog_warn(1, 2) && !backlog_warn(3, 2));
}

/// §17.5, §17.8 (SPEC-196, SPEC-197; yugen-models findings S-5, S-6 at 0.4.6):
/// every address answer, real or cover, is checked against the pair's root, so
/// a corrupted real and a corrupted cover answer give the one reaction; a
/// committed record that does not open closes the need with no reaction; a
/// flooded request first in the turn takes one slot a round. `0xbf` is reserved.
#[test]
fn address_answers_under_a_root_and_flood_rounds() {
    use yugen_ref::hostidx::*;
    use yugen_ref::params::{ADDR_ENTRY, ADDR_TREE_DEPTH, SYNC_SLOT_QUERIES};
    assert!(yugen_ref::hash::RESERVED_IDS.iter().all(|r| DOMAINS.iter().all(|d| d.1 != *r)));
    let recs: Vec<([u8; 32], Vec<u8>)> = (0..5u8).map(|k| ([k + 1; 32], vec![k; 1700 + k as usize])).collect();
    let leaves: Vec<[u8; 32]> = recs.iter().map(|(l, r)| addr_leaf(l, r)).collect();
    let (top, paths) = addr_tree(&leaves);
    let locs = addr_locs(&[0; 32], &recs.iter().map(|x| x.0).collect::<Vec<_>>());
    let root = addr_root(64, 5, &top, &locs);
    for i in 0..5 {
        let e = addr_entry(&recs[i].0, &recs[i].1, &paths[i]);
        assert_eq!(e.len(), ADDR_ENTRY);
        let ok = check_addr_answer(&e, i as u32, 64, 5, &locs, &root);
        assert!(ok.is_some());
        assert!(check_addr_answer(&e, (i as u32 + 1) % 5, 64, 5, &locs, &root).is_none());
        assert!(check_addr_answer(&e, i as u32, 64, 5, &addr_locs(&[1; 32], &[]), &root).is_none());
        for at in [0usize, 33, 40, 34 + 1800, ADDR_ENTRY - 32 * ADDR_TREE_DEPTH - 1, ADDR_ENTRY - 1] {
            let mut b = e.clone();
            b[at] ^= 1;
            let p = check_addr_answer(&b, i as u32, 64, 5, &locs, &root);
            assert!(p.is_none(), "flip at {at}");
            for real in [true, false] {
                let want = real.then_some(recs[i].0);
                assert_eq!(addr_outcome(p.as_ref(), want.as_ref(), |_| true), AddrOutcome::Fault);
            }
        }
        assert_eq!(addr_outcome(ok.as_ref(), Some(&recs[i].0), |_| false), AddrOutcome::RecordInvalid);
        assert_eq!(addr_outcome(ok.as_ref(), Some(&recs[i].0), |_| true), AddrOutcome::Resolved);
        assert_eq!(addr_outcome(ok.as_ref(), None, |_| false), AddrOutcome::Discarded);
        assert_eq!(addr_outcome(ok.as_ref(), Some(&[9; 32]), |_| true), AddrOutcome::Fault);
    }
    assert_eq!(session_reaction(&[(AnswerKind::Address, true, false)]), session_reaction(&[(AnswerKind::Address, false, false)]));
    for r in 1..6usize {
        for m in 1..6usize {
            let (f, o) = flood_rounds(r, m, SYNC_SLOT_QUERIES);
            assert_eq!(f + o, SYNC_SLOT_QUERIES);
            if m >= SYNC_SLOT_QUERIES.div_ceil(r + 1) {
                assert_eq!(f, SYNC_SLOT_QUERIES.div_ceil(r + 1));
            }
        }
    }
}

/// §17.5, §17.8 (SPEC-199, SPEC-200; yugen-models findings S-7, S-8 at 0.4.7):
/// a catch-up over several boundaries rebuilds the per-boundary chain from the
/// counts both hosts give; counts that differ, fall or miscount are a fault;
/// cover address indices lie in `[0, n_h)`, and none are sent at `n_h = 0`.
#[test]
fn address_catch_up_and_cover_range() {
    use yugen_ref::hostidx::*;
    use yugen_ref::params::SYNC_ADDR_QUERIES;
    let l: Vec<[u8; 32]> = (0..12u8).map(|k| [k + 1; 32]).collect();
    // the hosts' chain: boundaries at counts 2, 5, 5, 9, 12
    let bounds = [2u32, 5, 5, 9, 12];
    let mut host = vec![addr_locs(&[0; 32], &l[..2])];
    for w in bounds.windows(2) {
        host.push(addr_locs(host.last().unwrap(), &l[w[0] as usize..w[1] as usize]));
    }
    for from in 0..bounds.len() - 1 {
        let c = &bounds[from + 1..];
        let got = addr_catch_up(&host[from], bounds[from], c, c, &l[bounds[from] as usize..]).unwrap();
        assert_eq!(got, host[from + 1..].to_vec());
        if c.len() > 1 && c[0] != bounds[from] {
            assert_ne!(addr_locs(&host[from], &l[bounds[from] as usize..]), *got.last().unwrap());
        }
        let mut d = c.to_vec();
        d[0] += 1;
        assert!(addr_catch_up(&host[from], bounds[from], c, &d, &l[bounds[from] as usize..]).is_none());
    }
    assert!(addr_catch_up(&host[0], 2, &[6, 5, 12], &[6, 5, 12], &l[2..]).is_none());
    assert!(addr_catch_up(&host[0], 2, &[5, 11], &[5, 11], &l[2..]).is_none());
    assert!(addr_catch_up(&host[0], 2, &[5, 13], &[5, 13], &l[2..]).is_none());
    let draws = [u64::MAX, 1u64 << 40, 7];
    assert!(addr_query_indices(0, &[], &draws).is_empty());
    for n in [1u32, 2, 3, 1000, 1 << 24] {
        let q = addr_query_indices(n, &[], &draws);
        assert_eq!(q.len(), SYNC_ADDR_QUERIES);
        assert!(q.iter().all(|&i| i < n as u64));
        assert_eq!(q[0], u64::MAX % n as u64);
    }
    assert_eq!(addr_query_indices(9, &[4, 4, 2, 1], &draws), vec![4, 2]);
}
