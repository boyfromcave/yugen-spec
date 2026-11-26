//! Wallet-side construction and recovery (spec §5 to §10 as a sender and a
//! recipient use them). This is the single witness generator of the
//! reference: `build` returns the transfer, its public inputs and witness.

use crate::address::FullAddress;
use crate::falcon::{self, FalconSigner, Sig};
use crate::hash::{B32, B48};
use crate::keys::{self, AccountKeys, AddrId, AddressKeys};
use crate::note::{self, Note};
use crate::package::{self, Plain};
use crate::params::*;
use crate::registry::{exit_tag, NonMember, Registry};
use crate::request::{request_key, PaymentRequest};
use crate::statement::{OutputWitness, Public, SpendWitness, Witness};
use crate::transfer::{self, Transfer, TxContext, OREC_NOT_OWN};
use crate::tree::{self, Path};

pub struct Wallet {
    pub keys: AccountKeys,
    /// Falcon-512 public key, 897 bytes.
    pub pk: Vec<u8>,
}

#[derive(Clone, Debug)]
pub enum Spend {
    /// A note of address `d` at `pos` with its path to the anchor root.
    Note { d: AddrId, note: Note, pos: u64, path: Box<Path> },
    /// A dummy spend with counter `c` (§5.6).
    Dummy { c: u32 },
}

#[derive(Clone, Debug)]
pub enum Output {
    /// Pays a payment request.
    Request { req: PaymentRequest, v: u64 },
    /// Pays a static address, with the note package on chain.
    Static { addr: FullAddress, v: u64, memo: Vec<u8> },
    /// Change to own internal address `n`. No package; rebuilt from the seed.
    Change { n: u32, v: u64 },
}

#[derive(Clone, Debug)]
pub struct BuildParams {
    pub branch_id: u32,
    pub fee_class: u8,
    pub anchor_height: u32,
    pub anchor_root: B48,
    /// Since 0.4 (SPEC-135): the hash of block `anchor_height`.
    pub anchor_block_hash: B32,
    pub value_balance: i64,
    pub vout: Vec<u8>,
    /// Outgoing-tag counters for outputs 1 and 2 within the anchor's epoch.
    pub otag_counter: [u32; 2],
    pub auth_mode: u8,
    /// Exit registry at the anchor height (used in `auth_mode` 1).
    pub registry: Registry,
}

pub struct Built {
    pub transfer: Transfer,
    pub ctx: TxContext,
    pub transfer_hash: B48,
    pub public: Public,
    pub witness: Witness,
    pub out_notes: [Note; 2],
}

impl Wallet {
    pub fn new(keys: AccountKeys, pk: Vec<u8>) -> Self {
        assert_eq!(pk.len(), FALCON_PK_LEN);
        Wallet { keys, pk }
    }
    pub fn address_keys(&self, d: AddrId) -> AddressKeys {
        keys::derive_address(&self.keys, d)
    }
    pub fn auth(&self, d: AddrId) -> B32 {
        let a = self.address_keys(d);
        keys::auth(&a.rkh_d, &keys::sigd(&self.pk, &a.salt_d))
    }
    /// Payment request `(day, c)`: its own address, single payer by default.
    pub fn request(&self, day: u32, c: u16) -> PaymentRequest {
        let d = AddrId::req(day, c);
        PaymentRequest {
            single_payer: true,
            network: self.keys.network,
            asset: ASSET_YEC,
            day,
            auth: self.auth(d),
            nkc: self.address_keys(d).nkc_d,
            k: request_key(&self.keys.ivk_req, day, c),
        }
    }
    /// The full address of static address `n`.
    pub fn full_address(&self, n: u32, flags: u8, hosts: Vec<Vec<u8>>) -> FullAddress {
        let d = AddrId::stat(n);
        let a = self.address_keys(d);
        let (_, ek) = keys::kem_keypair(&a.kem_d, &a.kem_z);
        FullAddress { network: self.keys.network, flags, ek, auth: self.auth(d), nkc: a.nkc_d, hosts }
    }

    /// Builds a transfer. In `auth_mode` 0 the signer signs the digest of the
    /// transfer hash; in mode 1 the recovery keys and registry
    /// non-membership witnesses are placed in the witness and the signer is
    /// not used.
    pub fn build(&self, signer: &mut dyn FalconSigner, spends: &[Spend; 2], outputs: &[Output; 2], bp: &BuildParams) -> Built {
        let network = self.keys.network;
        let zero_path = [[[0u8; 48]; 3]; TREE_DEPTH];
        let mut nf = [[0u8; 32]; 2];
        let mut sw = Vec::new();
        for (i, s) in spends.iter().enumerate() {
            match s {
                Spend::Dummy { c } => {
                    let dx = note::dummy_preimage(&self.keys.rsk, &self.keys.nk, bp.anchor_height, *c);
                    nf[i] = note::nullifier_dummy(&dx);
                    sw.push(SpendWitness {
                        is_dummy: 1,
                        dx,
                        v: 0,
                        nk_d: [0; 32],
                        rho: [0; 48],
                        rcm: [0; 32],
                        pos: 0,
                        path: zero_path,
                        path_b: None,
                        salt: [0; 32],
                        rkh: [0; 32],
                        rk: [0; 32],
                        reg: NonMember::zero(),
                    });
                }
                Spend::Note { d, note: n, pos, path } => {
                    let a = self.address_keys(*d);
                    nf[i] = note::nullifier(&a.nk_d, &n.rho, &n.cm());
                    let recovery = bp.auth_mode == 1;
                    sw.push(SpendWitness {
                        is_dummy: 0,
                        dx: [0; 32],
                        v: n.v as u128,
                        nk_d: a.nk_d,
                        rho: n.rho,
                        rcm: n.rcm,
                        pos: *pos,
                        path: **path,
                        path_b: None,
                        salt: a.salt_d,
                        rkh: a.rkh_d,
                        rk: if recovery { a.rk_d } else { [0u8; 32] },
                        reg: if recovery {
                            bp.registry.non_member(&exit_tag(&a.nkc_d, &a.rk_d)).unwrap_or_else(NonMember::zero)
                        } else {
                            NonMember::zero()
                        },
                    });
                }
            }
        }
        let epoch = transfer::otag_epoch(bp.anchor_height);
        let mut cm = [[0u8; 48]; 2];
        let mut otag = [[0u8; 8]; 2];
        let mut orec = [[0u8; 12]; 2];
        let mut itag = [[0u8; 6]; 2];
        let mut iamt = [[0u8; 8]; 2];
        let mut pkg: [Option<Vec<u8>>; 2] = [None, None];
        let mut ow = Vec::new();
        let mut notes = Vec::new();
        for (idx, o) in outputs.iter().enumerate() {
            let j = idx as u8 + 1;
            let rho = note::rho_out(&nf[0], j);
            let (fi, fa) = transfer::incoming_fill(&self.keys.rsk, &nf[0], j);
            itag[idx] = fi;
            iamt[idx] = fa;
            let (n, info) = match o {
                Output::Request { req, v } => {
                    assert!(req.payable(bp.anchor_height) && req.network == network, "request refused (§9.2)");
                    let (n, t, a) = req.pay(&nf[0], j, *v);
                    itag[idx] = t;
                    iamt[idx] = a;
                    (n, OREC_NOT_OWN)
                }
                Output::Static { addr, v, memo } => {
                    let rid = note::rid(&addr.auth, &addr.nkc);
                    let rseed = note::rseed(&self.keys.rsk, &nf[0], j, *v, &rid, &note::memo_hash(memo));
                    let n = Note { asset: ASSET_YEC, v: *v, auth: addr.auth, nkc: addr.nkc, rho, rcm: note::rcm_static(&rseed) };
                    let plain = Plain { v: *v, rho, rseed, memo: memo.clone() };
                    let sealed = package::seal(&self.keys.rsk, &addr.ek, &n.cm(), j, bp.branch_id, network, &plain).expect("valid encapsulation key");
                    let bucket = crate::address::pkg_bucket(&addr.ek, bp.anchor_height / MAILBOX_EPOCH_BLOCKS);
                    pkg[idx] = Some([&bucket.to_le_bytes()[..], &sealed].concat());
                    (n, OREC_NOT_OWN)
                }
                Output::Change { n: idx_n, v } => {
                    let d = AddrId::internal(*idx_n);
                    let (auth, nkc) = (self.auth(d), self.address_keys(d).nkc_d);
                    let rseed = note::rseed(&self.keys.rsk, &nf[0], j, *v, &note::rid(&auth, &nkc), &note::memo_hash(&[]));
                    (Note { asset: ASSET_YEC, v: *v, auth, nkc, rho, rcm: note::rcm_static(&rseed) }, *idx_n)
                }
            };
            cm[idx] = n.cm();
            otag[idx] = transfer::otag(&self.keys.ovk_view, epoch, bp.otag_counter[idx]);
            orec[idx] = transfer::orec_xor(&self.keys.ovk_view, &cm[idx], &transfer::orec_plain(n.v, info));
            ow.push(OutputWitness { v: n.v as u128, auth: n.auth, nkc: n.nkc, rcm: n.rcm });
            notes.push(n);
        }
        let t = Transfer {
            fee_class: bp.fee_class,
            anchor_slot: transfer::anchor_slot(bp.anchor_height),
            nf,
            cm,
            otag,
            orec,
            itag,
            iamt,
            value_balance: bp.value_balance,
            pkg,
            canary: false,
            aux_flags: 0,
        };
        let ctx = TxContext {
            branch_id: bp.branch_id,
            network,
            anchor_height: bp.anchor_height,
            anchor_root: bp.anchor_root,
            anchor_block_hash: bp.anchor_block_hash,
            vout: bp.vout.clone(),
        };
        let th = transfer::transfer_hash(&t, &ctx);
        let digest = falcon::sig_digest(&th);
        let sig = if bp.auth_mode == 0 {
            falcon::sig_decode(&signer.sign_digest(&digest)).expect("signer output")
        } else {
            Sig { nonce: [0u8; FALCON_NONCE_LEN], s2: vec![0i16; FALCON_N] }
        };
        let (vb_in, vb_out) = t.vb_split();
        let public = Public {
            anchor_root: bp.anchor_root,
            nf,
            cm,
            fee: t.fee(),
            vb_in,
            vb_out,
            sig_digest: digest,
            auth_mode: bp.auth_mode,
            reg_root: bp.registry.root(),
        };
        let witness = Witness {
            spends: [sw[0].clone(), sw[1].clone()],
            outputs: [ow[0].clone(), ow[1].clone()],
            pk_h: falcon::pk_decode_raw(&self.pk).expect("897-byte public key"),
            sig,
        };
        Built { transfer: t, ctx, transfer_hash: th, public, witness, out_notes: [notes[0].clone(), notes[1].clone()] }
    }

    /// The hash-only exit reveal for a note of address `d` (§13.1).
    pub fn exit_reveal(&self, d: AddrId, note: &Note, pos: u64, path: &Path, anchor_height: u32, payout_script: &[u8]) -> crate::exit::Reveal {
        let a = self.address_keys(d);
        crate::exit::Reveal {
            asset: note.asset,
            v: note.v,
            sigd: keys::sigd(&self.pk, &a.salt_d),
            rk: a.rk_d,
            nk_d: a.nk_d,
            rho: note.rho,
            rcm: note.rcm,
            pos,
            anchor_height,
            path: *path,
            payout_script: payout_script.to_vec(),
        }
    }

    /// Restore of a change note from the seed and the chain (§7.4): matches
    /// the outgoing tag `(epoch, c)` on output `j`, opens the record, and
    /// confirms by recomputing the commitment. Returns `(n, note)`.
    pub fn recover_change(&self, t: &Transfer, j: u8, epoch: u32, c: u32) -> Option<(u32, Note)> {
        let i = (j - 1) as usize;
        if t.otag[i] != transfer::otag(&self.keys.ovk_view, epoch, c) {
            return None;
        }
        let (v, n) = transfer::orec_parse(&transfer::orec_xor(&self.keys.ovk_view, &t.cm[i], &t.orec[i]));
        if n == OREC_NOT_OWN {
            return None;
        }
        let d = AddrId::internal(n);
        let (auth, nkc) = (self.auth(d), self.address_keys(d).nkc_d);
        let rseed = note::rseed(&self.keys.rsk, &t.nf[0], j, v, &note::rid(&auth, &nkc), &note::memo_hash(&[]));
        let note = Note { asset: ASSET_YEC, v, auth, nkc, rho: note::rho_out(&t.nf[0], j), rcm: note::rcm_static(&rseed) };
        (note.cm() == t.cm[i]).then_some((n, note))
    }

    /// Restore of request payments from the seed and the chain (§9.3):
    /// tries requests `(day, c)`, `c < limit`, against output `j`.
    pub fn recover_request(&self, t: &Transfer, j: u8, day: u32, limit: u16) -> Option<(u16, Note)> {
        (0..limit).find_map(|c| self.request(day, c).recover(t, j).map(|n| (c, n)))
    }

    /// Receipt of an on-chain package for static address `n` (§10.3).
    pub fn recover_static(&self, t: &Transfer, j: u8, n: u32, branch_id: u32) -> Option<(Note, Vec<u8>)> {
        let i = (j - 1) as usize;
        let d = AddrId::stat(n);
        let a = self.address_keys(d);
        let (dk, _) = keys::kem_keypair(&a.kem_d, &a.kem_z);
        let plain = package::open(&dk, &t.cm[i], j, branch_id, self.keys.network, &t.pkg[i].as_ref()?[2..])?;
        let note = Note {
            asset: ASSET_YEC,
            v: plain.v,
            auth: self.auth(d),
            nkc: a.nkc_d,
            rho: plain.rho,
            rcm: note::rcm_static(&plain.rseed),
        };
        (plain.rho == note::rho_out(&t.nf[0], j) && note.cm() == t.cm[i]).then_some((note, plain.memo))
    }
}

/// The applied-output rule (§7.7, R-7): a recovered note is credited only
/// with a membership path to a committed root.
pub fn is_applied(note: &Note, pos: u64, path: &Path, committed_root: &B48) -> bool {
    tree::root_from_path(&tree::leaf_hash(&note.cm()), pos, path) == *committed_root
}

/// The wallet rule of §8.4 since 0.4.1 (SPEC-159, model finding A-2): a wallet
/// treats its transfer as dropped, and makes it again at a new anchor, when the
/// transfer is not on the chain it follows and either the block at the anchor
/// height on that chain has another hash than the one the transfer committed
/// to, or the anchor has expired (no block after `tip` can take it: `tip + 1 >
/// anchor_height + ANCHOR_WINDOW`). It reads the chain, never a mempool: a node
/// that keeps a dead transfer in its mempool does not keep the wallet waiting.
/// `chain_hash_at_anchor` is `None` while the chain it follows has no block at
/// that height (after a reorganisation to a shorter chain): the wallet waits.
pub fn transfer_dropped(on_chain: bool, chain_hash_at_anchor: Option<&B32>, committed_block_hash: &B32, anchor_height: u32, tip: u32) -> bool {
    if on_chain {
        return false;
    }
    let expired = tip as u64 + 1 > anchor_height as u64 + ANCHOR_WINDOW as u64;
    expired || chain_hash_at_anchor.is_some_and(|h| h != committed_block_hash)
}

/// §8.4 since 0.4.2 (SPEC-165, model finding A-3): while the wallet waits on a
/// transfer (not on the chain, not dropped), it submits that transfer again when
/// the transfer is valid for the next block (the chain it follows has the
/// committed block at the anchor height, and the anchor has not expired) and its
/// node's mempool does not hold it. A transfer evicted as expired, or by a
/// disconnect, and made valid again by a reorganisation (or its reversal) is in
/// no mempool; 0.4.1's wallet waited on it until its anchor expired.
pub fn transfer_resubmit(on_chain: bool, chain_hash_at_anchor: Option<&B32>, committed_block_hash: &B32, anchor_height: u32, tip: u32, mempool_holds: bool) -> bool {
    !on_chain
        && !mempool_holds
        && !transfer_dropped(on_chain, chain_hash_at_anchor, committed_block_hash, anchor_height, tip)
        && chain_hash_at_anchor == Some(committed_block_hash)
}

/// One transfer a wallet made for a payment, as `transfer_dropped` reads it.
#[derive(Clone, Copy, Debug)]
pub struct Made<'a> {
    pub on_chain: bool,
    pub chain_hash_at_anchor: Option<&'a B32>,
    pub committed_block_hash: &'a B32,
    pub anchor_height: u32,
}

/// §8.4 since 0.4.2 (SPEC-165; the models' question (b)), worded since 0.4.3
/// (SPEC-173, finding A-4): `made` holds the **versions of one transfer** (every
/// transfer the wallet made spending the same `nf_1`), and the wallet makes that
/// transfer again at a new anchor only when every version is dropped. After a
/// reorganisation and its reversal it can hold several versions, an earlier one
/// valid again while a later one is dropped; re-making then is harmless for
/// safety (one nullifier) but spends a signature and two proofs for nothing. A
/// payment carried by several transfers (different `nf_1`) is judged transfer by
/// transfer: `transfers_to_remake`.
pub fn payment_remake(made: &[Made], tip: u32) -> bool {
    !made.is_empty() && made.iter().all(|t| transfer_dropped(t.on_chain, t.chain_hash_at_anchor, t.committed_block_hash, t.anchor_height, tip))
}

/// §8.4 since 0.4.3 (SPEC-173, finding A-4): a payment carried by several
/// transfers, each version tagged with its transfer's `nf_1`. Returns the `nf_1`
/// of every transfer to make again (every version with that `nf_1` dropped), in
/// first-appearance order. A transfer on the chain does not hold back another
/// transfer of the same payment that was dropped (0.4.2's "every transfer it made
/// for that payment" could be read so, and the dropped part would never be paid).
pub fn transfers_to_remake(made: &[(B32, Made)], tip: u32) -> Vec<B32> {
    let mut seen: Vec<B32> = Vec::new();
    for (nf, _) in made {
        if !seen.contains(nf) {
            seen.push(*nf);
        }
    }
    seen.into_iter()
        .filter(|nf| payment_remake(&made.iter().filter(|(x, _)| x == nf).map(|(_, t)| *t).collect::<Vec<_>>(), tip))
        .collect()
}

/// The credit-once rule (§7.8, SPEC-136; finding R-2): a wallet, and a host
/// that credits deposits, credits a commitment at most once, at its earliest
/// applied position. A later applied output with a commitment equal to one
/// already credited is never credited: it shares the earlier note's
/// nullifier, so only one of the two can ever be spent.
#[derive(Clone, Debug, Default)]
pub struct Credited {
    seen: std::collections::BTreeMap<B48, u64>,
}

impl Credited {
    /// Offers the applied output `cm` at tree position `pos`. Returns `true`
    /// exactly when it is credited: the first time `cm` is seen, or again for
    /// the same position (a re-scan). Positions are offered in any order; an
    /// earlier position takes the credit from a later one.
    pub fn offer(&mut self, cm: &B48, pos: u64) -> bool {
        match self.seen.get(cm) {
            None => {
                self.seen.insert(*cm, pos);
                true
            }
            Some(&p) if p == pos => true,
            Some(&p) if pos < p => {
                self.seen.insert(*cm, pos);
                true
            }
            Some(_) => false,
        }
    }
    /// The position at which `cm` is credited, if any.
    pub fn position(&self, cm: &B48) -> Option<u64> {
        self.seen.get(cm).copied()
    }
}
