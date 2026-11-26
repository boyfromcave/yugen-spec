//! yugen-falcon's transfer known answers, vectors 0 to 3 (copied from
//! `yugen-falcon/tests/vectors/kat-v1-transfer.txt`), against the
//! specification's Falcon constraints and the full statement.

use yugen_ref::falcon::{self, FalconError, FalconSigner, FalconVerifier, Signer, SpecVerifier, YugenFalconVerifier};
use yugen_ref::keys;
use yugen_ref::params::*;
use yugen_ref::statement::check_statement;
use yugen_ref::vectors::scenario;
use yugen_ref::wallet::Wallet;

struct Kat {
    seed: [u8; 32],
    th: [u8; 32],
    m: [u8; 64],
    pk: Vec<u8>,
    sig: Vec<u8>,
}

fn kats() -> Vec<Kat> {
    let text = include_str!("data/falcon-kat-v1-transfer-0-3.txt");
    let v: Vec<Kat> = text
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
        .map(|l| {
            let f: Vec<Vec<u8>> = l.split(' ').skip(1).map(|x| hex::decode(x).unwrap()).collect();
            Kat { seed: f[0].clone().try_into().unwrap(), th: f[1].clone().try_into().unwrap(), m: f[2].clone().try_into().unwrap(), pk: f[3].clone(), sig: f[4].clone() }
        })
        .collect();
    assert_eq!(v.len(), 4);
    v
}

#[test]
fn kat_digest_key_and_signature_reproduce() {
    for k in kats() {
        // yugen-falcon's KATs sign the digest of a 32-byte transfer hash (0.3);
        // since 0.4 (SPEC-133) the transfer hash is 48 bytes and `sig_digest`
        // takes those, through the same `message_digest`.
        assert_eq!(yugen_falcon::message_digest(&k.th, falcon::TRANSFER_CONTEXT).unwrap(), k.m);
        let mut s = Signer::from_seed(&k.seed);
        assert_eq!(s.public_key(), k.pk);
        assert_eq!(s.sign_digest(&k.m), k.sig);
        assert!(SpecVerifier.verify(&k.pk, &k.m, &k.sig));
        assert!(YugenFalconVerifier.verify(&k.pk, &k.m, &k.sig));
    }
}

#[test]
fn kat_falcon_constraints_and_negatives() {
    for k in kats() {
        let h = falcon::pk_decode(&k.pk).unwrap();
        let sig = falcon::sig_decode(&k.sig).unwrap();
        assert_eq!(falcon::spec_verify(&h, &k.m, &sig), Ok(()));
        // One bit of m changed.
        let mut m = k.m;
        m[17] ^= 0x04;
        assert_eq!(falcon::spec_verify(&h, &m, &sig), Err(FalconError::Norm));
        // One coefficient of s2 changed by 1.
        let mut s = sig.clone();
        s.s2[200] += 1;
        assert_eq!(falcon::spec_verify(&h, &k.m, &s), Err(FalconError::Norm));
        // s2 out of range.
        let mut s = sig.clone();
        s.s2[5] = -2048;
        assert_eq!(falcon::spec_verify(&h, &k.m, &s), Err(FalconError::S2Range));
        // An h_i of 12289 (= h_i + q for h_i = 0 would verify arithmetically).
        let mut h2 = h.clone();
        h2[0] = 12289;
        assert_eq!(falcon::spec_verify(&h2, &k.m, &sig), Err(FalconError::PkRange));
        let mut h3 = h.clone();
        if let Some(i) = h.iter().position(|&c| c < 4000) {
            h3[i] += FALCON_Q as u16;
            assert_eq!(falcon::spec_verify(&h3, &k.m, &sig), Err(FalconError::PkRange));
        }
        // The fixed draw count: these signatures need fewer than K draws.
        assert!(falcon::hash_to_point(&sig.nonce, &k.m).is_some());
    }
}

#[test]
fn kat_keys_in_the_full_statement() {
    for (i, k) in kats().into_iter().enumerate() {
        let mut sc = scenario(500 + i as u32);
        // Re-key wallet A with the KAT key and re-bind its notes.
        let account = keys::derive_account(&[i as u8; 32], sc.b.keys.network, 0).unwrap();
        sc.a = Wallet::new(account, k.pk.clone());
        sc.signer = Signer::from_seed(&k.seed);
        let mut t = yugen_ref::tree::Tree::new();
        for (d, note, pos) in sc.notes.iter_mut() {
            note.auth = sc.a.auth(*d);
            note.nkc = sc.a.address_keys(*d).nkc_d;
            *pos = t.append(&note.cm());
        }
        sc.tree = t;
        for shape in [0, 1, 4] {
            let b = sc.build(shape);
            assert_eq!(check_statement(&b.public, &b.witness), Ok(()));
            assert_eq!(falcon::pk_encode(&b.witness.pk_h), k.pk);
            // The KAT signature is on another digest: it does not satisfy C11 here.
            let mut w = b.witness.clone();
            w.sig = falcon::sig_decode(&k.sig).unwrap();
            assert_eq!(check_statement(&b.public, &w).unwrap_err().code(), "C9.F5");
            // With the KAT digest as P7 the Falcon constraints hold again; the
            // statement then accepts, because P7 is bound to the transfer by
            // the verifier (§11.1), not inside the statement.
            let mut p = b.public.clone();
            p.sig_digest = k.m;
            assert_eq!(check_statement(&p, &w), Ok(()));
        }
    }
}
