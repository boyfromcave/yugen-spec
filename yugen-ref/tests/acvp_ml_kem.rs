//! ML-KEM-1024 (since specification 0.4, SPEC-137) through the RustCrypto `ml-kem` crate (as pinned in Cargo.lock)
//! against NIST's ACVP-Server vectors for FIPS 203: KeyGen_internal from (d, z),
//! Encaps_internal with supplied randomness m, Decaps (valid and modified
//! ciphertexts, implicit rejection), and the encapsulation- and
//! decapsulation-key checks of FIPS 203 §7.2 and §7.3. The vectors are the
//! ML-KEM-1024 groups of the ACVP files, unchanged; provenance is in the file.

use ml_kem::kem::{Decapsulate, DecapsulationKey, EncapsulationKey};
use ml_kem::{Ciphertext, EncapsulateDeterministic, Encoded, EncodedSizeUser, KemCore, MlKem1024, MlKem1024Params};
use sha3::{Digest, Sha3_256};
use serde_json::Value;

fn data() -> Value {
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/acvp-ml-kem-1024.json");
    serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
}
fn hx(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap()).unwrap()
}
fn b32(v: &Value) -> [u8; 32] {
    hx(v).try_into().unwrap()
}
fn group<'a>(d: &'a Value, kind: &str, function: Option<&str>) -> &'a Vec<Value> {
    let g = d[kind].as_array().unwrap().iter()
        .find(|g| g["parameterSet"] == "ML-KEM-1024" && function.map_or(true, |f| g["function"] == f))
        .unwrap();
    g["tests"].as_array().unwrap()
}

#[test]
fn acvp_keygen() {
    let d = data();
    let tests = group(&d, "keyGen", None);
    assert_eq!(tests.len(), 25);
    for t in tests {
        let (dk, ek) = MlKem1024::generate_deterministic(&b32(&t["d"]).into(), &b32(&t["z"]).into());
        assert_eq!(ek.as_bytes().to_vec(), hx(&t["ek"]), "tcId {}", t["tcId"]);
        assert_eq!(dk.as_bytes().to_vec(), hx(&t["dk"]), "tcId {}", t["tcId"]);
        // The reference crate's derivation path gives the same pair.
        assert_eq!(yugen_ref::keys::kem_keypair(&b32(&t["d"]), &b32(&t["z"])), (hx(&t["dk"]), hx(&t["ek"])));
    }
}

#[test]
fn acvp_encapsulation_with_supplied_randomness() {
    let d = data();
    let tests = group(&d, "encapDecap", Some("encapsulation"));
    assert_eq!(tests.len(), 25);
    for t in tests {
        let ek_b = hx(&t["ek"]);
        assert!(yugen_ref::package::ek_check(&ek_b));
        let enc = Encoded::<EncapsulationKey<MlKem1024Params>>::try_from(ek_b.as_slice()).unwrap();
        let ek = EncapsulationKey::<MlKem1024Params>::from_bytes(&enc);
        let (c, k) = ek.encapsulate_deterministic(&b32(&t["m"]).into()).unwrap();
        assert_eq!(c.as_slice(), hx(&t["c"]).as_slice(), "tcId {}", t["tcId"]);
        assert_eq!(k.as_slice(), hx(&t["k"]).as_slice(), "tcId {}", t["tcId"]);
        // Decapsulating the produced ciphertext with the group's dk returns k.
        let encd = Encoded::<DecapsulationKey<MlKem1024Params>>::try_from(hx(&t["dk"]).as_slice()).unwrap();
        let dk = DecapsulationKey::<MlKem1024Params>::from_bytes(&encd);
        assert_eq!(dk.decapsulate(&c).unwrap().as_slice(), hx(&t["k"]).as_slice());
    }
}

#[test]
fn acvp_decapsulation_valid_and_modified() {
    let d = data();
    let tests = group(&d, "encapDecap", Some("decapsulation"));
    assert_eq!(tests.len(), 10);
    let mut modified = 0;
    for t in tests {
        let encd = Encoded::<DecapsulationKey<MlKem1024Params>>::try_from(hx(&t["dk"]).as_slice()).unwrap();
        let dk = DecapsulationKey::<MlKem1024Params>::from_bytes(&encd);
        let c = Ciphertext::<MlKem1024>::try_from(hx(&t["c"]).as_slice()).unwrap();
        // For a modified ciphertext k is the implicit-rejection key J(z || c).
        assert_eq!(dk.decapsulate(&c).unwrap().as_slice(), hx(&t["k"]).as_slice(), "tcId {} ({})", t["tcId"], t["reason"]);
        modified += (t["reason"] == "modified ciphertext") as u32;
    }
    assert!(modified >= 3);
}

#[test]
fn acvp_encapsulation_key_check() {
    // The FIPS 203 §7.2 modulus check that the specification (§10.2) requires and
    // the reference implements itself (SPEC-26).
    let d = data();
    for t in group(&d, "encapDecap", Some("encapsulationKeyCheck")) {
        assert_eq!(yugen_ref::package::ek_check(&hx(&t["ek"])), t["testPassed"].as_bool().unwrap(), "tcId {} ({})", t["tcId"], t["reason"]);
    }
}

#[test]
fn acvp_decapsulation_key_check() {
    // FIPS 203 §7.3 at k = 4: dk = dk_pke(1536) || ek(1568) || H(ek)(32) || z(32), H = SHA3-256 (to be verified against FIPS 203).
    let d = data();
    for t in group(&d, "encapDecap", Some("decapsulationKeyCheck")) {
        let dk = hx(&t["dk"]);
        let ok = dk.len() == 3168 && Sha3_256::digest(&dk[1536..3104]).as_slice() == &dk[3104..3136];
        assert_eq!(ok, t["testPassed"].as_bool().unwrap(), "tcId {} ({})", t["tcId"], t["reason"]);
    }
}
