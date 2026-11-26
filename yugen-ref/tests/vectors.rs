//! The committed vectors are exactly what the reference produces, and the
//! stored statement vectors evaluate to their recorded result.

use yugen_ref::statement::{check_c1_to_c11, check_statement, precheck};
use yugen_ref::vectors::{all, public_from_json, render, witness_from_json};

fn dir() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../vectors")
}

#[test]
fn regenerated_vectors_match_committed_files_byte_for_byte() {
    let files = all();
    let mut names: Vec<String> = std::fs::read_dir(dir())
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|n| n.ends_with(".json"))
        .collect();
    names.sort();
    assert_eq!(names, files.keys().map(|k| k.to_string()).collect::<Vec<_>>(), "file set");
    for (name, v) in files {
        let committed = std::fs::read(dir().join(name)).unwrap();
        assert!(committed == render(&v).into_bytes(), "{name} differs from the regenerated vector");
    }
}

#[test]
fn every_construction_has_at_least_ten_vectors() {
    for (name, v) in all() {
        let n = v["vectors"].as_array().unwrap().len();
        // canary.json holds chain constants: one vector by nature.
        assert!(n >= 10 || name == "canary.json", "{name}: {n}");
    }
}

#[test]
fn stored_statement_vectors_evaluate_as_recorded() {
    let text = std::fs::read_to_string(dir().join("statement.json")).unwrap();
    let v: serde_json::Value = serde_json::from_str(&text).unwrap();
    let (mut ok, mut bad) = (0, 0);
    for case in v["vectors"].as_array().unwrap() {
        let p = public_from_json(&case["public"]);
        let w = witness_from_json(&case["witness"]);
        let got = match check_statement(&p, &w) {
            Ok(()) => {
                ok += 1;
                "ok".to_string()
            }
            Err(e) => {
                bad += 1;
                e.code()
            }
        };
        assert_eq!(got, case["expect"].as_str().unwrap(), "{}", case["name"]);
    }
    assert!(ok >= 10 && bad >= 10);
}

/// SPEC-65: every constraint that applies in a mode has a negative vector in that
/// mode (C9.F2 has none: producing one needs about 2^178 nonces; C9.F4 cannot
/// fail on its own, §11.4).
#[test]
fn every_constraint_has_a_negative_vector_in_each_mode() {
    let text = std::fs::read_to_string(dir().join("statement.json")).unwrap();
    let v: serde_json::Value = serde_json::from_str(&text).unwrap();
    let common = ["C0", "C1", "C2", "C3.1", "C3.2", "C4.1", "C4.2", "C5.1", "C5.2", "C6.1", "C6.2", "C7", "C8"];
    for (mode, extra) in [(0u64, &["C9.F3", "C9.F5"][..]), (1, &["C10.1", "C10.2", "C11.1", "C11.2"][..])] {
        for label in common.iter().chain(extra) {
            let n = v["vectors"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|c| c["public"]["auth_mode"].as_u64() == Some(mode) && c["expect"] == *label)
                .count();
            assert!(n >= 1, "mode {mode}: no negative vector for {label}");
        }
    }
}

/// §11.1.1: the prechecks, and whether a leaf circuit without them would accept.
#[test]
fn prechecks_evaluate_as_recorded() {
    let st: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(dir().join("statement.json")).unwrap()).unwrap();
    let pc: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(dir().join("prechecks.json")).unwrap()).unwrap();
    let mut refused = 0;
    for case in pc["vectors"].as_array().unwrap() {
        let sv = st["vectors"].as_array().unwrap().iter().find(|x| x["name"] == case["statement_vector"]).unwrap();
        assert_eq!(sv["public"], case["public"]);
        let p = public_from_json(&case["public"]);
        let w = witness_from_json(&sv["witness"]);
        let modes: Vec<Option<u8>> = case["consensus_auth_modes"].as_array().unwrap().iter().map(|m| m.as_u64().map(|x| x as u8)).collect();
        let got = match yugen_ref::statement::precheck_scheme(&p, [modes[0], modes[1]], case["scheme"].as_u64().unwrap() as u8) {
            Ok(()) => "accept".to_string(),
            Err(e) => e.to_string(),
        };
        assert_eq!(got, case["expect"].as_str().unwrap(), "{}", case["name"]);
        assert_eq!(check_c1_to_c11(&p, &w).is_ok(), case["leaf_constraints_hold"].as_bool().unwrap(), "{}", case["name"]);
        if got != "accept" && case["leaf_constraints_hold"] == true {
            refused += 1;
        }
    }
    // Vectors a wrapper must refuse although a leaf circuit without the prechecks accepts.
    assert!(refused >= 4);
}

/// SPEC-134: the T1b statement vectors evaluate as recorded.
#[test]
fn stored_t1b_statement_vectors_evaluate_as_recorded() {
    let text = std::fs::read_to_string(dir().join("statement_t1b.json")).unwrap();
    let v: serde_json::Value = serde_json::from_str(&text).unwrap();
    let (mut ok, mut bad) = (0, 0);
    for case in v["vectors"].as_array().unwrap() {
        let (p, w) = (public_from_json(&case["public"]), witness_from_json(&case["witness"]));
        let got = match check_statement(&p, &w) {
            Ok(()) => { ok += 1; "ok".to_string() }
            Err(e) => { bad += 1; e.code() }
        };
        assert_eq!(got, case["expect"].as_str().unwrap(), "{}", case["name"]);
    }
    assert!(ok >= 10 && bad >= 10);
}
