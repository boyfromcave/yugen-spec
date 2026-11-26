//! Search for the Falcon coverage set of `vectors/falcon_coverage.json`.
//! Ignored by default; run with `--ignored --nocapture` to reproduce the
//! (key, message) indices that `vectors::FALCON_COVERAGE` records.

use yugen_ref::vectors::{coverage_candidate, coverage_targets, Coverage};

#[test]
#[ignore]
fn search_falcon_coverage_set() {
    let keys: u32 = std::env::var("COV_KEYS").ok().and_then(|s| s.parse().ok()).unwrap_or(300);
    let msgs: u32 = std::env::var("COV_MSGS").ok().and_then(|s| s.parse().ok()).unwrap_or(4);
    let t0 = std::time::Instant::now();
    let mut cands: Vec<((u32, u32), Coverage)> = Vec::new();
    for k in 0..keys {
        for m in 0..msgs {
            cands.push(((k, m), coverage_candidate(k, m).1));
        }
    }
    eprintln!("{} candidates in {:?}", cands.len(), t0.elapsed());
    let targets = coverage_targets();
    let mut left: Vec<String> = targets.clone();
    let mut chosen = Vec::new();
    while !left.is_empty() {
        let best = cands
            .iter()
            .max_by_key(|(id, c)| (left.iter().filter(|t| c.hits.contains(*t)).count(), std::cmp::Reverse(*id)))
            .unwrap();
        let n = left.iter().filter(|t| best.1.hits.contains(*t)).count();
        if n == 0 {
            eprintln!("not covered: {left:?}");
            break;
        }
        left.retain(|t| !best.1.hits.contains(t));
        chosen.push(best.0);
    }
    // Extremes: the largest |s2|, |s1|, |k|, norm, last accepted draw and rejections.
    let ext: [fn(&Coverage) -> i64; 6] = [
        |c| c.s2.0.abs().max(c.s2.1.abs()),
        |c| c.s1.0.abs().max(c.s1.1.abs()),
        |c| c.k.0.abs().max(c.k.1.abs()),
        |c| c.norm as i64,
        |c| c.last_draw as i64,
        |c| c.rejected as i64,
    ];
    for f in ext {
        let best = cands.iter().max_by_key(|(id, c)| (f(c), std::cmp::Reverse(*id))).unwrap();
        eprintln!("extreme {} at {:?}", f(&best.1), best.0);
        if !chosen.contains(&best.0) {
            chosen.push(best.0);
        }
    }
    eprintln!("chosen ({}): {:?}", chosen.len(), chosen);
}
