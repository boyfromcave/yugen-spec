//! Writes the test vectors: `cargo run --bin yugen-vectors -- <dir>`.
fn main() {
    let dir = std::env::args().nth(1).unwrap_or_else(|| "../vectors".into());
    std::fs::create_dir_all(&dir).unwrap();
    for (name, v) in yugen_ref::vectors::all() {
        std::fs::write(format!("{dir}/{name}"), yugen_ref::vectors::render(&v)).unwrap();
        println!("wrote {dir}/{name}");
    }
}
