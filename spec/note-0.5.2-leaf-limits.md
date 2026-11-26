# 0.5.2: the leaf limits restated (SPEC-214), and what must follow

## Derivation

Size model: `yugen-proofs` `soundness` (`category.py`, `binius64.py`, `whir.py`) at `6f37734`, run
from its `.venv`, profile Y (`Profile(1, 256, 80, 80, 256, Keccak-256, BLAKE3)`, B leaf salt 96 B).

| Figure | System A (row 8, `2^22`, rate 1/4) | System B (category 1, rate 1/8, `2^18` leaf) |
|---|---|---|
| counts | built 234, 166, 169, 186 (mode 0); mode 1 `2^21` 234, 166, 172, 228 | 192 queries (SPEC-168; ruling `decision-johnson-row-107.md`) |
| calculator | 711,871 (mode 1: 639,465); A's opening model already counts every query distinct with a full path below the cap | expected 703,714; worst case (`_distinct(n, q) = min(n, q)`: every position distinct, full paths, salts on every opened leaf of route S) 747,954 |
| measured | 638,196 (`yugen-proof-a` `docs/recursion.md`, `bundle2_bench leaf`, mode 0); 692,504 at the 0.4 counts and 64-byte salts | 766,192 (T1b), 758,896 (T1), 759,024 (profile-Y chain), 763,120 (0.4.5 statement), fixture `cat1t,blake3` 758,800 (`yugen-proof-b2` `docs/parameters.md` :4957, :4057, :1340) |
| measured + calculator delta | 692,504 + 26,612 (0.4 counts, 64 B salt to built counts, 80 B salt) = 719,116 | 766,192 + 51,544 (worst minus expected at the `2^18` shape: oracle and fold trees one level deeper) = 817,736 |
| **limit** (larger of the two) | **719,116** | **817,736** |

```
LEAF_RESERVE   = ceil((719,116 + 817,736 + 18,480) / 1000) × 1000 = ceil(1,555,332 / 1000) × 1000 = 1,556,000
LEAF_PROOF_FEE = 100 × 1,556,000 / 1000 = 155,600 zatoshi
W5 limit       = 4,000,000 − 1,556,000 = 2,444,000      (block bytes for bundles: 1,981,520, unchanged)
W5 room beside the two root proofs = 2,444,000 − 875,309 − 713,602 = 855,089
```

Consequence (computed, `weight.json` kind `capacity`): the full 4,096-transfer tree (963,924 bytes
unclaimed) no longer fits a 4,000,000-weight block; the largest tree holds 3,619 transfers with 40
payees and 2,499 with every record a different script. Root proof sizes are still the 0.4 figures.

## Constants that must follow (not edited from here)

| Repository (branch at reading) | Where | Now | Must become |
|---|---|---|---|
| `clones/ycash6` (`yugen/node`, `9fa8d6024`) | `src/primitives/yugen.h:22-26` | `LEAF_PROOF_FEE` 140300, `LEAF_PROOF_MAX_A` 704152, `LEAF_PROOF_MAX_B` 679687, `LEAF_RESERVE` 1403000 | 155600, 719116, 817736, 1556000 (`LEAF_BYTES_RESERVE` 18480 unchanged); users `src/miner.cpp:584`, `src/yugen/leaf.cpp:52`, `src/yugen/state.cpp:448` follow |
| same | `contrib/yugen-leafverify/src/main.rs:105` | `LEAF_PROOF_MAX_B` 770_000 (local guess) | 817_736 |
| same | `doc/yugen-review-20261124.md:77` | text "`LEAF_RESERVE` 1,403,000" | 1,556,000 |
| `yugen-bundler` (`main`, `f47ffee`) | constants come from `yugen-ref` by path: rebuild only | — | — |
| same | `crates/bundler-proto/src/tests.rs:113`, `crates/bundler-rpc/tests/rpc.rs:163`, `docs/contract.md:263` | W5 `limit` 2_597_000 | 2_444_000 (and re-check the fixture `bundle_weight` 1,588,911 / 1,600,000 against the new room) |
| same | `docs/sim-results/*`, `docs/decisions.md:225` (F-5) | figures at 2,597,000 | re-run the simulator |
| `clones/yew` (`yugen/wallet`, `b1e16e1`) | `yewd/yugen/wallet/src/prove.rs:111` | `LEAF_PROOF_MAX_B` 770_000 (local) | 817_736, or read `yugen_ref::params` |
| same | `yewd/yugen/deps/yugen-spec` (vendored `yugen-ref`) | spec 0.5.1 | update to `spec-0.5.2` (fee in `engine.rs:195,215` follows) |
