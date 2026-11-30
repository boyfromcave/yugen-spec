# yugen-models

Part of Yugen, the post-quantum shielded pool for Ycash. 
## Specification 0.6.0 (free movement)

Specification 0.6.0 withdraws the outflow rules (the gross cap `K`, the window, maturity, the queue,
the fee budgets) and the value-cap ratchet, withdraws canaries, bounties, the reserve, the pause,
frozen mode, settlement and the bundle-only halt from the release, and defers the hash-only exit
(`../spec/CHANGELOG.md`, 0.6.0). What that means here:

| Models | State |
|---|---|
| `weight`, `tree`, `separation`, `anchor`, `scheme`, `syncview` (Python), and their TLA+ modules | Their subject is unchanged. They are the default run of `models/run.py`. |
| `vectors` (Python) | Re-cut for 0.6.0: it recomputes the `pool-cap` vectors of `vectors/safety.json` (the cap schedule, the turnstile, the block's running debit) from the specification text and checks their invariants, with the `weight`, `leaf-size` and `anchor.json` kinds as before. Its functions for the removed 0.5.5 kinds are kept, unreached, as the record. |
| `outflow`, `feeexcess`, `feeoptions`, `fees`, `horizon`, `incentive`, `funded`, `canary`, `canaries`, `pauseswitch`, `exithold`, `exit`, `upgrade` (Python); `Outflow`, `FeeQueue`, `FeeForger`, `FeeIncentive`, `FeeLoad`, `FeeOptions`, `Fees`, `Fees04`, `Horizon`, `Incentive`, `Funded`, `Canaries`, `PauseSwitch`, `ReleaseRule`, `ExitHold`, `ExitPayout`, `ExitSpec`, `Upgrade`, `Withhold`'s canary configurations, `Vectors`, `VectorsData` and the `Bundle_*-overK` and `Bundle_*-queue` configurations (TLA+) | **Obsolete for 0.6.0**: they model rules that are withdrawn or deferred. Kept as the record of the findings in `docs/findings.md` (B-4, O-1 to O-6, I-1 to I-5, K-1, K-2, X-4, M-1, M-2, P-2, R-1, R-2 and the exit-delay bound), which concern rules that no longer exist. Not in the default run; `run.py <module>` still runs one by name. |
| `turnstile`, `safety`, `bundle`, `ledger` (Python); `Turnstile`, `Safety`, `Bundle`, `Ledger` (TLA+) | **Not re-cut.** They model the 0.5.5 pool, whose state includes the queue, voiding, frozen mode and the funded canary note. The properties that 0.6.0 keeps (conservation and a non-negative pool balance across reorganisations, exact undo of `B`, the tree and the nullifiers, no nullifier un-spent by a disconnect, provers' pay within fees) were checked on that larger state and **have not been re-checked on the 0.6.0 rules**. Until these models are re-cut, the 0.6.0 rules rest on the reference implementation's property tests (`../yugen-ref/tests/bundle.rs`: `block_rules`, `connecting_a_bundle`, `pool_steps_stay_in_range`, `cap_schedule_matches_its_definition`) and on the three independent recomputations of the vectors. Not in the default run. |

`docs/findings.md`, `docs/fee-budget-options.md` and `docs/request-and-exit-analysis.md` are unchanged:
they describe the models' results against specification versions up to 0.5.5. `tla/tlc.py` still
lists every configuration; `make check-tla` therefore runs the obsolete ones too, and
`tla/vectors_tla.py` stops with a message.
