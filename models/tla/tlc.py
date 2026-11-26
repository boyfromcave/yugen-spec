"""Run TLC on each configuration and compare with the Python checker's verdict.

Each row: (TLA module, cfg, expected violated invariants, Python distinct-state count for
the same parameters, or None where the encodings differ). TLC runs with -continue so every
violated invariant is reported. A difference in the violated set, or in the state count
where one is given, is reported as a DISAGREEMENT and fails the run.
"""
import glob, os, re, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
JAVA = (glob.glob(os.path.join(ROOT, "tools/jdk-*/Contents/Home/bin/java")) or ["java"])[0]
JAR = os.path.join(ROOT, "tools/tla2tools.jar")
META = os.environ.get("TLC_META", os.path.join(ROOT, "out/tlc-meta"))

ROWS = [
    ("Turnstile", "Turnstile_fixed.cfg", set(), 19908),
    ("Turnstile", "Turnstile_fixed-hosts.cfg", set(), 195),
    ("Turnstile", "Turnstile_plan-dup.cfg", {"PoolSolventWithoutForgery"}, 28),
    ("Turnstile", "Turnstile_plan-undo.cfg", {"ReorgRestoresExactState", "PoolSolventWithoutForgery"}, 682),
    ("Turnstile", "Turnstile_plan-hosts.cfg", {"Conservation", "OutsideNeverExceedsIssued"}, None),
    ("Safety", "Safety_fixed.cfg", set(), None),
    ("Safety", "Safety_fixed-nopause.cfg", set(), 33139),
    ("Safety", "Safety_net-budget.cfg", set(), 35681),
    ("Safety", "Safety_pause-clock-runs.cfg", {"SpendNeedsMUnpausedBlocks"}, None),
    ("ExitPayout", "ExitPayout_fixed.cfg", set(), 318),
    ("ExitPayout", "ExitPayout_review.cfg", {"NoValueUnitPaidTwice", "NoHolderPaidMoreThanItHeld", "SolventPoolPaysEveryHonestClaimInFull"}, None),
    ("ExitSpec", "ExitSpec_fixed.cfg", set(), 31855),
    ("ExitSpec", "ExitSpec_twin.cfg", {"HonestCommitIsRecorded", "HonestClaimNotHeldByOthersCommits"}, None),
    ("ExitSpec", "ExitSpec_reorg.cfg", {"FormerPayerCannotTakePayout"}, None),
    ("ExitSpec", "ExitSpec_fixed-registry.cfg", set(), 31855),
    ("Bundle", "Bundle_B1.cfg", {"Conservation", "PoolBacksNotesAndClaims"}, None),
    ("Bundle", "Bundle_B2.cfg", {"Conservation", "PoolBacksNotesAndClaims"}, None),
    ("Bundle", "Bundle_B3.cfg", {"ReorgRestoresExactState"}, None),
    ("Bundle", "Bundle_B4.cfg", {"QueueEntryServable"}, None),
    ("Bundle", "Bundle_fixed.cfg", set(), 38639),
    ("Bundle", "Bundle_fixed-queue.cfg", set(), 164),
    ("Bundle", "Bundle_fixed-hosts.cfg", set(), 36851),
    ("Bundle", "Bundle_031.cfg", set(), 38639),
    ("Bundle", "Bundle_031-overK.cfg", set(), 15777),
    ("Bundle", "Bundle_031-queue.cfg", set(), 164),
    ("Bundle", "Bundle_031-hosts.cfg", set(), 36851),
    ("Outflow", "Outflow_O1.cfg", {"ExtractionWithinPerWindowBound"}, None),
    ("Outflow", "Outflow_O2.cfg", {"ExtractionWithinBoundAtBreakWindowK"}, None),
    ("Outflow", "Outflow_fixed.cfg", set(), 13733),
    ("Outflow", "Outflow_noX1.cfg", {"QueueEntryServable"}, None),
    ("Outflow", "Outflow_031.cfg", set(), 73448),
    ("Canaries", "Canaries_spec.cfg", {"NoForgeryOnceCanariesShowIt"}, None),
    ("Canaries", "Canaries_fixed.cfg", set(), 4598),
    ("ExitHold", "ExitHold_spec.cfg", {"HonestN2PaidBeforeLateWindowEnds"}, None),
    ("ExitHold", "ExitHold_shortR.cfg", {"FormerPayerCannotTakeN2", "HonestN2PaidBeforeLateWindowEnds"}, None),
    ("ExitHold", "ExitHold_fixed.cfg", set(), 11620),
    ("ExitHold", "ExitHold_031.cfg", set(), 13944),
    ("Weight", "Weight_spec.cfg", {"LeafStillFits", "RecursionClaimIncludable"}, None),
    ("Weight", "Weight_fixed.cfg", set(), 10),
    ("Incentive", "Incentive_spec.cfg", {"FiringAtOnceIsBest"}, None),
    ("Incentive", "Incentive_undersized.cfg", {"FiringAtOnceIsBest"}, None),
    ("Incentive", "Incentive_fixed.cfg", set(), 64),
    ("Tree", "Tree_031.cfg", {"CertifiedRowsCoverEveryAcceptedTree"}, 75897),
    ("Tree", "Tree_032.cfg", {"EveryTreeWithinTransfersAccepted"}, 75897),
    ("Tree", "Tree_low.cfg", {"EveryTreeWithinTransfersAccepted", "BoundAdmitsSubBundlesOfS"}, 75897),
    ("Horizon", "Horizon_q2.cfg", {"FiringAtOnceIsBest"}, None),
    ("Horizon", "Horizon_q1.cfg", set(), 35),
    ("Horizon", "Horizon_I2.cfg", {"FiringAtOnceIsBest"}, None),
    ("Horizon", "Horizon_I2fix.cfg", set(), 35),
    ("Horizon", "Horizon_L.cfg", {"FiringAtOnceIsBest"}, None),
    ("Horizon", "Horizon_cal.cfg", set(), 290602),
    ("Horizon", "Horizon_pool.cfg", {"FiringAtOnceIsBest"}, None),
    ("Horizon", "Horizon_mask.cfg", {"FiringAtOnceIsBest"}, None),
    ("Horizon", "Horizon_131.cfg", set(), 40),
    ("Horizon", "Horizon_maskfund.cfg", set(), 45),
    ("Horizon", "Horizon_131fund.cfg", set(), 53),
    ("Horizon", "Horizon_maskfloor.cfg", {"FiringAtOnceIsBest"}, None),
    ("Horizon", "Horizon_131floor.cfg", set(), 6260),
    ("Horizon", "Horizon_6c0.cfg", set(), 36),
    ("Horizon", "Horizon_65c0.cfg", {"FiringAtOnceIsBest"}, None),
    ("Fees", "Fees_spec.cfg", {"ExtractionWithinWindowCaps"}, None),
    ("Fees", "Fees_fix.cfg", set(), 20456),
    ("Fees04", "Fees04_0.4.cfg", set(), 694372),
    ("Fees04", "Fees04_R2.cfg", set(), 375135),
    ("Fees04", "Fees04_nofw.cfg", {"FwMatchesChain"}, None),
    ("Fees04", "Fees04_strict.cfg", {"ExtractionBelowWindowCaps"}, None),
    ("Fees04", "Fees04_500.cfg", set(), 146603),
    ("Fees04", "Fees04_perblock.cfg", set(), 302820),
    ("FeeIncentive", "FeeIncentive_window.cfg", {"EveryMinerPaidItsShare"}, None),
    ("FeeIncentive", "FeeIncentive_block.cfg", set(), 5),
    ("Fees04", "Fees04_041.cfg", set(), 63686),
    ("Fees04", "Fees04_gcap.cfg", set(), 187014),
    ("FeeLoad", "FeeLoad_window.cfg", {"PaidIndependentOfOtherBlocks", "OthersNeverLose"}, None),
    ("FeeLoad", "FeeLoad_block.cfg", set(), 50),
    ("FeeOptions", "FeeOptions_block.cfg", set(), 39),
    ("FeeOptions", "FeeOptions_smooth.cfg", {"PayRequiresInclusion"}, None),
    ("FeeOptions", "FeeOptions_smoothprop.cfg", {"RecyclerNeverGains", "OthersNeverLose"}, None),
    ("FeeOptions", "FeeOptions_gcap.cfg", {"WithdrawalsAsInStatusQuo"}, None),
    ("FeeOptions", "FeeOptions_rebalance.cfg", {"WithdrawalsAsInStatusQuo"}, None),
    ("FeeOptions", "FeeOptions_scaled.cfg", set(), 136),
    ("Anchor", "Anchor_04.cfg", set(), 154838),
    ("Anchor", "Anchor_034.cfg", {"AcceptedOnlyWithAnchorBlock", "NoAnchorBelowActivation", "PaymentRecoverable"}, None),
    ("Anchor", "Anchor_noremake.cfg", {"PaymentRecoverable"}, None),
    ("Anchor", "Anchor_nomempool.cfg", {"PaymentRecoverable"}, None),
    ("Anchor", "Anchor_041.cfg", {"WalletCanAct"}, None),
    ("Anchor", "Anchor_041resubmit.cfg", set(), 57266),
    ("Anchor", "Anchor_041nomempool.cfg", set(), 155052),
    ("Withhold", "Withhold_2-2.cfg", set(), 10386),
    ("Withhold", "Withhold_3-2.cfg", set(), 12182),
    ("Withhold", "Withhold_3-1.cfg", set(), 14653),
    ("Withhold", "Withhold_4-3.cfg", set(), 51057),
    ("Withhold", "Withhold_3-2-tight.cfg", {"ForgerWindowHonestBlocks"}, None),
    ("Withhold", "Withhold_3-0.cfg", set(), 10898),
    ("Scheme", "Scheme_04.cfg", set(), 24),
    ("Scheme", "Scheme_onemode.cfg", {"OwnerCanProve", "NotesLeaveByProof"}, None),
    ("Scheme", "Scheme_fromproof.cfg", {"NoCrossSchemeAcceptance"}, None),
    ("Scheme", "Scheme_careless.cfg", {"OwnerCanProve"}, None),
    ("PauseSwitch", "PauseSwitch_04.cfg", {"NoSignalRefusedByCanaryCooldown"}, None),
    ("PauseSwitch", "PauseSwitch_04B.cfg", {"NoSignalRefusedByCanaryCooldown"}, None),
    ("PauseSwitch", "PauseSwitch_fix.cfg", set(), 1191),
    ("PauseSwitch", "PauseSwitch_fixB.cfg", set(), 2228),
    ("ReleaseRule", "ReleaseRule_follow.cfg", set(), 1732),
    ("ReleaseRule", "ReleaseRule_followB.cfg", set(), 2849),
    ("ReleaseRule", "ReleaseRule_ignore.cfg", {"NoStaleClaimAccepted", "PausesWithinWork"}, None),
    ("ReleaseRule", "ReleaseRule_ignoreB.cfg", {"NoStaleClaimAccepted", "PausesWithinWork", "NoFreezeFromStaleClaim"}, None),
    ("ReleaseRule", "ReleaseRule_anchorfloor.cfg", {"NoStaleClaimAccepted", "PausesWithinWork", "NoFreezeFromStaleClaim"}, None),
    ("Ledger", "Ledger_034.cfg", set(), 151575),
    ("Ledger", "Ledger_no131.cfg", {"OverClaimIsForged"}, None),
    ("Separation", "Separation_padding.cfg", set(), 166464),
    ("Separation", "Separation_content.cfg", set(), 95352),
    ("Separation", "Separation_304.cfg", {"NoCoincidenceThroughChosenBytes"}, None),
    ("Funded", "Funded_spec03.cfg", {"FiringDebitsAtMostBAC", "PreFreezeExtractionWithinBound", "FiringAloneCostsAliceNothing"}, None),
    ("Funded", "Funded_K2.cfg", {"FiringAloneCostsAliceNothing"}, None),
    ("Funded", "Funded_O3.cfg", {"PreFreezeExtractionWithinBound"}, None),
    ("Funded", "Funded_fixed.cfg", set(), 499325),
    ("Funded", "Funded_034no131.cfg", {"OverClaimSeesTheft"}, None),
    ("Funded", "Funded_034.cfg", set(), 495340),
    ("FeeQueue", "FeeQueue_042.cfg", {"MaturityDoubledOnlyByWithdrawals"}, None),
    ("FeeQueue", "FeeQueue_stuff.cfg", {"MaturityDoubledOnlyByWithdrawals"}, None),
    ("FeeQueue", "FeeQueue_fix.cfg", set(), 23944),
    ("FeeForger", "FeeForger_042.cfg", set(), 426484),
    ("FeeForger", "FeeForger_fix.cfg", set(), 451008),
    ("FeeQueue", "FeeQueue_043.cfg", set(), 23944),
    ("FeeQueue", "FeeQueue_043stuff.cfg", set(), 28470),
    ("FeeForger", "FeeForger_043.cfg", set(), 451008),
    ("Upgrade", "Upgrade_042.cfg", set(), 464),
    ("Upgrade", "Upgrade_042B.cfg", set(), 2288),
    ("Upgrade", "Upgrade_042none.cfg", set(), 3764),
    ("Upgrade", "Upgrade_nobranch.cfg", {"NoStaleClaimAccepted", "NoFreezeFromStaleClaim"}, None),
    ("Upgrade", "Upgrade_undo.cfg", {"UndoExact", "ReserveCoversUnfired", "FundingOnlyShortfall"}, None),
    ("Upgrade", "Upgrade_payfirst.cfg", {"FundingOnlyShortfall"}, None),
    ("Upgrade", "Upgrade_two.cfg", set(), 13036),
]


def invariants_of(cfg):
    text = open(os.path.join(HERE, cfg)).read()
    m = re.search(r"INVARIANTS([^\n]*)", text)
    return m.group(1).split(), text


def run(module, cfg, want=None):
    """TLC reports a violating state once, against the first invariant it breaks, so each
    invariant is checked in its own run; the state count comes from the first run."""
    names, text = invariants_of(cfg)
    viol, states, err, outs = set(), None, False, []
    if not want:
        v, st, e, out = run1(module, cfg)
        if not v:
            return v, st, e, out
        viol |= v
    os.makedirs(META, exist_ok=True)
    for name in names:
        one = os.path.join(META, cfg.replace(".cfg", f".{name}.cfg"))
        with open(one, "w") as f:
            f.write(re.sub(r"INVARIANTS[^\n]*", "INVARIANTS " + name, text))
        v, st, e, out = run1(module, one)
        viol |= v
        states = states if states is not None else st
        err = err or e
        outs.append(out)
    return viol, states, err, "\n".join(outs)


def run1(module, cfg):
    cmd = ["nice", "-n", "10", JAVA, "-XX:+UseParallelGC", "-Xmx3g", "-cp", JAR, "tlc2.TLC",
           "-workers", "1", "-deadlock", "-noGenerateSpecTE", "-metadir", os.path.join(META, os.path.basename(cfg) + ".meta"),
           "-config", cfg, module + ".tla"]
    out = subprocess.run(cmd, cwd=HERE, capture_output=True, text=True).stdout
    viol = set(re.findall(r"Invariant (\w+) is violated", out))
    m = re.findall(r"([\d,]+) distinct states found, \d+ states left on queue", out)
    states = int(m[-1].replace(",", "")) if m else None
    err = "Error:" in out and not viol
    return viol, states, err, out


def main(only=None):
    bad = 0
    for module, cfg, want, pystates in ROWS:
        if only and only not in cfg:
            continue
        if not os.path.exists(os.path.join(HERE, cfg)):
            continue
        viol, states, err, out = run(module, cfg, want)
        ok = (viol == want) and not err
        note = ""
        if pystates is not None and not viol and states != pystates:
            ok = False
            note = f" (Python found {pystates})"
        elif pystates is not None and not viol:
            note = " (= Python)"
        bad += 0 if ok else 1
        print(f"[{'ok' if ok else 'DISAGREEMENT'}] TLC {cfg}: {states} distinct states{note}; "
              f"violated {sorted(viol)}" + (" ERROR" if err else ""), flush=True)
        if not ok:
            print(out[-3000:])
    print("TLC ALL OK" if not bad else f"TLC: {bad} DISAGREEMENT(S)")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else None))
