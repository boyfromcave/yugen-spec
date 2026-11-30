"""Run model configurations and compare against the expected outcome.

Plan configurations reproduce a finding: they must violate exactly the properties listed in
their "expect" set. Fixed configurations must violate nothing. Any other outcome fails the run.

usage: python run.py [module ...] [--only SUBSTRING] [--traces DIR]
"""

import importlib
import os
import re
import sys

import mc

# Since specification 0.6.0 (free movement) the default run holds the models whose subject is
# unchanged. The others model rules that 0.6.0 withdrew or deferred, or the 0.5.5 pool with them
# (the queue, frozen mode, canaries): they are the record of the findings in docs/findings.md, run
# only when named, and none has been re-cut for the 0.6.0 rules (README.md, "Specification 0.6.0").
MODULES = ["weight", "tree", "separation", "vectors", "anchor", "scheme", "syncview"]
RECORD_0_5_5 = ["feeexcess", "turnstile", "safety", "exit", "canary", "bundle", "outflow", "canaries", "exithold", "incentive", "funded", "horizon", "ledger", "fees", "pauseswitch", "feeoptions", "upgrade"]


def main(argv):
    mods = [a for a in argv if not a.startswith("--")]
    only = None
    tdir = "out"
    if "--only" in argv:
        only = argv[argv.index("--only") + 1]
        mods = [m for m in mods if m != only]
    if "--traces" in argv:
        tdir = argv[argv.index("--traces") + 1]
        mods = [m for m in mods if m != tdir]
    mods = mods or MODULES
    os.makedirs(tdir, exist_ok=True)
    failures = 0
    rows = []
    for modname in mods:
        mod = importlib.import_module(modname)
        if hasattr(mod, "functional_checks"):
            for name, ok, detail in mod.functional_checks():
                if only and only not in name:
                    continue
                status = "ok" if ok else "FAIL"
                failures += 0 if ok else 1
                rows.append((name, "-", "-", status, detail))
                print(f"[{status}] {name}: {detail}", flush=True)
        for cfg in getattr(mod, "CONFIGS", []):
            if only and only not in cfg["name"]:
                continue
            model = cfg["model"]()
            res = mc.check(model)
            got = set(res.violations)
            want = set(cfg["expect"])
            ok = got == want and not res.truncated
            failures += 0 if ok else 1
            status = "ok" if ok else "FAIL"
            if want:
                verdict = f"counterexample(s) as expected: {sorted(got)}" if ok else \
                    f"expected {sorted(want)}, got {sorted(got)}"
            else:
                verdict = "no counterexample" if ok else f"UNEXPECTED: {sorted(got)}"
            if res.truncated:
                verdict += " (TRUNCATED)"
            rows.append((cfg["name"], res.states, res.transitions, status, verdict))
            print(f"[{status}] {cfg['name']}: {res.states} states, {res.transitions} "
                  f"transitions, depth {res.depth}, {res.seconds:.1f}s; {verdict}", flush=True)
            base = re.sub(r"[^A-Za-z0-9_.-]+", "_", cfg["name"]).strip("_")
            fname = os.path.join(tdir, base + ".txt")
            with open(fname, "w") as f:
                f.write(f"{cfg['name']}\nstates={res.states} transitions={res.transitions} "
                        f"depth={res.depth}\n")
                for prop, tr in sorted(res.violations.items()):
                    f.write(f"\n== {prop} ({len(tr) - 1} steps)\n")
                    f.write(mc.format_trace(model, tr) + "\n")
    print()
    print(f"{'configuration':58s} {'states':>9s} {'transitions':>12s}  result")
    for name, st, tr, status, verdict in rows:
        print(f"{name:58s} {str(st):>9s} {str(tr):>12s}  {status}")
    print(f"\n{'ALL OK' if not failures else str(failures) + ' FAILED'}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
