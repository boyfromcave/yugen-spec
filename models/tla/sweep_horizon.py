"""TLC on a sample of the Horizon grids (models/horizon.py GRID and GRID_CANARY): for each point the verdict
(FiringAtOnceIsBest violated or not) and, when clean, the state count must equal the Python
checker's. usage: python sweep_horizon.py  (from tla/)"""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "models"))
import mc, horizon, tlc

KEYS = dict(Cap="cap", Pool="pool", Kp="kp", Ip="ip", Sf="sf", Lam="lam", W="W", M="M", Horizon="horizon", L="L")


def main():
    bad = n = 0
    pts = [p for p in horizon.points() if p["horizon"] == 2 and p["kp"] == 125]
    pts += [dict(p, net="fix", lam=2, ip=250) for p in horizon.points(horizon.GRID_CANARY)
            if p["horizon"] == 2 and p["kp"] == 125]
    for p in pts:
        n += 1
        r = mc.check(horizon.Horizon("s", **p))
        d = dict(NetSpec="TRUE" if p["net"] == "spec" else "FALSE", Bmin=50, Now=1, Ro=50, Rcf=96,
                 Vc=p.get("Vc", 0), UFix="TRUE" if p.get("ufix", True) else "FALSE",
                 Fund="TRUE" if p.get("fund", False) else "FALSE", **{k: p[v] for k, v in KEYS.items()})
        cfg = os.path.join(tlc.META, "Horizon_sweep.cfg")
        os.makedirs(tlc.META, exist_ok=True)
        with open(cfg, "w") as f:
            f.write("SPECIFICATION Spec\nCONSTANTS\n" + "".join(f"  {k} = {v}\n" for k, v in d.items())
                    + "INVARIANTS FiringAtOnceIsBest\nCHECK_DEADLOCK FALSE\n")
        viol, states, err, out = tlc.run1("Horizon", cfg)
        same = (bool(viol) == bool(r.violations)) and not err and (viol or states == r.states)
        bad += 0 if same else 1
        if not same:
            print("DISAGREEMENT", p, viol, states, sorted(r.violations), r.states)
    print(f"Horizon sweep: {n} points, {bad} disagreement(s)")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
