"""Generate VectorsData.tla from yugen-spec vectors/safety.json (the kinds models/vectors.py
checks) and run TLC on Vectors.tla; the run fails unless TLC finds no disagreement and checks
as many vectors as the Python checker. The generator only changes notation (a decimal string
becomes base-10^4 limbs); every rule is computed in Vectors.tla.
usage: python vectors_tla.py  (from tla/)"""
import os, re, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "models"))
import vectors, tlc


def L(x):
    n = int(x)
    out = []
    while n:
        out.append(n % 10000)
        n //= 10000
    return "<<" + ", ".join(map(str, out)) + ">>"


def B(b):
    return "TRUE" if b else "FALSE"


def S(s):
    return '"' + s + '"'


def rec(**kw):
    return "[" + ", ".join(f"{k} |-> {v}" for k, v in kw.items()) + "]"


def seq(xs):
    return "<<" + ", ".join(xs) + ">>"


def gen():
    # Since specification 0.6.0 safety.json holds none of the kinds Vectors.tla computes (their
    # rules are withdrawn); Vectors.tla and VectorsData.tla stay as the record of the 0.5.5 check.
    sys.exit("vectors_tla.py: specification 0.6.0 removed the safety.json kinds that Vectors.tla checks; "
             "nothing to generate (models/README.md, \"Specification 0.6.0\")")
    ver, vs = vectors.load()
    sets = {k: [] for k in ("IRs", "CVMs", "OCs", "BNTs", "FNFs", "EBs", "ETs", "STs", "BSs",
                            "FOs", "FOWs", "FTs", "FBs", "FBTs", "PCTs", "FWs", "FWTs", "WDs", "WTs",
                            "FFs", "FETs", "CRTs", "SCs", "CRRs", "WRs", "WRTs", "MTs")}
    for i, v in enumerate(vs):
        k, nm = v["kind"], S(v.get("name", f"{v['kind']}-{i}"))
        if k == "incentive-region":
            sets["IRs"].append(rec(name=nm, cap=L(v["cap"]), pool=L(v["pool"]), kp=v["outflow_cap_permille"],
                ip=v["outflow_immediate_permille"], sf=v["bounty_freeze_permille"], bmin=L(v["bounty_min"]),
                atclaim=L(v["at_claim"]), sources=L(v["sources"]), unclaimed=L(v["unclaimed"]), lambda_=v["lambda"],
                windows=v["windows"], mw=v["maturity_windows"], q=L(v["q"]), entitlement=L(v["entitlement"]),
                d=L(v["d"]), r1=B(v["r1"]), r2=B(v["r2"]), r3=B(v["r3"]), dominates=B(v["firing_at_once_dominates"])))
        elif k == "canary-value-masking":
            sets["CVMs"].append(rec(name=nm, honest=L(v["honest_value"]), stolen=L(v["stolen"]), sources=L(v["sources"]),
                bf=L(v["balance_at_freeze"]), fao=L(v["fire_at_once"]), oc=L(v["over_claim"]),
                oc0=L(v["over_claim_without_the_note"]), rem=L(v["remainder"]), payoff=L(v["payoff"]),
                payoff0=L(v["payoff_without_the_note"]), beats=B(v["steal_then_fire_beats_firing_at_once"]),
                beats0=B(v["steal_then_fire_beats_firing_at_once_without_the_note"])))
        elif k == "over-claim":
            sets["OCs"].append(rec(name=nm, face=L(v["total_face"]), bf=L(v["balance_at_freeze"]),
                unspent=B(v["funded_note_unspent"]), oc=L(v["over_claim"]), oc0=L(v["over_claim_without_the_note"])))
        elif k == "bounty-netting-trace":
            sets["BNTs"].append(rec(name=nm, pool=L(v["pool"]), stolen=L(v["stolen"]), sources=L(v["sources"]),
                atclaim=L(v["at_claim"]), lambda_=v["lambda"], e0=L(v["entitlement_at_once"]),
                e1=L(v["entitlement_after_theft"]), oc=L(v["measured_over_claim"]), fao=L(v["fire_at_once"]),
                payoff=L(v["payoff"]), payoff3=L(v["payoff_0_3_3"]), beats=B(v["steal_then_fire_beats_firing_at_once"]),
                beats3=B(v["steal_then_fire_beats_firing_at_once_0_3_3"])))
        elif k == "funded-note-firing":
            ops = [s["op"] for s in v["steps"]]
            assert ops == ["activation", "deposit", "funded-note-spend"], ops
            st = v["steps"]
            sets["FNFs"].append(rec(name=nm, new=B(v["rule"] == "0.3.4"), dep=L(st[1]["amount"]),
                bact=L(v["balance_at_activation"]), bals=seq([L(s["balance"]) for s in st]),
                notes=seq([L(s["notes"]) for s in st]), outn=L(st[2]["output_note"]),
                cutoff=v["cutoff"], freeze=v["freeze_height"],
                claims=seq([seq([L(c[0]), str(c[1]), B(c[2])]) for c in v["claims"]]),
                paid=seq([L(p) for p in v["paid"]]), rest=L(v["rest"]), loss=L(v["alice_loss"]),
                holds=B(v["pool_holds_every_note"])))
        elif k == "extraction-bound":
            sets["EBs"].append(rec(name=nm, a=v["a"], e=v["e"], phi=L(v["phi"]), fund=B(v["funded_note_fired"]),
                bound=L(v["bound"]), bound3=L(v["bound_0_3_3"]), bk=L(v["single_window_k_bound"]),
                bound4=L(v["bound_0_3_4"]), feeterm=L(v["fee_term"]),
                elast=-1 if v["e_last_matured"] is None else v["e_last_matured"], em=v["e_m"]))
        elif k == "extraction-trace":
            code = {"withdraw": 1, "spend-matured": 2, "funded-note-spend": 3}
            steps = [seq([str(code[s["op"]]), str(s["h"]), L(s["amount"]), S(s.get("class", ""))]) for s in v["steps"]]
            sets["ETs"].append(rec(name=nm, a=v["a"], e=v["e"], steps=seq(steps), ext=L(v["extracted"]),
                bound=L(v["bound"]), bound3=L(v["bound_0_3_3"]), elast=v["e_last_matured"],
                wb=B(v["within_bound"]), wb3=B(v["within_bound_0_3_3"])))
        elif k == "fee-outflow":
            sets["FOs"].append(rec(name=nm, fees=L(v["fees"]), owed=seq([L(x) for x in v["owed"]]), k=L(v["k"]),
                kf=L(v["kf"]), kfb=L(v["kf_block"]), rs=L(v["reserve_share"]), x=L(v["income"]),
                p=L(v["paid"]), hosts=seq([L(x) for x in v["hosts"]]), miner=L(v["miner"]),
                over=L(v["over_budget"]), af=L(v["af_block"]), base=L(v["base"]), ex=L(v["excess"]),
                g0=L(v["g_before"]), g1=L(v["g_after"])))
        elif k == "fee-outflow-window":
            fob = lambda f: -1 if v[f] is None else v[f]
            sets["FOWs"].append(rec(name=nm, blocks=v["blocks"], fees=L(v["fees_per_block"]), k=L(v["k"]),
                nt=v["transfers_per_block"], fee=L(v["fee_per_transfer"]),
                kf=L(v["kf"]), kfb=L(v["kf_block"]), first=fob("first_block_over_budget"), paid=L(v["paid_in_window"]),
                rsv=L(v["to_reserve_over_budget"]), first4=fob("first_block_over_budget_0_4"),
                paid4=L(v["paid_in_window_0_4"]), af=L(v["af_block"]), exw=L(v["excess_in_window"]),
                first41=fob("first_block_over_budget_0_4_1"), paid41=L(v["paid_in_window_0_4_1"])))
        elif k == "fee-outflow-trace":
            steps = [seq([str(s["h"]), str(s["withdraw"]), S(s["class"]), str(s["fee_to_forger"]),
                          str(s["fee_to_reserve"])]) for s in v["steps"]]
            sets["FTs"].append(rec(name=nm, k=v["k"], ks=v["ks"], kf=-1 if v["kf"] is None else v["kf"],
                perblock=B(v["rule"] == "0.4.1"), kfb=v.get("kf_block", 0),
                tau=v["tau"], m=v["maturity"], wn=v["window_blocks"], freeze=v["freeze_at"], steps=seq(steps),
                ext=v["extracted"], voided=v["voided"], rsv=v["to_reserve"], wcap=v["window_cap"],
                within=B(v["within_window_cap"])))
        elif k == "fee-budget":
            sets["FBs"].append(rec(name=S(f"fee-budget-{v['cap']}"), cap=L(v["cap"]), permille=v["permille"], k=L(v["k"]),
                kf=L(v["kf"]), kfb=L(v["kf_block"]), wmax=L(v["window_paid_at_most"]), rate=L(v["forger_rate_per_window"]),
                n1=v["most_transfers_within_budget_at_base_fee"], n8=v["most_transfers_within_budget_at_8_base_fee"],
                af=L(v["af_block"]), ep=v["excess_permille"], wex=L(v["window_excess_at_most"]),
                f1=v["most_transfers_paid_in_full_at_base_fee"], f8=v["most_transfers_paid_in_full_at_8_base_fee"]))
        elif k == "fee-fill":
            sets["FFs"].append(rec(name=S(f"fee-fill-{v['fill_percent']}"), pct=v["fill_percent"], fees=L(v["fees"]),
                x=L(v["income"]), p=L(v["paid"]), p41=L(v["paid_0_4_1"]), kfb=L(v["kf_block"]), af=L(v["af_block"]),
                pm=v["paid_permille_of_income"]))
        elif k == "fee-excess-trace":
            steps = [seq([str(t["withdraw"]), S(t["withdrawal"]), str(t["income"]), str(t["base"]), str(t["excess"]),
                          str(t["paid"]), str(t["to_reserve"]), str(t["g_after"])]) for t in v["steps"]]
            sets["FETs"].append(rec(name=S(v["name"] + "-" + v["rule"]), new=B(v["rule"] == "0.4.2"), k=v["k"],
                kfb=v["kf_block"], af=v["af_block"], steps=seq(steps)))
        elif k == "canary-release-trace":
            rc = {"0.4.2": 0, "release-rule-not-followed": 1, "anchor-height-floor": 2}[v["rule"]]
            steps = []
            for t in v["steps"]:
                up = t["op"] == "upgrade"
                steps.append(rec(up=B(up), h=t["h"], sys=S(t.get("system", "")), anchor=t.get("anchor", 0),
                    cb=t.get("claim_branch", 0), fresh=B(t.get("fresh", False)), nb=t.get("new_branch", 0),
                    clear=seq([B(x) for x in t.get("clear", [False, False])]), result=S(t["result"]),
                    br=t["branch_after"], stand=seq([B(x) for x in t["standing_after"]]), end=t["pause_end_after"],
                    frozen=B(t["frozen_after"])))
            sets["CRTs"].append(rec(name=S(v["name"] + "-" + v["rule"]), rule=rc, w=v["window"], pb=v["pause_blocks"],
                br0=v["initial_branch"], steps=seq(steps)))
        elif k == "maturity-trigger":
            runs = [rec(a=a, b=b, c=L(c), e=L(e), d=L(d)) for a, b, c, e, d in v["runs"]]
            outs = []
            for o in v["outputs"]:
                sv = o["created_by"] == "served"
                outs.append(rec(h=o["h"], bs=L(o["b_start"]), t=L(o["trigger"]), m=o["blocks"], t42=L(o["trigger_0_4_2"]),
                    m42=o["blocks_0_4_2"], tow=L(o["trigger_own_block"]), mow=o["blocks_own_block"], served=B(sv),
                    q=o.get("queued_at", 0), bq=L(o.get("b_start_when_queued", 0)),
                    tq=L(o.get("trigger_if_created_when_queued", 0)), mq=o.get("blocks_if_created_when_queued", 0)))
            sets["MTs"].append(rec(name=nm, w=v["window"], p=v["permille"], m=v["exit_maturity"], b0=L(v["b0"]),
                runs=seq(runs), outs=seq(outs)))
        elif k == "system-canaries":
            sets["SCs"].append(rec(name=nm, steps=seq([seq([S(t["op"]), S(t["result"])]) for t in v["steps"]])))
        elif k == "canary-reserve-rearm":
            steps = [rec(op=S(t["op"]), amt=L(t["amount"]), res=S("none" if t["result"] is None else "some"),
                         r=L(t["result"] or 0), bal=L(t["balance"]), unf=t["unfired"], free=L(t["free"])) for t in v["steps"]]
            sets["CRRs"].append(rec(name=S("canary-reserve-rearm"), bac=L(v["at_claim"]), init=L(v["init"]), steps=seq(steps)))
        elif k == "fee-budget-trace":
            sets["FBTs"].append(rec(name=S(v["name"] + "-" + v["rule"]), new=B(v["rule"] == "0.4.1"), units=B(v["units"]),
                blocks=v["blocks"], kf=L(v["kf"]), kfb=L(v["kf_block"]), hon=L(v["honest_income_per_block"]),
                own=L(v["own_income_block_0"]), p0=L(v["paid_block_0"]), after=L(v["paid_blocks_after_0"]),
                short=v["blocks_short"], every=B(v["every_miner_paid_its_share"])))
        elif k == "pause-canary-trace":
            steps = [seq([S(s["op"]), str(s["h"]), B(s["accepted"]), str(s["end"]), str(s["cool_end"])]) for s in v["steps"]]
            sets["PCTs"].append(rec(name=S(v["name"] + "-" + v["rule"]), new=B(v["rule"] == "0.4.1"),
                pb=v["pause_blocks"], c=v["cooldown"], steps=seq(steps)))
        elif k == "settlement":
            sets["STs"].append(rec(name=nm, bal=L(v["balance"]), cutoff=v["cutoff"],
                claims=seq([seq([L(c[0]), str(c[1]), B(c[2])]) for c in v["claims"]]),
                paid=seq([L(p) for p in v["paid"]]), rest=L(v["rest"]), oc=L(v["over_claim"]),
                bc=seq([L(x) for x in v["bounty_claims"]]), bounty=seq([L(x) for x in v["bounty"]]),
                outside=L(v["outside"]), lambda_=v["lambda"]))
        elif k == "bounty-shares":
            sets["BSs"].append(rec(name=S(f"bounty-shares-{i}"), claims=seq([L(x) for x in v["claims"]]),
                oc=L(v["over_claim"]), lambda_=v["lambda"], avail=L(v["available"]), paid=seq([L(x) for x in v["paid"]])))
    aver, avs = vectors.load_anchor()
    for i, v in enumerate(avs):
        k = v["kind"]
        if k == "forgery-window":
            sets["FWs"].append(rec(name=S(f"forgery-window-{i}"), wa=v["anchor_window"], d=v["reorg_depth"],
                dmax=v["reorg_depth_max"], hb=v["honest_blocks"]))
        elif k == "forgery-window-trace":
            sets["FWTs"].append(rec(name=S(v["name"]), anchor=v["anchor"], wa=v["anchor_window"], d=v["reorg_depth"],
                fork=v["fork_after"], fat=v["forgery_at"], att=seq([str(x) for x in v["attacker_blocks"]]),
                hon=seq([str(x) for x in v["honest_blocks_before_release"]]), t=v["honest_blocks_of_time"],
                t0=v["honest_blocks_of_time_without_reorganisation"]))
        elif k == "wallet-dropped":
            hx = lambda f: S(v[f] or "")
            sets["WDs"].append(rec(name=S(v["name"]), ha=v["anchor_height"], tip=v["tip"], onchain=B(v["on_chain"]),
                mp=B(v["mempool_holds_it"]), hc=hx("chain_block_hash_at_anchor"), hk=hx("committed_block_hash"),
                dropped=B(v["dropped"]), droppedmp=B(v["dropped_by_mempool_reading"]), resub=B(v["resubmit"])))
        elif k == "wallet-remake":
            made = [rec(ha=t["anchor_height"], onchain=B(t["on_chain"]), hc=S(t["chain_block_hash_at_anchor"] or ""),
                        hk=S(t["committed_block_hash"])) for t in v["made"]]
            sets["WRs"].append(rec(name=S(v["name"]), tip=v["tip"], made=seq(made), dropped=seq([B(x) for x in v["dropped"]]),
                remake=B(v["remake"]), anyd=B(v["remake_if_any_dropped"])))
        elif k == "wallet-remake-transfers":
            made = [rec(ha=t["anchor_height"], onchain=B(t["on_chain"]), hc=S(t["chain_block_hash_at_anchor"] or ""),
                        hk=S(t["committed_block_hash"]), nf=S(t["nf_1"])) for t in v["made"]]
            sets["WRTs"].append(rec(name=S(v["name"]), tip=v["tip"], made=seq(made),
                remake=seq([S(x) for x in v["remake"]]), pay=B(v["remake_payment_reading"])))
    wver, ws = vectors.load_weight()
    for v in ws:
        txs = seq([seq([S(t["kind"]), str(t["bytes"]), seq([str(p) for p in t["proofs"]])]) for t in v["txs"]])
        sets["WTs"].append(rec(name=S(v["name"]), leafsize=B(v["kind"] == "leaf-size"), overhead=v["overhead"],
            txs=txs, result=S(v["result"]), r34=S(v.get("result_0_3_4", "")), r33=S(v.get("result_0_3_3", "")),
            reserve=v.get("leaf_reserve", 0)))
    body = "\n".join(f"{k} == {{\n  " + ",\n  ".join(xs) + "}" if xs else f"{k} == {{}}" for k, xs in sets.items())
    body = body.replace("lambda_ |->", "lambda |->")
    with open(os.path.join(HERE, "VectorsData.tla"), "w") as f:
        f.write(f"---- MODULE VectorsData ----\n\\* generated by vectors_tla.py from yugen-spec {ver} vectors/safety.json and anchor.json\n"
                f"EXTENDS Integers, Sequences\n{body}\n====\n")
    with open(os.path.join(HERE, "Vectors.cfg"), "w") as f:
        f.write("INIT Init\nNEXT Next\nINVARIANT NoDisagreement\nCHECK_DEADLOCK FALSE\n")
    return len(vs) + len(avs) + len(ws)


def main():
    n = gen()
    viol, states, err, out = tlc.run1("Vectors", "Vectors.cfg")
    m = re.search(r'<<"vectors", (\d+), "disagreements", (.*)>>', out)
    ok = m and int(m.group(1)) == n and m.group(2).strip() == "{}" and not viol and not err
    print(f"[{'ok' if ok else 'DISAGREEMENT'}] TLC Vectors: {m.group(1) if m else '?'} of {n} vectors; "
          f"disagreements {m.group(2) if m else '?'}")
    if not ok:
        print(out[-3000:])
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
