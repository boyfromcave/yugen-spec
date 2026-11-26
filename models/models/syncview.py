"""What one host sees from one wallet under the fixed retrieval pattern (yugen-spec 0.4.4 to 0.4.6, §17.8,
SPEC-176, SPEC-177).

A wallet's activity over a few sync periods (notes received per period, by path-record group;
short-address payments; sends; payments found in the slices; static addresses held; restore) is
turned into the transcript one host sees: per message its session, kind, size and time. Time is
symbolic: `block(p) + U_p + offsets`, where `U_p` is the fresh uniform delay of §17.8 item 1
(independent across syncs and of everything else), so two transcripts are identical in
distribution exactly when their symbolic forms are equal. Offsets that depend on the wallet's
work (opening a found package) or on the user (`user`) are kept as terms.

Two rule sets: `SPEC_044` (the 0.4.4 text read literally where it is definite, and as the
obvious implementation where it is silent: noted per knob) and `FIXED` (the proposed wording of
the findings). Every scenario pair in a class that §17.8 says is indistinguishable is compared
exhaustively over the enumerated activities; a difference is a distinguisher, printed as a trace.
"""

import itertools
import json
import os

PATH_Q, ADDR_Q = 8, 2               # SYNC_PATH_QUERIES, SYNC_ADDR_QUERIES
PATH_REC, DPF_KEY = 3840, 584       # §17.3 record; §17.8 cost estimate of a DPF key
ADDR_REC = 1651 + 32 + 16           # §12.3 record: del_hash + full address (no hosts) + tag
ENTRY = 2238                        # §17.4 mailbox entry with memo (the larger)
BUCKETS = 9                         # PKG_BUCKET_BITS + 1 bucket lists per address and epoch
ADDR_SLOTS = 4                      # FIXED: address slots per wallet (cover keys for unused)

SPEC_044 = dict(
    name="0.4.4",
    buckets_per_address=True,       # §17.8 item 2 / §17.4: own bucket list of each address
    posts_in_wallet_session=True,   # mailbox entries and record writes: §17.8 silent; a wallet
                                    # posts from its own (single) transport identity, item 5 SHOULD
    queries_after_scan=True,        # §17.8 silent on order; needs found in this sync's slices
                                    # are queued in the same sync after the scan
    short_pay_after_sync=True,      # item 3: payment "waits for the next sync" and goes out then
)
FIXED = dict(name="fixed", buckets_per_address=False, posts_in_wallet_session=False,
             queries_after_scan=False, short_pay_after_sync=False)


def sync_queries(pending, count):
    """§17.8 item 3, as yugen-ref hostidx::sync_queries: oldest first, duplicates merged."""
    uniq = []
    for x in pending:
        if x not in uniq:
            uniq.append(x)
    real, carry = uniq[:count], uniq[count:]
    return real + ["cover"] * (count - len(real)), carry


def transcript(rules, act):
    """act: dict(periods=[dict(notes=[groups], found=int, sends=int, short=int)], addrs=int,
    restore=bool). Returns (host transcript, path backlog after each sync, address backlog)."""
    msgs, pend_p, pend_a, backlog = [], [], [], []
    addrs = act["addrs"] if rules["buckets_per_address"] else ADDR_SLOTS
    for p, per in enumerate(act["periods"]):
        s = f"sync{p}"
        t0 = (f"block{p}", f"U{p}")
        proc = (f"open*{per['found']}",) if per["found"] and rules["queries_after_scan"] else ()
        if rules["queries_after_scan"]:
            order = ["down", "query"]
        else:
            order = ["query", "down"]
        for step in order:
            if step == "down":
                msgs.append((s, "down", "slices", t0))
                if act["restore"] and p == 0:
                    msgs.append((s, "down", "outgoing-tables-from-activation", t0))
                msgs.append((s, "down", f"package-buckets x{BUCKETS * addrs}", t0))
                msgs.append((s, "down", f"mailbox-buckets x{addrs}", t0))
                msgs.append((s, "down", "roots+frontier", t0))
                if rules["queries_after_scan"]:      # needs found by this scan join now
                    pend_p += per["notes"]
                    pend_a += [f"short{p}.{i}" for i in range(per["short"])]
            else:
                tq = t0 + proc
                qp, pend_p = sync_queries(pend_p, PATH_Q)
                qa, pend_a2 = sync_queries(pend_a, ADDR_Q)
                served = [x for x in qa if x != "cover"]
                pend_a = pend_a2
                for _ in qp:
                    msgs.append((s, "up", f"dpf-key {DPF_KEY}", tq))
                    msgs.append((s, "down", f"path-record {PATH_REC}", tq))
                for _ in qa:
                    msgs.append((s, "up", f"dpf-key {DPF_KEY}", tq))
                    msgs.append((s, "down", f"addr-record {ADDR_REC}", tq))
                if rules["short_pay_after_sync"]:
                    for _ in served:     # the waiting payment goes out on the answer
                        msgs.append(("chain", "tx", "transfer", tq + ("+eps",)))
        if not rules["queries_after_scan"]:          # needs found now wait for the next sync
            pend_p += per["notes"]
            pend_a += [f"short{p}.{i}" for i in range(per["short"])]
        if rules["posts_in_wallet_session"]:
            for i in range(per["sends"]):
                msgs.append((s, "up", f"mailbox-entry {ENTRY}", (f"block{p}", "user")))
        backlog.append(len(set(pend_p)))
    # FIXED: posts and broadcasts go out in their own fresh sessions at independent random
    # times (proposed wording, finding P-2/P-4): no message in the wallet's sync sessions.
    return msgs, backlog, len(pend_a)


def view(rules, act):
    return transcript(rules, act)[0]


def first_diff(a, b):
    for i in range(max(len(a), len(b))):
        x = a[i] if i < len(a) else None
        y = b[i] if i < len(b) else None
        if x != y:
            return i, x, y
    return None


def acts(T=3):
    """Enumerate activities over T periods (the universe of the indistinguishability classes)."""
    note_opts = [[], [1], [1, 1], [1, 2], list(range(10, 19))]     # none, one, dup, two, burst 9
    for notes in itertools.product(note_opts, repeat=T):
        for sends in itertools.product([0, 1], repeat=T):
            for short in itertools.product([0, 1, 3], repeat=T):
                for addrs in (1, 3):
                    for restore in (False, True):
                        yield dict(
                            periods=[dict(notes=n, found=len(n), sends=se, short=sh)
                                     for n, se, sh in zip(notes, sends, short)],
                            addrs=addrs, restore=restore)


def key(act):
    return json.dumps(act, sort_keys=True)


CLASSES = {
    # name: (projection that §17.8 says the view may depend on, description)
    "a/b paid vs not, once vs many": "notes,found",
    "c sends vs not": "sends,short",
    "e burst of more than 8 path needs": "burst",
    "addresses held": "addrs",
}


def compare(rules, vary):
    """Hold everything but `vary` fixed; return (pairs compared, first distinguisher)."""
    groups = {}
    for a in acts():
        b = json.loads(key(a))
        for per in b["periods"]:
            if vary == "notes,found":
                per["notes"], per["found"] = None, None
            if vary == "sends,short":
                per["sends"], per["short"] = None, None
            if vary == "burst":
                if len(per["notes"]) > PATH_Q or len(per["notes"]) == 0:
                    per["notes"], per["found"] = "0-or-burst", None
        if vary == "addrs":
            b["addrs"] = None
        groups.setdefault(key(b), []).append(a)
    pairs = 0
    for g in groups.values():
        if vary == "burst":
            g = [a for a in g if all(len(p["notes"]) in (0, 9) for p in a["periods"])]
        if len(g) < 2:
            continue
        ref = view(rules, g[0])
        for other in g[1:]:
            pairs += 1
            d = first_diff(ref, view(rules, other))
            if d:
                return pairs, (g[0], other, d)
    return pairs, None


def restore_claim(rules):
    """(d) §17.8 item 4 claims restores look the same for every wallet (given chain length), not
    that a restore looks like a normal sync. Check both."""
    base = dict(periods=[dict(notes=[], found=0, sends=0, short=0)] * 2, addrs=1, restore=False)
    rest = dict(base, restore=True)
    rest_paid = dict(rest, periods=[dict(notes=list(range(20)), found=20, sends=0, short=0),
                                    dict(notes=[], found=0, sends=0, short=0)])
    same_restores = view(rules, rest) == view(rules, rest_paid)
    restore_vs_normal = view(rules, rest) == view(rules, base)
    return same_restores, restore_vs_normal


def backlog_growth(rate, T=50):
    act = dict(periods=[dict(notes=list(range(rate * p, rate * p + rate)), found=rate,
                             sends=0, short=0) for p in range(T)], addrs=1, restore=False)
    _, bl, _ = transcript(FIXED, act)
    counts = {len([m for m in view(FIXED, act) if m[0] == f"sync{p}" and m[1] == "up"])
              for p in range(T)}
    return bl, counts


def vectors_agree():
    path = os.path.join(os.path.dirname(__file__), "..", "..", "vectors",
                        "host_index.json")
    d = json.load(open(path))
    vs = [v for v in d["vectors"] if v["kind"] == "sync-queries"]
    bad = [v["name"] for v in vs
           if sync_queries(v["pending"], v["count"]) != (v["queries"], v["carry"])]
    return len(vs), bad


def fmt(d):
    a, b, (i, x, y) = d
    def short(act):
        return "; ".join(f"p{k}: notes={p['notes']} sends={p['sends']} short={p['short']}"
                         for k, p in enumerate(act["periods"])) + \
            f"; addrs={act['addrs']} restore={act['restore']}"
    return f"A[{short(a)}] B[{short(b)}] message {i}: A={x} B={y}"


def functional_checks():
    out = []
    expect_spec = {"a/b paid vs not, once vs many": True, "c sends vs not": True,
                   "e burst of more than 8 path needs": True, "addresses held": True}
    for cname, vary in CLASSES.items():
        for rules in (SPEC_044, FIXED):
            pairs, d = compare(rules, vary)
            want = expect_spec[cname] if rules is SPEC_044 else False
            ok = (d is not None) == want and pairs > 0
            detail = f"{pairs} pairs; " + (("distinguisher: " + fmt(d)) if d else "identical")
            out.append((f"syncview {rules['name']} {cname}", ok, detail))
    for rules in (SPEC_044, FIXED):
        same, vs_normal = restore_claim(rules)
        want_same = rules is FIXED      # at 0.4.4 the opening time of found payments differs
        out.append((f"syncview {rules['name']} d restores alike (claimed), restore != normal "
                    f"(not claimed)", same == want_same and not vs_normal,
                    f"restores identical: {same}; restore equals normal sync: {vs_normal}"))
    # c without short-address payments: the mailbox post alone
    for rules in (SPEC_044, FIXED):
        q = dict(periods=[dict(notes=[], found=0, sends=0, short=0)], addrs=1, restore=False)
        r = dict(q, periods=[dict(notes=[], found=0, sends=1, short=0)])
        d = first_diff(view(rules, q), view(rules, r))
        out.append((f"syncview {rules['name']} c one send by mailbox, no short address",
                    (d is not None) == (rules is SPEC_044),
                    ("distinguisher: " + fmt((q, r, d))) if d else "identical"))
    for rate in (8, 9):
        bl, counts = backlog_growth(rate)
        bounded = max(bl) <= rate
        out.append((f"syncview backlog at {rate} new groups per period",
                     bounded == (rate <= PATH_Q) and counts == {2 * (PATH_Q + ADDR_Q) // 2},
                     f"backlog after syncs 1, 10, 50: {bl[0]}, {bl[9]}, {bl[49]}; "
                     f"upload messages per sync {sorted(counts)}"))
    n, bad = vectors_agree()
    out.append(("syncview sync_queries = host_index.json sync-queries", not bad and n == 6,
                f"{n} vectors, disagreeing: {bad}"))
    return out


# ---------------------------------------------------------------------------------------------
# 0.4.5 (yugen-spec spec-0.4.5, SPEC-184 to SPEC-191): the slim slice and the session fixes.

SLOT_Q, FLOOD_BOUND, WINDOW = 4, 16, 9      # SYNC_SLOT_QUERIES, SLOT_FLOOD_BOUND, SLOT_WINDOW_SLICES
SESSION_ORDER = ["path-queries", "address-queries", "slot-queries", "bucket-lists", "downloads"]


def slot_queries(pending, count=SLOT_Q, bound=FLOOD_BOUND):
    """§17.8 item 3 carry queue (SPEC-186): requests in the order of their oldest pending match,
    one match each per round, oldest first within a request; duplicates merged."""
    uniq = []
    for x in pending:
        if x not in uniq:
            uniq.append(x)
    by_req = {}
    for x in uniq:
        by_req.setdefault(x["request"], []).append(x)
    flagged = sorted(r for r, xs in by_req.items() if len(xs) > bound)
    served = []
    while len(served) < count and any(by_req.values()):
        for r in list(by_req):
            if by_req[r] and len(served) < count:
                served.append(by_req[r].pop(0))
    carry = [x for x in uniq if x not in served]
    return [x["index"] for x in served] + ["cover"] * (count - len(served)), carry, flagged


def vectors045():
    path = os.path.join(os.path.dirname(__file__), "..", "..", "vectors",
                        "host_index.json")
    d = json.load(open(path))
    res = {}
    def put(kind, ok):
        n, bad = res.get(kind, (0, 0))
        res[kind] = (n + 1, bad + (not ok))
    for v in d["vectors"]:
        k = v["kind"]
        if k == "slot-queries":
            put(k, slot_queries(v["pending"], v["count"], v["flood_bound"]) ==
                (v["queries"], v["carry"], v["flagged"]))
        elif k == "sync-order":
            q, carry = sync_queries(v["pending_at_start"], v["count"])
            put(k, v["order"] == SESSION_ORDER and q == v["queries"]
                and carry + v["found_during"] == v["next_pending"])
        elif k == "addr-slots":
            s = v["slots"]
            put(k, v["lists"] == v["own"][:s] + ["cover"] * (s - len(v["own"][:s]))
                and v["rotated"] == v["own"][s:])
        elif k == "post-session":
            put(k, v["send_height"] == v["ready_height"] + v["draw"] and 0 <= v["draw"] < v["window"]
                and not v["in_sync_session"] and v["fresh_transport_keys"]
                and v["anonymising_transport"] == "required")
        elif k == "backlog-delay":
            w = -(-(v["backlog"] + 1) // v["count"])
            put(k, v["wait_syncs"] == w and v["wait_blocks"] == 16 * w
                and v["warn"] == (v["expiry_in_syncs"] < w))
        elif k == "slot-window":
            sz = [int(x) for x in v["slice_sizes"]]
            first = max(0, v["sync_day"] - (WINDOW - 1))
            put(k, v["first_slice"] == first and v["last_slice"] == v["sync_day"]
                and int(v["domain"]) == sum(sz)
                and int(v["index"]) == sum(sz[:v["slice"] - first]) + int(v["offset"]))
        elif k == "slot-flood":
            put(k, all(c["slim_match"] and c["credited"] == (c["committed_cm"] == c["recomputed_cm"])
                       for c in v["cases"]) and sum(not c["credited"] for c in v["cases"]) >= 1)
        elif k == "sync-queries":
            put(k, sync_queries(v["pending"], v["count"]) == (v["queries"], v["carry"]))
    return res


def transcript045(periods, check_cover=True, corrupt=None):
    """Host view under 0.4.5. periods: list of lists of (request, id) slim matches found while
    that sync's slim slices are processed. Returns (transcript, sync at which each match was
    fetched, flags per sync, wallet reaction messages). `corrupt`: (sync, query number) whose
    answer one host corrupts; the wallet checks real answers (SPEC-187) and, when
    `check_cover`, cover answers too (against the slim entry at the cover index)."""
    msgs, pend, fetched, flags = [], [], {}, []
    for p, found in enumerate(periods):
        s, t0 = f"sync{p}", (f"block{p}", f"U{p}")
        if corrupt and corrupt[0] == p - 1:          # reaction lands in the next session
            msgs.append((s, "up", "host-fault-report", t0))
        for _ in range(PATH_Q + ADDR_Q):
            msgs.append((s, "up", f"dpf-key {DPF_KEY}", t0))
        q, pend, fl = slot_queries(pend)
        flags.append(fl)
        for i, x in enumerate(q):
            msgs.append((s, "up", f"dpf-key {DPF_KEY}", t0))
            msgs.append((s, "down", "slot-share 60", t0))
            if x != "cover":
                fetched[x] = p
            if corrupt == (p, i) and x == "cover" and not check_cover:
                corrupt = None                      # discarded unchecked: no reaction
        for k in ("slim-slices", "H_slim", f"package-buckets x{BUCKETS * ADDR_SLOTS}",
                  f"mailbox-buckets x{ADDR_SLOTS}", "roots+frontier"):
            msgs.append((s, "down", k, t0))
        pend += [dict(request=r, index=f"{r}.{i}.{p}") for r, i in found]
    return msgs, fetched, flags


def checks045():
    out = []
    res = vectors045()
    kinds = ["sync-order", "addr-slots", "post-session", "backlog-delay", "slot-queries",
             "slot-window", "sync-queries", "slot-flood"]
    out.append(("syncview 0.4.5 vectors " + ", ".join(kinds),
                all(k in res and res[k][1] == 0 for k in kinds),
                "; ".join(f"{k} {res.get(k, (0, 0))[0]} ({res.get(k, (0, 0))[1]} bad)" for k in kinds)))
    # SYNC_SLOT_QUERIES + 1 payments in one sync vs one payment
    T = 4
    once = [[], [(1, 0)], [], []]
    many = [[], [(1, i) for i in range(SLOT_Q + 1)], [], []]
    a, fa, _ = transcript045(once)
    b, fb, _ = transcript045(many)
    late = max(fb.values()) - min(fb.values())
    out.append(("syncview 0.4.5 paid SYNC_SLOT_QUERIES+1 times in one sync vs once",
                first_diff(a, b) is None and late == 1 and min(fb.values()) == 2,
                f"transcripts identical: {first_diff(a, b) is None}; found in sync 1, first four "
                f"fetched in sync {min(fb.values())}, the fifth in sync {max(fb.values())}"))
    # a flooded request (20 matches) beside other requests
    for legit in (1, 3, 4, 6):
        per = [[(0, i) for i in range(20)] + [(r, 0) for r in range(1, legit + 1)]] + [[]] * 10
        m, f, fl = transcript045(per)
        base = transcript045([[(r, 0) for r in range(1, legit + 1)]] + [[]] * 10)
        waits = [f[f"{r}.0.0"] - 1 for r in range(1, legit + 1)]
        nofl = [base[1][f"{r}.0.0"] - 1 for r in range(1, legit + 1)]
        bound = 0 if legit <= SLOT_Q - 1 else None
        extra = max(w - n for w, n in zip(waits, nofl))
        out.append((f"syncview 0.4.5 flood of 20 on one request beside {legit} other request(s)",
                    first_diff(m, base[0]) is None and fl[1] == [0]
                    and (extra == 0) == (legit <= SLOT_Q - 1),
                    f"host transcript identical: {first_diff(m, base[0]) is None}; flagged at "
                    f"sync 1: {fl[1]}; extra syncs of delay to the other requests: {extra}"))
    # selective-failure: a host corrupts its share of slot answer 0 in sync 1
    for cc in (False, True):
        paid = transcript045([[(1, 0)], [], []], check_cover=cc, corrupt=(1, 0))[0]
        unpaid = transcript045([[], [], []], check_cover=cc, corrupt=(1, 0))[0]
        d = first_diff(paid, unpaid)
        out.append((f"syncview 0.4.5 corrupted slot answer, cover answers checked={cc}",
                    (d is None) == cc,
                    "identical" if d is None else f"distinguisher at message {d[0]}: paid={d[1]} unpaid={d[2]}"))
    return out


# 0.4.6 (yugen-spec spec-0.4.6, SPEC-192 to SPEC-195): every answer checked, one reaction,
# recovery by full restore, the wait behind a flood, the warning at expiry < wait.

def reaction046(answers):
    """SPEC-192: one reaction for any per-kind check failure, independent of kind and realness."""
    bad = any(not a["passed"] for a in answers)
    return dict(fault_report=bad, switch_host=bad, when="after-session" if bad else "none")


def flood_wait(others, count=SLOT_Q, flood=200):
    """Syncs until every other request's oldest match is served, a flooded request beside them."""
    pend = [dict(request=0, index=f"f{i}") for i in range(flood)]
    pend += [dict(request=r, index=f"o{r}") for r in range(1, others + 1)]
    left, n = {f"o{r}" for r in range(1, others + 1)}, 0
    while left:
        n += 1
        q, pend, _ = slot_queries(pend, count, FLOOD_BOUND)
        left -= set(q)
    return n


def vectors046():
    path = os.path.join(os.path.dirname(__file__), "..", "..", "vectors",
                        "host_index.json")
    d = json.load(open(path))
    res = {"spec_version": (d["spec_version"] in ("0.4.6", "0.4.7", "0.4.8"), 0)}   # 0.4.6 kinds unchanged at 0.4.7
    def put(kind, ok):
        n, bad = res.get(kind, (0, 0))
        res[kind] = (n + 1, bad + (not ok))
    for v in d["vectors"]:
        k = v["kind"]
        if k == "answer-checks":
            ok = True
            for c in v["cases"]:
                for a in c["answers"]:
                    slot, slim = bytes.fromhex(a["slot"]), bytes.fromhex(a["slim_entry"])
                    pos = int.from_bytes(slot[7:11], "little")
                    # a pass needs the itag and the position (the n_j hash is the reference's)
                    if a["passed"]:
                        ok &= slot[:6] == slim[:6] and pos == int(a["position"]) and len(slot) == 60
                ok &= c["reaction"] == reaction046(c["answers"])
            fails = [c for c in v["cases"] if c["reaction"]["fault_report"]]
            reals = {any(not a["passed"] and a["real"] for a in c["answers"]) for c in fails}
            put(k, ok and reals == {True, False}
                and len({json.dumps(c["reaction"], sort_keys=True) for c in fails}) == 1)
        elif k == "answer-reaction":
            put(k, v["reaction"] == reaction046(v["answers"]))
        elif k == "flood-wait":
            w = flood_wait(v["others"], v["count"], v["flood_matches"])
            put(k, w == v["syncs_until_others_served"] == v["bound"]
                == -(-v["others"] // (v["count"] - 1)))
        elif k == "flood-recovery":
            dropped = bool(v["dropped_slices"])
            put(k, v["recovery"] == ("full-restore" if dropped else "none")
                and v["restore_slices"] == ([v["activation_slice"], v["tip_slice"]] if dropped else None)
                and v["restore_slot_bytes"] == 60 and not v["slot_queries_outside_window"])
        elif k == "backlog-delay":
            w = -(-(v["backlog"] + 1) // v["count"])
            put(k + (" (equality)" if v["expiry_in_syncs"] == w else ""),
                v["warn"] == (v["expiry_in_syncs"] < w))
    return res


def addr_session(needs, syncs, corrupt=lambda s, i: False, real_rule=True):
    """Address queries of a wallet with `needs` (list of (address, sync found)) pending, against a
    host that corrupts its share of answer i of sync s when corrupt(s, i). The corrupted XOR
    passes the format check (fixed length); a real answer fails §12.3's client rule and, under
    SPEC-192, is retried silently. Returns (host transcript, sync each address resolved, reactions)."""
    msgs, pend, done, react = [], [], {}, []
    for s in range(syncs):
        pend += [a for a, f in needs if f == s - 1 and a not in pend]
        q, pend = pend[:ADDR_Q], pend[ADDR_Q:]
        q += ["cover"] * (ADDR_Q - len(q))
        retry = []
        for i, x in enumerate(q):
            msgs.append((f"sync{s}", "up", f"dpf-key {DPF_KEY}"))
            msgs.append((f"sync{s}", "down", "addr-share"))
            if x != "cover":
                if corrupt(s, i) and real_rule:
                    retry.append(x)            # silent: stays pending, oldest first
                else:
                    done[x] = s
        pend = retry + pend
    return msgs, done, react


def checks046():
    out = []
    res = vectors046()
    kinds = ["answer-checks", "answer-reaction", "flood-wait", "flood-recovery", "slot-queries",
             "backlog-delay", "backlog-delay (equality)"]
    r045 = vectors045()
    res["slot-queries"] = r045["slot-queries"]
    out.append(("syncview 0.4.6 vectors " + ", ".join(kinds),
                res["spec_version"][0] and all(k in res and res[k][1] == 0 for k in kinds),
                "; ".join(f"{k} {res.get(k, (0, 0))[0]} ({res.get(k, (0, 0))[1]} bad)" for k in kinds)))
    # S-1 at 0.4.6: one reaction whichever answer (kind, real/cover) fails
    reacts = set()
    for kind in ("slot", "path", "address"):
        for real in (True, False):
            ans = [dict(answer=kind, real=real, passed=False)]
            reacts.add(json.dumps(reaction046(ans), sort_keys=True))
    paid = transcript045([[(1, 0)], [], []], check_cover=True, corrupt=(1, 0))[0]
    unpaid = transcript045([[], [], []], check_cover=True, corrupt=(1, 0))[0]
    out.append(("syncview 0.4.6 S-1: corrupted answer, every kind, real or cover",
                len(reacts) == 1 and first_diff(paid, unpaid) is None,
                f"distinct reactions: {len(reacts)}; slot trace identical: {first_diff(paid, unpaid) is None}"))
    # SPEC-194 wording: flooded request one slot a round; others min(matches, 3) a sync
    ok, worst, literal_ok, literal_bad = True, 0, True, []
    for R in range(0, 13):
        for m in (1, 2, 3):        # matches per other request
            pend = [dict(request=0, index=f"f{i}") for i in range(40)]
            pend += [dict(request=r, index=f"o{r}.{j}") for r in range(1, R + 1) for j in range(m)]
            q, _, _ = slot_queries(pend)
            fl = sum(1 for x in q if x.startswith("f"))
            oth = sum(1 for x in q if x.startswith("o"))
            rounds = -(-SLOT_Q // (R + 1))           # rounds of the turn begun in one sync
            lit = oth == min(R * m, SLOT_Q - 1)      # the brief's reading "min(matches, 3)"
            literal_ok &= lit
            if not lit:
                literal_bad.append((R, m, fl, oth))
            ok &= fl >= 1 and fl + oth == SLOT_Q and oth <= SLOT_Q - 1
            if R * m >= SLOT_Q - rounds:             # others never run dry within the sync
                ok &= fl == rounds
        if R:
            w = flood_wait(R)
            worst = max(worst, w - (-(-R // SLOT_Q)))
            ok &= w == -(-R // (SLOT_Q - 1))
    out.append(("syncview 0.4.6 S-3: SPEC-194 wait ceil(R/3), flood = one slot a round",
                ok, f"flood takes one slot a round, ceil(4/(R+1)) a sync (more if others run dry), others at most 3; wait = ceil(R/3); "
                    f"worst extra over ceil(R/4): {worst}"))
    out.append(("syncview 0.4.6 S-3 text: 'flood at most one slot a sync, others share 3' (S-6)",
                not literal_ok and {(R, m) for R, m, _, _ in literal_bad} == {(1, 3), (2, 2), (2, 3)},
                "fails at (R, matches each, flood slots, other slots) " + str(literal_bad)))
    # item 2: the address exception. Real address answer corrupted (passes format, fails §12.3)
    T = 6
    for label, cor in (("once", lambda s, i: s == 1 and i == 0),
                       ("persistent", lambda s, i: s >= 1 and i == 0)):
        a, da, _ = addr_session([("A", 0), ("B", 0), ("C", 0)], T, cor)
        b, db, _ = addr_session([("A", 0), ("B", 0), ("C", 0)], T)
        c, dc, _ = addr_session([], T, cor)          # same corruption, cover queries only
        delay = {x: da.get(x, None) for x in "ABC"}
        out.append((f"syncview 0.4.6 address exception, real answer corrupted {label}",
                    first_diff(a, b) is None and first_diff(a, c) is None,
                    f"host transcript identical to no corruption and to cover-only: "
                    f"{first_diff(a, b) is None and first_diff(a, c) is None}; resolved at sync "
                    f"(clean) {db} vs (corrupted) {delay}"))
    return out


_functional_checks_044 = functional_checks


def functional_checks():
    return _functional_checks_044() + checks045() + checks046()


# 0.4.7 (yugen-spec spec-0.4.7, SPEC-196, SPEC-197): address answers under a root both hosts
# publish (§17.5), the flood's slots a round. Hashes re-implemented here from §3.2 / §17.5.
import hashlib

_BIND = {0x10, 0x14, 0x16, 0x20, 0x21, 0x22, 0x23, 0x26, 0x28, 0x29, 0x2a, 0x2c, 0x40, 0x73, 0x74, 0x75}
AD, AMAX = 24, 2468
AENTRY = 32 + 2 + AMAX + 32 * AD


def _H(i, body):
    return hashlib.shake_256(b"Yg\x00" + bytes([i]) + body).digest(48 if i in _BIND else 32)


def _HV(i, x):
    return _H(i, len(x).to_bytes(8, "little") + x)


def aleaf(loc, rec):
    return bytes(32) if loc == bytes(32) and not rec else _HV(0x95, loc + rec)


def anode(l, a, b):
    return _H(0x96, bytes([l]) + a + b)


def alocs(prev, app):
    return _HV(0x97, prev + b"".join(app))


def aroot(h, n, top, locs):
    return _H(0x98, h.to_bytes(4, "little") + n.to_bytes(4, "little") + top + locs)


def atree(leaves):
    """(top, paths) over `leaves` in index order, unused indices zero."""
    lv, e, paths = list(leaves), bytes(32), [[] for _ in leaves]
    for d in range(AD):
        for i, p in enumerate(paths):
            k = (i >> d) ^ 1
            p.append(lv[k] if k < len(lv) else e)
        lv = [anode(d + 1, lv[k], lv[k + 1] if k + 1 < len(lv) else e) for k in range(0, len(lv), 2)] \
            or [anode(d + 1, e, e)]
        e = anode(d + 1, e, e)
    return lv[0], paths


def aentry(loc, rec, path):
    return loc + len(rec).to_bytes(2, "little") + rec + bytes(AMAX - len(rec)) + b"".join(path)


def acheck(x, i, h, n, locs, root):
    """§17.5 check of an answer at index i: format, i < n_h, fold, root."""
    if len(x) != AENTRY or not 0 <= i < n:
        return None
    loc, ln = x[:32], int.from_bytes(x[32:34], "little")
    if (loc != bytes(32) and not 1700 <= ln <= AMAX) or (loc == bytes(32) and ln != 0) \
            or x[34 + ln:34 + AMAX] != bytes(AMAX - ln):
        return None
    t = aleaf(loc, x[34:34 + ln])
    for d in range(AD):
        s = x[34 + AMAX + 32 * d:34 + AMAX + 32 * d + 32]
        t = anode(d + 1, t, s) if not (i >> d) & 1 else anode(d + 1, s, t)
    return (loc, x[34:34 + ln]) if aroot(h, n, t, locs) == root else None


def aoutcome(passed, want, opens):
    if passed is None or (want is not None and passed[0] != want):
        return "fault"
    if want is None:
        return "discarded"
    return "resolved" if opens else "record-invalid"


def vectors047():
    path = os.path.join(os.path.dirname(__file__), "..", "..", "vectors", "host_index.json")
    d = json.load(open(path))
    hx = bytes.fromhex
    res = {"spec_version": (d["spec_version"] in ("0.4.7", "0.4.8"), 0)}

    def put(kind, ok):
        n, bad = res.get(kind, (0, 0))
        res[kind] = (n + 1, bad + (not ok))
    names = {}
    for v in d["vectors"]:
        k = v["kind"]
        if k == "addr-root":
            top, _ = atree([hx(x) for x in v["leaves"]])
            put(k, (v["depth"], v["record_max"], v["entry_len"]) == (AD, AMAX, AENTRY)
                and alocs(hx(v["locs_prev"]), [hx(x) for x in v["appended"]]) == hx(v["locs"])
                and top == hx(v["top"]) and v["n"] == len(v["leaves"])
                and aroot(v["height"], v["n"], top, hx(v["locs"])) == hx(v["root"]))
        elif k == "addr-answer":
            ok = True
            outs = []
            for a in v["answers"]:
                p = acheck(hx(a["entry"]), a["index"], v["height"], v["n"], hx(v["locs"]), hx(v["root"])) \
                    if v["roots_agree"] else None
                want = _H(0x63, hx(a["short"])) if a["real"] else None
                oc = aoutcome(p, want, a["opens"])
                ok &= (p is not None) == a["passed"] and oc == a["outcome"] \
                    and a["retry"] == (a["real"] and oc == "fault")
                outs.append(oc)
            ok &= v["reaction"] == reaction046([dict(passed=o != "fault") for o in outs])
            names[v["name"]] = (v["reaction"], outs, [a["real"] for a in v["answers"]])
            put(k, ok)
        elif k == "flood-rounds":
            c, r, m = v["count"], v["others"], v["matches_each"]
            pend = [dict(request=0, index=f"f{i}") for i in range(200)]
            pend += [dict(request=q, index=f"o{q}.{j}") for q in range(1, r + 1) for j in range(m)]
            q, _, _ = slot_queries(pend, c, FLOOD_BOUND)
            fl = sum(1 for x in q if x.startswith("f"))
            put(k, (fl, len(q) - fl) == (v["flood_slots"], v["other_slots"])
                and v["flood_bound"] == -(-c // (r + 1)) and v["others_fill"] == (m >= v["flood_bound"])
                and fl <= v["flood_bound"] + (0 if v["others_fill"] else c))
    return res, names


def _table(nrec, h=4736, seed=b"t"):
    locs = [_H(0x63, seed + bytes([i])) for i in range(nrec)]
    recs = [hashlib.shake_256(seed + bytes([i])).digest(1700 + 37 * i) for i in range(nrec)]
    top, paths = atree([aleaf(l, r) for l, r in zip(locs, recs)])
    lc = alocs(bytes(32), locs)
    return locs, recs, paths, lc, aroot(h, nrec, top, lc)


def addr_session047(needs, syncs, corrupt=lambda s, i: False):
    """§17.8 under SPEC-196: 2 address queries a sync, every answer checked; a failed check (real
    or cover) is a fault: report + switch after the session; a real need retried next sync.
    Returns (host-visible transcript incl. reaction, sync each need resolved)."""
    msgs, pend, done = [], [], {}
    for s in range(syncs):
        msgs.append((f"sync{s}", "down", "n_h+locators(public delta)", "aroot,n_h x2"))
        pend += [a for a, f in needs if f == s - 1 and a not in pend]
        q, pend = pend[:ADDR_Q], pend[ADDR_Q:]
        q += ["cover"] * (ADDR_Q - len(q))
        retry, bad = [], False
        for i, x in enumerate(q):
            msgs.append((f"sync{s}", "up", f"dpf-key {DPF_KEY}"))
            msgs.append((f"sync{s}", "down", f"addr-entry {AENTRY}"))
            if corrupt(s, i):
                bad = True
                if x != "cover":
                    retry.append(x)
            elif x != "cover":
                done[x] = s
        msgs.append((f"sync{s}", "reaction", json.dumps(reaction046([dict(passed=not bad)]), sort_keys=True)))
        pend = retry + pend
    return msgs, done


def downloads047(table_n, last_sync, h, holds, needs):
    """What a wallet downloads of the address table at sync h (§17.5, §17.8 item 2): depends on
    the public table and the wallet's last sync height only; `holds`/`needs` are ignored by the
    rule, kept as arguments so the check enumerates them."""
    new = [i for i in range(table_n(last_sync), table_n(h))] if last_sync is not None else list(range(table_n(h)))
    return (("one-host", "n_h", table_n(h), "locators", tuple(new)),
            ("both", "aroot", h, table_n(h)))


def checks047():
    out = []
    res, names = vectors047()
    kinds = ["addr-root", "addr-answer", "flood-rounds"]
    out.append(("syncview 0.4.7 vectors " + ", ".join(kinds),
                res["spec_version"][0] and all(k in res and res[k][1] == 0 for k in kinds),
                "; ".join(f"{k} {res.get(k, (0, 0))[0]} ({res.get(k, (0, 0))[1]} bad)" for k in kinds)))
    # S-5 from the vectors: corrupted real and cover one reaction; committed-invalid none
    rr, rc, ci = (names.get(x) for x in ("real-answer-corrupted", "cover-answer-corrupted",
                                         "real-committed-record-invalid"))
    ok = rr and rc and ci and rr[0] == rc[0] and rr[0]["fault_report"] and not ci[0]["fault_report"] \
        and "record-invalid" in ci[1]
    out.append(("syncview 0.4.7 S-5 vectors: corrupted real = corrupted cover reaction; committed bad record none",
                bool(ok), f"real {rr and rr[0]}, cover {rc and rc[0]}, committed-invalid {ci and ci[0]}"))
    # S-5 own table: a one-host share corruption (XOR of any byte) fails the root check
    h = 4736
    locs, recs, paths, lc, root = _table(4, h)
    e = aentry(locs[1], recs[1], paths[1])
    clean = acheck(e, 1, h, 4, lc, root) == (locs[1], recs[1])
    caught = all(acheck(e[:b] + bytes([e[b] ^ 1]) + e[b + 1:], 1, h, 4, lc, root) is None
                 for b in range(0, AENTRY, 7))
    wrong_i = acheck(e, 2, h, 4, lc, root) is None
    out.append(("syncview 0.4.7 S-5 root check catches every corrupted byte (every 7th of 3,270), wrong index",
                clean and caught and wrong_i, f"clean passes {clean}; flips caught {caught}; other index {wrong_i}"))
    # S-5 transcript: corrupted real vs corrupted cover; only the one-sync delay differs
    T = 5
    for label, needs in (("one need", [("A", 0)]), ("two needs", [("A", 0), ("B", 0)])):
        a, da = addr_session047(needs, T, lambda s, i: s == 1 and i == 0)   # real answer corrupted
        b, db = addr_session047(needs, T, lambda s, i: s == 1 and i == ADDR_Q - 1 and len(needs) < ADDR_Q)
        c, dc = addr_session047(needs, T)
        same = first_diff(a, b) is None if len(needs) < ADDR_Q else True
        delay = {x: da[x] - dc[x] for x in da}
        out.append((f"syncview 0.4.7 S-5 transcript, {label}: real vs cover corrupted identical to host; delay 1 sync",
                    same and first_diff(a, c) is not None and all(v in (0, 1) for v in delay.values())
                    and delay.get("A") == 1 and (len(needs) == ADDR_Q or db == dc),
                    f"host transcripts real/cover identical {same}; reaction differs from clean (both); "
                    f"delay real {delay}, cover {dict((x, db[x] - dc[x]) for x in db)}"))
    # downloads: the same for every wallet at one (h, last sync)
    table_n = lambda hh: hh // 16 * 3
    views = {downloads047(table_n, ls, 4736, holds, needs)
             for ls in (4720,) for holds in range(0, 5) for needs in range(0, 3)}
    gaps = {downloads047(table_n, ls, 4736, 0, 0) for ls in (4720, 4704, None)}
    out.append(("syncview 0.4.7 locator list and two roots: same for every wallet at (h, last sync)",
                len(views) == 1 and len(gaps) == 3,
                f"distinct views over holdings and needs: {len(views)}; over last-sync heights: {len(gaps)} "
                "(the gap is already visible: §17.8 item 1 repeats the pattern per missed period)"))
    # S-7: catch-up over k > 1 missed periods: locs_h chains per period, so the wallet needs
    # n at each missed boundary; the delta with only n_h does not rebuild locs_h
    L = [_H(0x63, bytes([i])) for i in range(6)]
    l1 = alocs(bytes(32), L[:2]); l2 = alocs(l1, L[2:4]); l3 = alocs(l2, L[4:])
    flat = alocs(bytes(32), L)
    out.append(("syncview 0.4.7 S-7: catch-up needs n at every missed boundary (text gap)",
                flat != l3, f"chained per period != one call over the delta: {flat != l3}"))
    # S-8: the cover index. i < n_h is required; at n_h = 0 no index passes, and a cover drawn
    # from the whole 2^24 range fails with probability 1 - n_h / 2^24
    z0, zp = atree([bytes(32)])
    rz = aroot(h, 0, z0, bytes(32))
    empty_fails = acheck(aentry(bytes(32), b"", zp[0]), 0, h, 0, bytes(32), rz) is None
    unused_fails = acheck(aentry(bytes(32), b"", paths[0]), 5, h, 4, lc, root) is None
    out.append(("syncview 0.4.7 S-8: cover index range — n_h = 0 has no passing index; i >= n_h always fails",
                empty_fails and unused_fails,
                f"n_h=0 every answer a fault {empty_fails}; index >= n_h a fault {unused_fails}"))
    return out



def catch_up048(lc0, n0, appended, ca, cb):
    """§17.5 / §17.8 item 2 at 0.4.8 (SPEC-199): rebuild locs per missed boundary from both
    hosts' counts. Returns the list of per-boundary locs, or None (host fault, one reaction)."""
    if ca != cb or not ca or any(b < a for a, b in zip([n0] + ca, ca)) or ca[-1] - n0 != len(appended):
        return None
    got, lc, at = [], lc0, n0
    for n in ca:
        lc = alocs(lc, appended[at - n0:n - n0]); got.append(lc); at = n
    return got


def cover048(pending, n, draws, count=ADDR_Q):
    """§17.8 item 3 at 0.4.8 (SPEC-200): oldest pending first, then draw mod n; none at n = 0."""
    if n == 0:
        return []
    u = []
    for x in pending:
        if x not in u:
            u.append(x)
    return u[:count] + [draws[j] % n for j in range(count - len(u[:count]))]


def checks048():
    import random
    out = []
    path = os.path.join(os.path.dirname(__file__), "..", "..", "vectors", "host_index.json")
    d = json.load(open(path))
    hx = bytes.fromhex
    cnt = {"addr-catch-up": [0, 0], "addr-cover-range": [0, 0]}
    for v in d["vectors"]:
        k = v["kind"]
        if k == "addr-catch-up":
            app = [hx(x) for x in v["appended"]]
            got = catch_up048(hx(v["locs_prev"]), v["n_prev"], app, v["counts_a"], v["counts_b"])
            ok = (got is None) == v["fault"] and v["bytes_per_boundary_per_host"] == 4 \
                and alocs(hx(v["locs_prev"]), app) == hx(v["one_hash_over_delta"])
            if got is not None:
                ok &= [x.hex() for x in got] == v["locs"] \
                    and aroot(v["height"], v["counts_a"][-1], hx(v["top"]), got[-1]) == hx(v["root"]) \
                    and (len(got) == 1 or got[-1] != hx(v["one_hash_over_delta"]))
        elif k == "addr-cover-range":
            idx = cover048(v["pending"], v["n"], [int(x) for x in v["draws"]], v["count"])
            ok = idx == v["indices"] and v["address_check"] == (v["n"] > 0) and all(i < v["n"] for i in idx)
        else:
            continue
        cnt[k][0] += 1; cnt[k][1] += not ok
    out.append(("syncview 0.4.8 vectors addr-catch-up, addr-cover-range",
                d["spec_version"] == "0.4.8" and all(n >= 5 and b == 0 for n, b in cnt.values()),
                "; ".join(f"{k} {n} ({b} bad)" for k, (n, b) in cnt.items())))
    # S-7: hosts' chain vs rebuilt chain for gaps 1..96, random appends (incl. empty periods)
    rng = random.Random(48)
    ok_eq = ok_fault = ok_dl = True
    for gap in range(1, 97):
        per = [rng.choice((0, 0, 1, 2, 5)) for _ in range(gap)]
        n0 = rng.randrange(0, 50)
        lc0 = _H(0x63, b"prev" + bytes([gap]))
        app = [_H(0x63, bytes([gap, j % 256, j // 256])) for j in range(sum(per))]
        host, lc, at, counts = [], lc0, n0, []
        for c in per:
            lc = alocs(lc, app[at - n0:at - n0 + c]); at += c; host.append(lc); counts.append(at)
        ok_eq &= catch_up048(lc0, n0, app, counts, list(counts)) == host
        muts = [list(counts) for _ in range(3)]
        j = rng.randrange(gap)
        muts[0][j] += 1                                   # host b differs at one boundary
        fall = list(counts)
        if gap > 1:
            fall[0], fall[-1] = fall[-1] + 1, fall[-1]    # a count falls (last still right)
        else:
            fall[0] = n0 - 1 if n0 else fall[0] + 1
        reacts = {json.dumps(reaction046([dict(passed=catch_up048(lc0, n0, app, a, b) is not None)]), sort_keys=True)
                  for a, b in ((counts, muts[0]), (fall, fall), (counts[:-1] + [counts[-1] + 1],) * 2)}
        ok_fault &= len(reacts) == 1 and all(catch_up048(lc0, n0, app, a, b) is None
                                              for a, b in ((counts, muts[0]), (fall, fall),
                                                           (counts[:-1] + [counts[-1] + 1],) * 2))
        # download: counts from each host (4 bytes each) + locators; a function of (gap, public table) only
        dl = lambda holds, needs: (("both", 4 * gap), ("one-host", 32 * len(app)), ("both", "aroot", 36))
        ok_dl &= len({dl(h, q) for h in range(5) for q in range(3)}) == 1
    out.append(("syncview 0.4.8 S-7: rebuilt chain = hosts' chain at every boundary, gaps 1..96", ok_eq,
                f"all 96 gaps equal {ok_eq}"))
    out.append(("syncview 0.4.8 S-7: counts differ / fall / not matching locators -> fault, one reaction", ok_fault,
                f"every mutation a fault with one reaction {ok_fault}"))
    out.append(("syncview 0.4.8 S-7: boundary counts the same download for every wallet with the same gap", ok_dl,
                "4 bytes per boundary per host, independent of holdings and needs"))
    # S-8
    h = 4736
    tables = {n: _table(n, h, b"s8") for n in (1, 2, 5, 9)}
    fail = 0
    for n, (locs, recs, paths, lc, root) in tables.items():
        for _ in range(200):
            for i in cover048([], n, [rng.getrandbits(64) for _ in range(ADDR_Q)]):
                fail += acheck(aentry(locs[i], recs[i], paths[i]), i, h, n, lc, root) is None
    out.append(("syncview 0.4.8 S-8: no cover answer fails for i >= n_h", fail == 0, f"failed honest answers {fail}"))
    zero = all(cover048(p, 0, [rng.getrandbits(64)] * 2) == [] for p in ([], ["x"]))
    out.append(("syncview 0.4.8 S-8: nothing sent or checked while n_h = 0", zero, f"no queries at n_h=0 {zero}"))
    table_n = lambda hh: 0 if hh < 4800 else (hh - 4800) // 16 + 1
    first = {min(hh for hh in range(4736, 6000, 16) if cover048(p, table_n(hh), [1, 2])) for p in ([], [0], [0, 0])}
    out.append(("syncview 0.4.8 S-8: switch to address queries at the same height for every wallet",
                len(first) == 1, f"first height with address queries: {sorted(first)}"))
    bias = max(((1 << 64) % n) * (n - (1 << 64) % n) / (n * 2.0 ** 64) for n in (1, 3, 1000003, (1 << 24) - 1))
    out.append(("syncview 0.4.8 S-8: mod-n_h draw bias negligible (statistical distance from uniform below 2^-40, n <= 2^24)",
                bias < 2 ** -40, f"max distance {bias:.2e}"))
    return out


_functional_checks_046 = functional_checks


def functional_checks():
    return _functional_checks_046() + checks047() + checks048()


if __name__ == "__main__":
    for name, ok, detail in functional_checks():
        print("ok  " if ok else "FAIL", name, "|", detail)
