"""A small explicit-state model checker, standing in for TLC.

TLC could not be used on this machine: /usr/bin/java is the macOS stub with no Java runtime
behind it (see docs/findings.md, "Method"). This checker does what TLC does for the safety
and liveness properties used here:

* breadth-first exploration of every reachable state from the initial states, so the first
  counterexample found for an invariant is a shortest one;
* state invariants, checked on every reachable state;
* action properties, checked on every transition (s, label, t);
* "always eventually possible" goals (CTL AG EF goal), checked on the explored graph by a
  backward search from the goal states: a reachable state from which no goal state is
  reachable is a counterexample (honest value locked forever, a deadlock of the kind the
  properties name);
* traces printed from an initial state to the violating state, one action per line.

A model is any object with:
    name                    str
    init()                  iterable of states (hashable)
    next(s)                 iterable of (label, state)
    invariants              list of (name, fn(state) -> bool)
    action_props            list of (name, fn(s, label, t) -> bool)       (optional)
    goals                   list of (name, fn(state) -> bool)             (optional)
    show(s)                 str, one-line rendering of a state            (optional)
"""

from collections import deque
import time


class Result:
    def __init__(self, name):
        self.name = name
        self.states = 0
        self.transitions = 0
        self.depth = 0
        self.violations = {}  # property name -> trace (list of (label, state))
        self.seconds = 0.0
        self.truncated = False


def _trace(states, parent, i):
    out = []
    while i is not None:
        p, label = parent[i]
        out.append((label, states[i]))
        i = p
    out.reverse()
    return out


def check(model, max_states=3_000_000):
    t0 = time.time()
    res = Result(model.name)
    invariants = list(getattr(model, "invariants", []))
    action_props = list(getattr(model, "action_props", []))
    goals = list(getattr(model, "goals", []))
    index = {}
    states = []
    parent = []
    depth = []
    succ = [] if goals else None
    q = deque()

    def add(s, p, label, d):
        j = index.get(s)
        if j is not None:
            return j
        j = len(states)
        index[s] = j
        states.append(s)
        parent.append((p, label))
        depth.append(d)
        if succ is not None:
            succ.append([])
        q.append(j)
        return j

    for s in model.init():
        add(s, None, "Init", 0)

    while q:
        i = q.popleft()
        s = states[i]
        for name, inv in invariants:
            if name not in res.violations and not inv(s):
                res.violations[name] = _trace(states, parent, i)
        for label, t in model.next(s):
            res.transitions += 1
            for name, prop in action_props:
                if name not in res.violations and not prop(s, label, t):
                    tr = _trace(states, parent, i)
                    tr.append((label, t))
                    res.violations[name] = tr
            j = add(t, i, label, depth[i] + 1)
            if succ is not None:
                succ[i].append(j)
        if len(states) > max_states:
            res.truncated = True
            break

    if goals and not res.truncated:
        n = len(states)
        pred = [[] for _ in range(n)]
        for i, js in enumerate(succ):
            for j in js:
                pred[j].append(i)
        for name, goal in goals:
            can = bytearray(n)
            dq = deque()
            for i in range(n):
                if goal(states[i]):
                    can[i] = 1
                    dq.append(i)
            while dq:
                j = dq.popleft()
                for i in pred[j]:
                    if not can[i]:
                        can[i] = 1
                        dq.append(i)
            bad = [i for i in range(n) if not can[i]]
            if bad:
                i = min(bad, key=lambda k: depth[k])
                res.violations[name] = _trace(states, parent, i)

    res.states = len(states)
    res.depth = max(depth) if depth else 0
    res.seconds = time.time() - t0
    return res


def format_trace(model, trace):
    show = getattr(model, "show", repr)
    lines = []
    for k, (label, s) in enumerate(trace):
        lines.append(f"  {k:2d}. {label}")
        lines.append(f"      {show(s)}")
    return "\n".join(lines)
