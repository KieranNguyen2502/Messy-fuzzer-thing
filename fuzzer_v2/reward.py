"""The pair reward and its control: which earlier tests are worth changing further.

Both work the same way and differ only in the list of pairs:
  pairs          the 33 pairs that occur together in real Intel/AMD errata (detectors.py)
  random-pairs   33 pairs without any shared erratum, each matched to one of the real pairs in
                 how often, and how close together, plain random testing reaches it. The choice
                 depends on the seed, so repeated campaigns use different control pairs.

Every test is kept. The next one to change is drawn with probability proportional to
    sum over its pairs of   closeness * ln(N / tests that reached this pair) / tests that reached this pair
N being the number of tests so far. Closeness is 1 up to a distance of 2 instructions and 2/distance after
that. A pair nearly every test reaches is worth almost nothing; one seen twice is worth a lot.
"""
import csv
import json
import math
import os
import random

ROOT = '/home/kieran/trigcombo'
TABLE = f'{ROOT}/fuzzer_v2/control_pairs.json'      # not made yet for this version; only --feedback random-pairs needs it
NEAR = 2


def closeness(d):
    return 1 if d <= NEAR else NEAR / d


def credit(hits):
    """{pair: closeness of its closest occurrence}"""
    return {str(p): max(map(closeness, ds)) for p, ds in hits.items() if ds}


class Reward:
    def __init__(self):
        self.n, self.reached, self.credits = 0, {}, []

    def add(self, hits):
        c = credit(hits)
        self.n += 1
        for p in c:
            self.reached[p] = self.reached.get(p, 0) + 1
        self.credits.append(c)

    def weights(self):
        """One weight per test added, for the counts so far."""
        value = {p: math.log(self.n / k) / k for p, k in self.reached.items()}
        w = [sum(c * value[p] for p, c in cs.items()) for cs in self.credits]
        return w if sum(w) else [1] * len(w)


# ------------------------------------------------------------ control pairs
# Kinds of guest instruction, with the errata trigger each stands for (None: ordinary).
KINDS = dict.fromkeys(['add', 'logic', 'shift', 'compare', 'mul', 'div', 'constant', 'branch taken', 'branch not taken', 'load byte',
                       'load half', 'load word', 'load double', 'store byte', 'store half', 'store word', 'store double'])
KINDS |= {'permission change': 'CFG_pag', 'page table switch': 'CFG_pag', 'status write': 'CFG_wrg', 'scratch write': 'CFG_wrg',
          'fp rounding write': 'CFG_wrg', 'guest page fault': 'MOP_nst', 'exit': 'PRV_vmt', 'entry': 'PRV_vmt', 'vm settings': 'CFG_vmc',
          'fp slow': 'FEA_cus', 'fp arithmetic': 'FEA_cus', 'fp memory': 'FEA_cus', 'fp move': 'FEA_cus', 'bit manipulation': 'FEA_cus',
          'ebreak': 'FEA_dbg', 'device': 'MOP_mmp', 'amo': 'MOP_atp', 'sc': 'MOP_atp', 'sret': 'PRV_ret', 'fence': 'MOP_fen',
          'fence.i': 'MOP_flc', 'sfence': 'MOP_flc', 'page fault': 'FLT_swf', 'illegal': 'FLT_swf'}


def allowed():
    """Ordered pairs of kinds that share no erratum: at least one kind stands for a trigger, and if both do, no erratum has both."""
    with open(f'{ROOT}/mining/out/pairs.csv') as f:
        errata = {frozenset(t.removeprefix('trg_') for t in row['triggers'].split(' + ')) for row in csv.DictReader(f)}
    return {(a, b) for a, x in KINDS.items() for b, y in KINDS.items()
            if a != b and (x or y) and x != y and not (x and y and frozenset((x, y)) in errata)}


def find(trace, wanted):
    """Occurrences of control pairs in one test: {(first, second, reach): [distance, ...]}.

    trace is [(instruction number, kinds)]. Reach "next": the second comes directly after the
    first. "near": at most 2 instructions after. "far": the next second after a first, however long it takes.
    """
    last, used, hits = {}, set(), {}
    for n, kinds in trace:
        for b in kinds:
            for a, at in last.items():
                for reach, limit in (('next', 1), ('near', NEAR)):
                    if n - at <= limit and (a, b, reach) in wanted:
                        hits.setdefault((a, b, reach), []).append(n - at)
                if (a, b, 'far') in wanted and (a, b) not in used:
                    used.add((a, b))
                    hits.setdefault((a, b, 'far'), []).append(n - at)
        for a in kinds:
            last[a] = n
            used = {u for u in used if u[0] != a}
    return hits


def choose(seed):
    """The control pairs of one campaign: {(first, second, reach): the real pair it stands in for}."""
    if not os.path.exists(TABLE):
        raise SystemExit(f'{TABLE} is missing: run scripts/make_control_pairs.py')
    with open(TABLE) as f:
        t = json.load(f)
    r, out = random.Random(f'control{seed}'), {}
    lg = lambda v: math.log(max(v, .5))
    # Rarest first: they have the fewest look-alikes.
    for p, (reach, tests, total) in sorted(t['real'].items(), key=lambda x: x[1][1]):
        # How different a control pair is: tests that reach it, total closeness, and kind of distance.
        far = lambda c: abs(lg(c[1]) - lg(tests)) + abs(lg(c[2]) - lg(total)) + ((c[0][2] == 'far') != (reach == 'far'))
        taken = {p[:2] for p in out}
        options = sorted((c for c in t['control'] if tuple(c[0][:2]) not in taken), key=lambda c: (far(c), c[0]))
        best = far(options[9])                      # the ten closest, and all that tie with them
        out[tuple(r.choice([c for c in options if far(c) <= best])[0])] = p
    return out
