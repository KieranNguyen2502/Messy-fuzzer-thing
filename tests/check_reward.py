#!/usr/bin/env python3
"""Does the pair reward score as described, and is the control a fair one? Answers worked out by hand."""
import collections, json, math, random, sys
sys.path.insert(0, __import__('os').environ.get('FUZZER', '/home/kieran/trigcombo/fuzzer'))
sys.dont_write_bytecode = True
import detectors, reward

bad = 0


def check(name, got, want):
    global bad
    ok = got == want or isinstance(want, float) and abs(got - want) < 1e-9
    bad += not ok
    print(f'{"ok  " if ok else "FAIL"} {name}: {got}' + ('' if ok else f', expected {want}'))


# scoring
check('closeness at 0, 1, 2, 4, 20', [reward.closeness(d) for d in (0, 1, 2, 4, 20)], [1, 1, 1, .5, .1])
check('closest occurrence counts', reward.credit({7: [20, 4, 9], 8: [1]}), {'7': .5, '8': 1})
w = reward.Reward()
for hits in ({7: [1]}, {7: [1]}, {7: [1], 14: [1]}, {7: [1], 8: [20]}, {}, {5: [1]}, {5: [1]}, {7: [1]}):
    w.add(hits)
s, seven, five = w.weights(), math.log(8 / 5) / 5, math.log(8 / 2) / 2
check('common pair (5 of 8 tests)', s[0], seven)
check('common + unique pair', s[2], seven + math.log(8))
check('common + unique pair, far apart', s[3], seven + .1 * math.log(8))
check('no pair', s[4], 0)
check('pair in 2 of 8 tests', s[5], five)
check('rare and close beats rare and far beats common', s[2] > s[3] > s[0] > s[4], True)
w = reward.Reward()
w.add({7: [1]}), w.add({7: [1]})
check('pair every test reaches: no preference', w.weights(), [1, 1])
r = random.Random(1)
picks = collections.Counter(r.choices(range(8), s, k=80000))
check('drawn in proportion', all(abs(picks[i] / 80000 - x / sum(s)) < .01 for i, x in enumerate(s)), True)

# finding control pairs
t = [(1, {'mul'}), (2, {'amo'}), (4, {'amo'}), (9, {'amo'}), (10, {'mul', 'amo'}), (12, {'amo'})]
f = lambda *p: reward.find(t, {p}).get(p)
check('directly after', f('mul', 'amo', 'next'), [1])
check('within 2', f('mul', 'amo', 'near'), [1, 2])
check('next one, once per first', f('mul', 'amo', 'far'), [1, 2])
check('order matters', f('amo', 'mul', 'far'), [1])
check('one instruction is never both halves', reward.find([(1, {'mul', 'amo'})], {('mul', 'amo', 'near'), ('amo', 'mul', 'far')}), {})

# the control sets
with open(reward.TABLE) as fh:
    table = json.load(fh)
rate = {tuple(p): (n, c) for p, n, c in table['control']}
errata = {p[:2] for p in rate} - reward.allowed()
check('control pairs that share an erratum', len(errata), 0)
sets = [reward.choose(i) for i in range(50)]
check('33 different pairs in each of 50 sets', all(len({p[:2] for p in x}) == 33 and set(x.values()) == set(map(str, detectors.NAMES)) for x in sets), True)
check('same seed, same set', reward.choose(3) == sets[3], True)
check('other seeds, other sets', len({frozenset(x) for x in sets}), 50)
total = lambda rows: sum(c / n * math.log(table['programs'] / n) for n, c in rows if n)
real, control = total(v[1:] for v in table['real'].values()), [total(rate[p] for p in x) for x in sets]
print(f'     reward available: real pairs {real:.1f}, control {min(control):.1f} to {max(control):.1f}')
check('within 15% of each other', all(abs(c / real - 1) < .15 for c in control), True)
print('FAILED' if bad else 'ALL REWARD CHECKS PASSED')
