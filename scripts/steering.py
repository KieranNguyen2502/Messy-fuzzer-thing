"""Do the two rewards steer the fuzzer? Compares runs/steer_{none,pairs,random-pairs}_* test for test."""
import glob, json, statistics as st, sys
sys.path.insert(0, '/home/kieran/trigcombo/fuzzer'); sys.dont_write_bytecode = True
import detectors, reward
R = f'{reward.ROOT}/fuzzer/runs/'
MODES = ('none', 'pairs', 'random-pairs')
D = {m: {f.split('_')[-1].split('/')[0]: [json.loads(l) for l in open(f)] for f in sorted(glob.glob(f'{R}steer_{m}_*/results.jsonl'))} for m in MODES}
seeds = sorted(D['none'])
control = {s: json.load(open(f'{R}steer_none_{s}/control_pairs.json')) for s in seeds}
real = json.load(open(reward.TABLE))['real']
order = sorted(real, key=lambda p: real[p][1])
near = lambda ds: any(d <= reward.NEAR for d in ds)
for m in MODES:
    ts = [t for s in seeds for t in D[m][s]]
    print(m, len(ts), 'tests, errors', sum(bool(t['error']) for t in ts), 'model wrong', sum(bool(t.get('model')) for t in ts),
          '| different parents used:', [len({t['parent'] for t in D[m][s]}) for s in seeds], '| most used:', [max(__import__('collections').Counter(t['parent'] for t in D[m][s] if t['parent']).values(), default=0) for s in seeds])
def rows(key, names):
    """Tests reaching each pair, per seed; names(seed) maps this mode's pair name to the real pair."""
    out = {p: {m: [] for m in MODES} for p in order}
    for m in MODES:
        for s in seeds:
            for name, p in names(s).items():
                out[p][m].append(sum(name in t.get(key, {}) for t in D[m][s]))
    return out
for title, key, names in (('REAL PAIRS', 'combos', lambda s: {p: p for p in order}), ('CONTROL PAIRS (by the real pair they stand for)', 'control', lambda s: control[s])):
    print(title); t = rows(key, names)
    for p in order:
        print(f'  {p:>3s}', '   '.join(f'{m} {sum(t[p][m]):5d} {t[p][m]}' for m in MODES))
    for label, group in (('10 rarest', order[:10]), ('all 33', order)):
        print(' ', label, {m: [sum(t[p][m][i] for p in group) for i in range(len(seeds))] for m in MODES})
