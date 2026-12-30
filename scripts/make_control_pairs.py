#!/usr/bin/env python3
"""Make fuzzer/control_pairs.json: how often plain random testing reaches every possible control pair.

Runs the 3,000 random programs of runs/det_none_301-303 again on Spike (about a minute) and
counts all allowed pairs, next to the same numbers for the real pairs.
"""
import collections, json, random, shutil, sys, tempfile
from concurrent.futures import ProcessPoolExecutor
sys.path.insert(0, '/home/kieran/trigcombo/fuzzer')
sys.dont_write_bytecode = True
import detectors, fuzz, reward

SEEDS, ENVS = (301, 302, 303), 24
RUNS = f'{fuzz.ROOT}/fuzzer/runs'
WANTED = {(a, b, reach) for a, b in reward.allowed() for reach in ('next', 'near', 'far')}


def one(job):
    d, body, env, old = job
    res = fuzz.run_test((d, body, 0, env, 'none'))
    assert not res['error'] and not res['model'], res['error']
    assert json.loads(json.dumps(res['combos'])) == old, 'not the same result as last time'
    trace = []
    detectors.detect(f'{d}/spike.log', env, trace)
    shutil.rmtree(d)
    return [(p, max(map(reward.closeness, ds))) for p, ds in reward.find(trace, WANTED).items()]


if __name__ == '__main__':
    tmp = tempfile.mkdtemp()
    jobs, tests, total, real_tests, real_total, longest = [], *(collections.Counter() for _ in range(5))
    with ProcessPoolExecutor(12) as ex:
        for s in SEEDS:
            er = random.Random(f'env{s}')
            envs = list(ex.map(fuzz.build_env, [(f'{tmp}/{s}e{i}', er.randrange(1, 1 << 30), [], bool(i % 2)) for i in range(ENVS)]))
            for line in open(f'{RUNS}/det_none_{s}/results.jsonl'):
                t = json.loads(line)
                jobs.append((f'{tmp}/{s}t{t["n"]}', t['body'], envs[t['env']], t['combos']))
                for p, c in reward.credit(t['combos']).items():
                    real_tests[p] += 1
                    real_total[p] += c
                    longest[p] = max(longest[p], *t['combos'][p])
        for found in ex.map(one, jobs, chunksize=10):
            for p, c in found:
                tests[p] += 1
                total[p] += c
    shutil.rmtree(tmp)
    table = {'programs': len(jobs),
             'real': {str(p): ['far' if longest[str(p)] > reward.NEAR else 'near', real_tests[str(p)], real_total[str(p)]] for p in detectors.NAMES},
             'control': sorted([list(p), tests[p], total[p]] for p in tests)}
    with open(reward.TABLE, 'w') as f:
        json.dump(table, f)
    print(f'{len(jobs)} programs; {len(WANTED)} control pairs allowed, {len(tests)} reached at least once')
