#!/usr/bin/env python3
"""How often do ordinary random tests meet the conditions of the missed bugs?

The normal fuzzer (--feedback none) on sims/probe; every result line also gets "probe": how many cycles of each
condition, beyond those of an empty program in the same environment. Arguments: seed tests jobs.
"""
import collections, json, os, re, shutil, sys, threading
T = '/home/kieran/trigcombo'
sys.path.insert(0, os.environ.get('FUZZER', f'{T}/fuzzer'))
sys.dont_write_bytecode = True
import fuzz
seed, tests, jobs = sys.argv[1:4]
out = f'{T}/fuzzer/runs/probe_none_{seed}'
run, base, lock = fuzz.run_test, {}, threading.Lock()


def count(d):
    return collections.Counter(re.findall(r'^PROBE (\w+)$', open(f'{d}/cva6.log', errors='replace').read(), re.M))


def counted(job):
    d, body, env_i, env, sim = job
    with lock:
        if env_i not in base:
            r = run((f'{out}/base{env_i}', ['nop'], env_i, env, sim))
            assert not r['error'] and not r['mismatch'], r
            base[env_i] = count(r['dir'])
            shutil.rmtree(r['dir'])
    res = run(job)
    if os.path.exists(f'{d}/cva6.log'):
        res['probe'] = dict(count(d) - base[env_i])
    return res


fuzz.run_test = counted
sys.argv = ['fuzz.py', '--out', out, '--tests', tests, '--seed', seed, '--feedback', 'none', '--sim', 'probe', '--jobs', jobs]
fuzz.main()
rows = [json.loads(x) for x in open(f'{out}/results.jsonl')]
names = sorted({n for r in rows for n in r.get('probe', {})})
print(f'\ntests that met the condition, of {len(rows)}:')
for n in names:
    print(f'  {n:24s} {sum(n in r.get("probe", {}) for r in rows)}')
