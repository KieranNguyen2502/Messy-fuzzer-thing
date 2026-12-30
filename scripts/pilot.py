#!/usr/bin/env python3
"""Pilot: how fast does plain random testing find each candidate bug?

Every CPU gets the same programs (seeds 401 and 402, 1,000 each). The CPU with only the fix for
#3427 is the reference: a program that fails on a buggy CPU and passes there fails because of
that bug. A buggy CPU's run stops early after 10 failing programs. Results: runs/pilot_<cpu>_<seed>.
"""
import json, os, subprocess, sys
from concurrent.futures import ThreadPoolExecutor
ROOT = '/home/kieran/trigcombo/fuzzer'
CPUS = sys.argv[1:]              # round 1 also ran hlv_fixed (the reference) and stock


def finished(d):
    """A campaign that ran to its end. One cut short is renamed (kept), so it is run again from the start."""
    if not os.path.isdir(d):
        return False
    rows = []
    if os.path.exists(d + '/results.jsonl'):
        for line in open(d + '/results.jsonl'):
            try:
                rows.append(json.loads(line))
            except ValueError:          # last line cut off
                pass
    if len(rows) >= 1000 or 'hlv_fixed' not in d and sum(bool(x['mismatch'] or x['error']) for x in rows) >= 10:
        return True
    n = 1
    while os.path.exists(f'{d}.cut{n}'):
        n += 1
    os.rename(d, f'{d}.cut{n}')
    return False


def run(job):
    cpu, seed = job
    if finished(f'{ROOT}/runs/pilot_{cpu}_{seed}'):
        print(cpu, seed, 'already done', flush=True)
        return
    stop = [] if cpu == 'hlv_fixed' else ['--stop-after', '10']
    r = subprocess.run(['python3', 'fuzz.py', '--out', f'runs/pilot_{cpu}_{seed}', '--tests', '1000', '--seed', str(seed), '--feedback', 'none',
                        '--sim', cpu, '--jobs', '4', *stop], cwd=ROOT, capture_output=True, text=True)
    print(cpu, seed, (r.stdout.splitlines() or [r.stderr[-300:]])[0], *[x for x in r.stdout.splitlines() if 'errors:' in x or 'first at' in x], sep='\n   ', flush=True)


with ThreadPoolExecutor(3) as ex:
    list(ex.map(run, [(c, s) for s in (401, 402) for c in CPUS]))
