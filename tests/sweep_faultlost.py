#!/usr/bin/env python3
"""faultlost: how far apart must a slow good load and a faulting load be? Ten distances per program.

The good load misses the data cache (a new line each time), the faulting load has a cached translation.
Prints how often the bug's condition occurred (probe CPU) and whether real_faultlost then differs from Spike.
"""
import collections, re, shutil, sys, tempfile
from concurrent.futures import ThreadPoolExecutor
sys.path.insert(0, __import__('os').environ.get('FUZZER', '/home/kieran/trigcombo/fuzzer'))
sys.dont_write_bytecode = True
import fuzz
SUM = 1 << 18
SETUP = ['li s8, pg_user; li s9, pg_big', f'li t0, {SUM}; csrs sstatus, t0', 'ld a1, 0(s8); ld a2, 0(s9)', f'li t0, {SUM}; csrc sstatus, t0']
CASES = {}
for loads in (1, 2):
    for start in range(0, 60, 10):
        CASES[f'{loads} missing load(s), {start}-{start + 9} nop'] = [*SETUP, *(
            '; '.join(['fence; nop; nop; nop; nop', *(f'ld a{3 + j}, {(k * 2 + j + 1) * 128 % 2048}(s9)' for j in range(loads)), *['nop'] * (start + k), 'ld a6, 0(s8)'])
            for k in range(10))]
# nops cannot delay a load past the 8 instructions the CPU keeps in flight, so let its address wait for a division,
# whose duration grows with the size of the number divided
for divs in (1, 2):
    for loads in (1, 2):
        for start in range(0, 64, 8):
            CASES[f'{loads} missing, {divs} division(s) of {start}-{start + 7} bits'] = [*SETUP, 'li a2, 1', *(
                '; '.join([f'li s2, {(1 << start + k) - 1:#x}', 'fence; nop; nop; nop; nop', *(f'ld a{3 + j}, {(k * 2 + j + 1) * 128 % 2048}(s9)' for j in range(loads)),
                           *['div s2, s2, a2'] * divs, 'and s2, s2, x0; add s2, s2, s8; ld a6, 0(s2)']) for k in range(8))]
for n in range(0, 10):                  # the good load hits, but waits for its address or for a store
    CASES[f'address from a load, {n} nop'] = [*SETUP, 'sd s9, 8(s9); fence', *['; '.join(['ld a3, 8(s9); ld a4, 0(a3)', *['nop'] * n, 'ld a6, 0(s8)'])] * 6]
    CASES[f'store before the load, {n} nop'] = [*SETUP, *['; '.join(['sd a1, 16(s9); ld a4, 16(s9)', *['nop'] * n, 'ld a6, 0(s8)'])] * 6]


def run(job):
    i, body, sim = job
    r = fuzz.run_test((f'{tmp}/{i}{sim}', body, 0, env, sim))
    seen = collections.Counter(re.findall(r'^PROBE (\w+)$', open(f'{tmp}/{i}{sim}/cva6.log', errors='replace').read(), re.M))
    shutil.rmtree(f'{tmp}/{i}{sim}')
    return seen if sim == 'probe' and not r['error'] else r['error'] or r['mismatch']


tmp = tempfile.mkdtemp()
env = fuzz.build_env((f'{tmp}/env', 5, [], False))
SIMS = ('probe', 'real_faultlost', 'hlv_fixed')
with ThreadPoolExecutor(8) as pool:
    got = list(pool.map(run, [(i, b, s) for i, b in enumerate(CASES.values()) for s in SIMS]))
for i, name in enumerate(CASES):
    p, bug, ref = got[3 * i:3 * i + 3]
    p = p if isinstance(p, dict) else {'error': p}
    print(f'{name:36s} faultlost {p.get("faultlost", 0)} of {p.get("late_fault", 0)} late faults  drops a load: {p.get("loadtwice_drops_a_load", 0)}  {p.get("error", "")}'
          f'  {"FIXED CPU DIFFERS TOO" if ref else "SHOWS" if bug else "same as Spike"} {str(ref or bug or "")[:110]}')
shutil.rmtree(tmp)
