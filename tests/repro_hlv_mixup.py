#!/usr/bin/env python3
"""Ordinary hypervisor memory access next to hlv/hsv on CVA6: whose memory is used?

pg_rw is one address with two meanings: the hypervisor's own page (holds 0xAAAA) and
the guest's page (holds 0xBBBB). Argument: simulator (default stock).
"""
import shutil, sys, tempfile
from concurrent.futures import ThreadPoolExecutor
sys.path.insert(0, __import__('os').environ.get('FUZZER', '/home/kieran/trigcombo/fuzzer'))
sys.dont_write_bytecode = True
import fuzz
sim = sys.argv[1] if len(sys.argv) > 1 else 'stock'
SETUP = ['li s8, pg_rw', 'li a0, 0xBBBB; sd a0, 0(s8)', fuzz.hyp_call(['li a0, 0xAAAA; sd a0, 0(s8)', 'fence'], 't0')]
own, guest = 'ld a2, 0(s8)', 'hlv.d a3, (s8)'
nops = lambda n: '; '.join(['nop'] * n)
# name: (instructions run by the hypervisor, expected a2 = own page, expected a3 = guest page)
CASES = {'hlv alone': (f'li a2, 0xAAAA; {guest}', 0xAAAA, 0xBBBB),
         'ld alone': (f'{own}; li a3, 0xBBBB', 0xAAAA, 0xBBBB),
         'ld, hlv': (f'{own}; {guest}', 0xAAAA, 0xBBBB),
         'hlv, ld': (f'{guest}; {own}', 0xAAAA, 0xBBBB),
         **{f'ld, {n} nop, hlv': (f'{own}; {nops(n)}; {guest}', 0xAAAA, 0xBBBB) for n in (1, 2, 4, 8)},
         'ld, fence, hlv': (f'{own}; fence; {guest}', 0xAAAA, 0xBBBB),
         'ld, hfence.vvma, hlv': (f'{own}; hfence.vvma; {guest}', 0xAAAA, 0xBBBB),
         'sd 0xCCCC, hlv': (f'li a4, 0xCCCC; sd a4, 0(s8); {guest}; fence; {own}', 0xCCCC, 0xBBBB),
         'ld, hsv 0xDDDD': (f'li a4, 0xDDDD; {own}; hsv.d a4, (s8); fence; {guest}', 0xAAAA, 0xDDDD),
         'sd 0xCCCC, hsv 0xDDDD': (f'li a4, 0xCCCC; li a5, 0xDDDD; sd a4, 0(s8); hsv.d a5, (s8); fence; {own}; fence; {guest}', 0xCCCC, 0xDDDD)}
CASES |= {k + ' (TLB cold)': ('sfence.vma; hfence.gvma; hfence.vvma; ' + v[0], *v[1:]) for k, v in CASES.items() if k in ('ld, hlv', 'hlv, ld', 'sd 0xCCCC, hsv 0xDDDD')}


def one(item):
    i, (name, (code, *want)) = item
    d = f'{tmp}/t{i}'
    res = fuzz.run_test((d, SETUP + [fuzz.hyp_call([code, 'mv s2, a2; mv s3, a3'], 't0')], 0, env, sim))
    out = []
    for who, log, exc in (('spike', 'spike.log', fuzz.SPIKE_EXC), ('cva6', 'trace_rvfi_hart_00.dasm', fuzz.CVA6_EXC)):
        ev = [e for e in fuzz.events(f'{d}/{log}', exc, who) if env['lo'] <= e[1] < env['hi']]
        got = [next((int(e[3][0].split('=')[1], 16) for e in ev if e[0] == 'ins' and e[2] == enc), None) for enc in (0x00060913, 0x00068993)]
        traps = sum(e[0] == 'exc' for e in ev) - 2          # besides the two calls to the hypervisor
        out.append(f'{who}: own {got[0] or 0:#x} guest {got[1] or 0:#x}{f" +{traps} unexpected trap" if traps else ""}'
                   f'{"" if got == want and not traps else "  WRONG"}')
    return f'{name:34s} {out[0]:32s} | {out[1]}{"  " + res["error"] if res["error"] else ""}'


tmp = tempfile.mkdtemp()
env = fuzz.build_env((f'{tmp}/env', 5, [], False))
with ThreadPoolExecutor(12) as pool:
    print('\n'.join(pool.map(one, enumerate(CASES.items()))))
shutil.rmtree(tmp)
