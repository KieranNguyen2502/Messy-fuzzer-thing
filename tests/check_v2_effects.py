#!/usr/bin/env python3
"""Do the additions of fuzzer_v2 really take effect? Every line has a known right answer.

1. filled memory, non-executable pages, guest paging switched off: on Spike and on a clean CPU
2. store comparison: a changed address or value in the CPU's log must be reported, for every kind of store
3. five real bugs that random tests of the first version missed: an aimed program must show each
"""
import re, shutil, sys, tempfile
from concurrent.futures import ThreadPoolExecutor
sys.path.insert(0, '/home/kieran/trigcombo/fuzzer_v2')
sys.dont_write_bytecode = True
import fuzz
G1, G2 = fuzz.HMAPS
A, B = fuzz.MAPS
MXR, FS = 1 << 19, 3 << 13
SIM = sys.argv[1] if len(sys.argv) > 1 else 'hlv_fixed'
word = lambda page, i=0: fuzz.page_words(page)[i]
wu = lambda v: v & 0xffffffff
checks, body = [], []
FENCE = 'hfence.vvma; hfence.gvma'


def guest(name, insn, want, page):
    body.extend([f'li s8, {page}', f'li a0, 0x7ff; {insn}', 'mv a1, a0'])
    checks.append((name, want))


def hyp(name, insn, want, page, before='nop', after='nop'):
    body.append(fuzz.hyp_call([before, f'li s8, {page}', f'li a0, 0x7ff; {insn}', 'mv a1, a0', after], 't0'))
    checks.append((name, want))


ld, hlv, hlvx = 'ld a0, 0(s8)', 'hlv.d a0, (s8)', 'hlvx.wu a0, (s8)'
guest('guest page holds its own values', ld, word('pg_rw'), 'pg_rw')
guest('second word of it', 'ld a0, 8(s8)', word('pg_rw', 1), 'pg_rw')
guest('large page', ld, word('pg_big'), 'pg_big')
hyp("the hypervisor's page at the same address", ld, word('pg_rw_h'), 'pg_rw')
hyp('hlv reads the guest page', hlv, word('pg_rw'), 'pg_rw')
hyp('hlvx on an executable page', hlvx, wu(word('pg_rw')), 'pg_rw')
hyp('non-executable page: hlv', hlv, word('pg_nx'), 'pg_nx')
hyp('non-executable page: hlvx', hlvx, 'trap', 'pg_nx')
hyp('second stage only executable: hlvx', hlvx, wu(word('pg_gxo')), 'pg_gxo')
hyp('second stage only executable: hlv', hlv, 'trap', 'pg_gxo')
guest('second stage only executable: guest ld', ld, 'trap', 'pg_gxo')
off, on = f'csrrw s3, vsatp, x0; {FENCE}', f'csrw vsatp, s3; {FENCE}'
hyp('guest paging off: hlv by guest-physical address', hlv, word('pg_ro'), 'pg_ro_gpa', off, on)
hyp('guest paging off: second stage still checked', hlv, 'trap', 'pg_ginv_gpa', off, on)
hyp('both stages off: hlv by physical address', hlv, word('pg_ginv'), 'pg_ginv_pa', f'csrrw s4, hgatp, x0; {off}', f'csrw hgatp, s4; {on}')
hyp('paging on again', hlv, word('pg_rw'), 'pg_rw')
hyp('map 2: other memory', hlv, word('pg_rw_g'), 'pg_rw', f'li t0, {G2} + (1 << 44); csrw hgatp, t0')
hyp('table 2: other memory', hlv, word('pg_ro_b'), 'pg_ro', f'li t0, {B} + (1 << 44); csrw vsatp, t0')
hyp('table 2, map 2, no X in the second stage: hlv', hlv, word('pg_nx_b'), 'pg_nx')
hyp('table 2, map 2, no X in the second stage: hlvx', hlvx, 'trap', 'pg_nx')
hyp('table 2, map 1: hlvx', hlvx, wu(word('pg_nx_b')), 'pg_nx', f'li t0, {G1}; csrw hgatp, t0')

STORES = ['li s8, pg_rw', 'li a0, 0x1122334455667788; li a2, 3; fmv.d.x f1, a0'] + [
    f'{op} a0, {i * 16}(s8)' for i, op in enumerate(('sb', 'sh', 'sw', 'sd'))] + ['fsd f1, 64(s8); fsw f1, 72(s8)',
    'addi s9, s8, 128; lr.d a3, (s9); sc.d a4, a0, (s9)', 'sc.d a4, a0, (s9)', 'amoswap.d a3, a0, (s9); amoswap.w a3, a0, (s9); amoadd.d a3, a2, (s9); ld a5, 0(s9)',
    fuzz.hyp_call(['hsv.b a0, (s8); hsv.h a0, (s8); hsv.w a0, (s8); hsv.d a0, (s8)', 'sd a2, 8(s8)'], 't0')]
KINDS = 'sb sh sw sd fsd fsw sc.d amoswap.d amoswap.w amoadd.d hsv.b hsv.h hsv.w hsv.d sd'.split()

opened = f'li t0, {G2} + (1 << 44); csrw hgatp, t0; li t0, {MXR}; csrs vsstatus, t0'
clean = f'li t0, {FS}; csrc sstatus, t0; li t0, {1 << 13}; csrs sstatus, t0'
AIMED = {'3843': [fuzz.hyp_call(['li s8, pg_nx', 'hlv.d a1, (s8); hlvx.wu a2, (s8)'], 't0')],
         'hlvreuse': [fuzz.hyp_call(['li s8, pg_gxo', 'hlvx.wu a1, (s8); hlv.d a2, (s8)'], 't0')],
         'hlvxwalk': [fuzz.hyp_call([FENCE, 'li s8, pg_rw', 'hlvx.wu a1, (s8)'], 't0')],
         'walkside': [fuzz.hyp_call([off, 'li s8, pg_rw_gpa; hlv.d a1, (s8)', on], 't0')],
         'sdbit': ['li s8, pg_rw', f'{clean}; nop; nop; nop; nop; fld f1, 0(s8); csrr a1, sstatus; li a1, 0']}

tmp, bad = tempfile.mkdtemp(), 0
env = fuzz.build_env((f'{tmp}/env', 5, [], False))
# Status of the guest after a comparison that changes nothing (Spike says Dirty, CVA6 rightly does not): accepted, also if
# the hypervisor used floating point in between. After a real change by the guest: Dirty on both.
fs = lambda csr: f'li t0, {FS}; csrc {csr}, t0; li t0, {1 << 13}; csrs {csr}, t0'
FPRULE = [fuzz.hyp_call([fs('vsstatus'), fs('sstatus')], 't0'), 'li s8, pg_rw', fuzz.hyp_call(['fld f1, 0(s8)'], 't0'), 'feq.d a1, f2, f3', 'csrr a1, sstatus; li a1, 0']
FPREAL = [fuzz.hyp_call([fs('vsstatus'), fs('sstatus')], 't0'), 'li s8, pg_rw', 'fld f1, 0(s8); nop; nop; nop; nop', 'csrr a1, sstatus; li a1, 0']
jobs = [('effects', body, SIM), ('stores', STORES, SIM), ('hypervisor uses FP', FPRULE, SIM), ('guest uses FP', FPREAL, SIM)] + [(b, p, s) for b, p in AIMED.items() for s in (f'real_{b}', 'hlv_fixed')]
with ThreadPoolExecutor(10) as pool:
    got = list(pool.map(lambda j: fuzz.run_test((f'{tmp}/{j[0]}_{j[2]}', j[1], 0, env, j[2])), jobs))


def report(ok, text):
    global bad
    bad += not ok
    print('ok  ' if ok else 'FAIL', text)


MARK, START = 0x00050593, 0x7ff00513            # mv a1, a0 ; li a0, 0x7ff
for who, log, exc in (('spike', 'spike.log', fuzz.SPIKE_EXC), ('cva6', 'trace_rvfi_hart_00.dasm', fuzz.CVA6_EXC)):
    seen, trap = [], False
    for e in fuzz.events(f'{got[0]["dir"]}/{log}', exc, who):
        if not env['lo'] <= e[1] < env['hi']:
            continue
        if e[0] == 'exc':
            trap = True
        elif e[2] == START:
            trap = False
        elif e[2] == MARK:
            seen.append('trap' if trap else int(e[3][0].split('=')[1], 16))
    report(len(seen) == len(checks), f'{who}: {len(seen)} of {len(checks)} checks ran')
    for (name, want), g in zip(checks, seen):
        if g != want or who == 'cva6':
            report(g == want, f'{who:5s} {name:52s} {g if g == "trap" else hex(g)}')
for (name, _, sim), r in zip(jobs, got):
    want = sim.startswith('real_')
    report(bool(r['mismatch']) == want and not r['error'] and not r.get('model'), f'{name} on {sim}: {"shows" if r["mismatch"] else "same as Spike"} {r["error"] or ""}{"" if want else r["mismatch"] or ""}')

d = got[3]['dir']                      # a CPU that forgets to mark the guest's real change must be reported
S, C = fuzz.events(f'{d}/spike.log', fuzz.SPIKE_EXC, 'spike'), fuzz.events(f'{d}/trace_rvfi_hart_00.dasm', fuzz.CVA6_EXC, 'cva6')
i = next(i for i, e in enumerate(C) if e[0] == 'ins' and e[2] == 0x100025f3 and env['lo'] <= e[1] < env['hi'])
C[i] = (*C[i][:3], (f"x11={int(C[i][3][0].split('=')[1], 16) & ~(FS | 1 << 63) | 1 << 13:#x}",), *C[i][4:])
m = fuzz.compare(S, C, fuzz.fp_modified(f'{d}/spike.log', env['vs_handler']))
report(bool(m) and m['row'] == i, 'planted mistake: guest FP change not marked Dirty is reported')
d = got[1]['dir']
S = fuzz.events(f'{d}/spike.log', fuzz.SPIKE_EXC, 'spike')
C = fuzz.events(f'{d}/trace_rvfi_hart_00.dasm', fuzz.CVA6_EXC, 'cva6')
at = [i for i, e in enumerate(C) if e[0] == 'ins' and e[5] and env['lo'] <= e[1] < env['hi']]
report(len(at) == len(KINDS), f'{len(at)} stores seen of {len(KINDS)}; the failed sc is not one')
for kind, i in zip(KINDS, at):
    (addr, value), found = C[i][5], []
    for wrong in [(addr ^ 8, value)] + ([(addr, value ^ 1)] if value is not None else []) + [None]:
        c = list(C)
        c[i] = (*C[i][:5], wrong)
        m = fuzz.compare(list(S), c)
        found.append(bool(m) and m['row'] == i)
    report(all(found) and (value is not None or kind == 'amoadd.d'), f'planted mistakes in {kind}: {sum(found)} of {len(found)} reported (logged value {value if value is None else hex(value)})')
print('FAILED' if bad else 'ALL CHECKS PASSED')
shutil.rmtree(tmp)
