#!/usr/bin/env python3
"""Do SUM, MXR and satp switches really change what the fuzzer's guest can access?

Runs accesses with a known right answer on Spike and CVA6. Prints one line per check.
"""
import os, re, shutil, sys, tempfile
sys.path.insert(0, __import__('os').environ.get('FUZZER', '/home/kieran/trigcombo/fuzzer'))
sys.dont_write_bytecode = True
import fuzz
fuzz.FILL = False        # these answers assume pages full of zeros (fuzzer_v2 fills them)

SUM, MXR = 1 << 18, 1 << 19
def status(v): return [f'li t0, {SUM | MXR:#x}; csrc sstatus, t0', f'li t0, {v:#x}; csrs sstatus, t0']
def switch(m, asid=None, fence=''): 
    asid = fuzz.OWN_ASID[m] if asid is None else asid
    return [f'li t0, {m} + ({asid} << 44); csrw satp, t0{fence}']
A, B = fuzz.MAPS
checks, body = [], []
def access(name, op, page, want):
    """want: 'trap' or the loaded value or 'ok'"""
    body.extend([f'li s8, {page}', f'{op} a0, 0(s8)']); checks.append((name, op, want))

for v, n in ((0, 'SUM=0 MXR=0'), (SUM, 'SUM=1 MXR=0'), (MXR, 'SUM=0 MXR=1'), (SUM | MXR, 'SUM=1 MXR=1')):
    body += status(v)
    access(f'{n}  user-owned page', 'ld', 'pg_user', 'ok' if v & SUM else 'trap')
    access(f'{n}  execute-only page', 'ld', 'pg_xo', 'ok' if v & MXR else 'trap')
    access(f'{n}  user+execute-only page', 'ld', 'pg_uxo', 'ok' if v == SUM | MXR else 'trap')
body += status(SUM) + switch(A) + ['li a0, 0x111']
access('table A: store 0x111', 'sd', 'pg_rw', 'ok')
body += switch(B)
access('table B, no fence: other memory', 'ld', 'pg_rw', 0)
body += ['li a0, 0x222']
access('table B: store 0x222', 'sd', 'pg_rw', 'ok')
access('table B: page invalid only in A', 'ld', 'pg_inv', 'ok')
access('table B: page valid only in A', 'ld', 'pg_user', 'trap')
body += switch(A)
access('back to A, no fence: 0x111 again', 'ld', 'pg_rw', 0x111)
access('back to A: page valid only in A', 'ld', 'pg_user', 'ok')
access('back to A: page invalid only in A', 'ld', 'pg_inv', 'trap')
for m, want, how in ((B, 0x222, '; sfence.vma'), (A, 0x111, '; li t1, 2; sfence.vma x0, t1'), (B, 0x222, '; li t1, 2; sfence.vma x0, t1')):
    body += switch(m, 2, how)
    access(f'shared ASID + fence, table {"AB"[m == B]}', 'ld', 'pg_rw', want)

tmp = tempfile.mkdtemp()
env = fuzz.build_env((f'{tmp}/env', 5, []))
res = fuzz.run_test((f'{tmp}/t', body, 0, env, sys.argv[1] if len(sys.argv) > 1 else 'stock'))
bad = 0
for who, log, exc in (('spike', f'{tmp}/t/spike.log', fuzz.SPIKE_EXC), ('cva6', f'{tmp}/t/trace_rvfi_hart_00.dasm', fuzz.CVA6_EXC)):
    ev = [e for e in fuzz.events(log, exc, who) if env['lo'] <= (e[1] if isinstance(e[1], int) else int(e[1], 16)) < env['hi']]
    got = []
    for e in ev:
        if e[0] == 'exc': got.append('trap')
        elif e[2] & 0x707f in (0x3003, 0x3023): got.append(int(e[3][0].split('=')[1], 16) if e[2] & 0x7f == 3 and e[3] else 'ok')
    if len(got) != len(checks): print(who, 'saw', len(got), 'accesses, expected', len(checks)); bad += 1
    for (n, op, want), g in zip(checks, got):
        ok = g == want or (want == 'ok' and g != 'trap'); bad += not ok
        print(f'{"ok  " if ok else "FAIL"} {who:5s} {n:42s} {op} -> {g if isinstance(g, str) else hex(g)}')
print('mismatch between simulators:', res['mismatch'], ' error:', res['error'])
print('FAILED' if bad or res['mismatch'] or res['error'] else 'ALL CHECKS PASSED')
shutil.rmtree(tmp)
