#!/usr/bin/env python3
"""Do the hypervisor's changes between guest runs really take effect?

Every line has a known right answer. Runs on Spike and CVA6. Argument: simulator (default stock).
"""
import shutil, sys, tempfile
sys.path.insert(0, __import__('os').environ.get('FUZZER', '/home/kieran/trigcombo/fuzzer'))
sys.dont_write_bytecode = True
import fuzz
fuzz.FILL = False        # these answers assume pages full of zeros (fuzzer_v2 fills them)
from fuzz import VTVM, SPVP

G1, G2 = fuzz.HMAPS
A, B = fuzz.MAPS
SUM, MXR, FS = 1 << 18, 1 << 19, 3 << 13
checks, body = [], []


def hyp(*actions):
    body.append(fuzz.hyp_call(list(actions), 't0'))


def bits(op, csr, v):
    return f'li t0, {v:#x}; {op} {csr}, t0'


def gmap(m, vmid=None, fence=''):
    return f'li t0, {m} + ({fuzz.OWN_VMID[m] if vmid is None else vmid} << 44); csrw hgatp, t0{fence}'


def check(name, insn, want, page=None):
    """want: 'trap', 'ok', or the value left in a0. The marker tells which instruction it was."""
    if page:
        body.append(f'li s8, {page}')
    body.extend([f'li a0, 0x7ff; {insn}', 'mv a1, a0'])
    checks.append((name, want))


ld = 'ld a0, 0(s8)'
check('map 1: store 0x111', 'li a0, 0x111; sd a0, 0(s8)', 'ok', 'pg_rw')
hyp(gmap(G2))
check('map 2, no fence: other host memory', ld, 0, 'pg_rw')
check('map 2: store 0x222', 'li a0, 0x222; sd a0, 0(s8)', 'ok', 'pg_rw')
check('map 2: page only map 1 allows', ld, 'trap', 'pg_ro')
check('map 2: page only map 2 allows', ld, 'ok', 'pg_ginv')
check('map 2: page writable only here', 'sd a0, 0(s8)', 'ok', 'pg_gro')
hyp(gmap(G1))
check('back to map 1, no fence: 0x111 again', ld, 0x111, 'pg_rw')
check('map 1: page only map 1 allows', ld, 'ok', 'pg_ro')
check('map 1: page only map 2 allows', ld, 'trap', 'pg_ginv')
check('map 1: page writable only in map 2', 'sd a0, 0(s8)', 'trap', 'pg_gro')
hyp(gmap(G2, 2, '; hfence.gvma'))
check('shared VMID + fence: map 2', ld, 0x222, 'pg_rw')
hyp(gmap(G1, 2, '; li t1, 2; hfence.gvma x0, t1'))
check('shared VMID + fence: map 1', ld, 0x111, 'pg_rw')
hyp(gmap(G1))
hyp(bits('csrs', 'hstatus', VTVM))
check('VTVM=1: guest may not change satp', 'csrr a0, satp', 'trap')
check('VTVM=1: guest may not flush', 'sfence.vma', 'trap')
hyp(bits('csrc', 'hstatus', VTVM))
check('VTVM=0: guest may flush', 'sfence.vma', 'ok')
hyp(bits('csrw', 'hcounteren', 0))
check('counters closed to guest', 'csrr x0, cycle', 'trap')
hyp(bits('csrw', 'hcounteren', 1))
check('cycle counter open to guest', 'csrr x0, cycle', 'ok')
check('instret still closed', 'csrr x0, instret', 'trap')
hyp(bits('csrc', 'sstatus', FS))
check('hypervisor turned FP off (sstatus)', 'fadd.d f1, f2, f3', 'trap')
hyp(bits('csrs', 'sstatus', FS))
check('FP on again', 'fadd.d f1, f2, f3', 'ok')
hyp(bits('csrc', 'vsstatus', FS))
check('hypervisor turned FP off (vsstatus)', 'fadd.d f1, f2, f3', 'trap')
hyp(bits('csrs', 'vsstatus', FS))
check('FP on again', 'fadd.d f1, f2, f3', 'ok')
hyp(bits('csrc', 'vsstatus', SUM))
check('hypervisor cleared guest SUM', ld, 'trap', 'pg_user')
hyp(bits('csrs', 'vsstatus', SUM))
check('hypervisor set guest SUM', ld, 'ok', 'pg_user')
check('execute-only page', ld, 'trap', 'pg_xo')
hyp(bits('csrs', 'sstatus', MXR))
check('hypervisor MXR opens it', ld, 'ok', 'pg_xo')
hyp(bits('csrc', 'sstatus', MXR))
hyp(f'li t0, {B} + (1 << 44); csrw vsatp, t0')
check('hypervisor switched guest page table', ld, 0, 'pg_rw')
hyp(f'li t0, {A}; csrw vsatp, t0')
check('and back', ld, 0x111, 'pg_rw')
body.append('li s8, pg_rw')
body.append(fuzz.hyp_call(['li a0, 0x7ff', 'hlv.d a0, (s8)', 'mv a1, a0'], 't0'))
checks.append(('hypervisor reads guest memory (hlv)', 0x111))
body.append('li s8, pg_user')
body.append(fuzz.hyp_call([bits('csrc', 'hstatus', SPVP), 'li a0, 0x7ff', 'hlv.d a0, (s8)', 'mv a1, a0'], 't0'))
checks.append(('hlv as guest user: user page', 'ok'))
body.append('li s8, pg_rw')
body.append(fuzz.hyp_call(['li a0, 0x7ff', 'hlv.d a0, (s8)', 'mv a1, a0'], 't0'))
checks.append(('hlv as guest user: kernel page', 'trap'))
check('direct hypervisor register access traps', 'csrr a0, hgatp', 'trap')

tmp = tempfile.mkdtemp()
env = fuzz.build_env((f'{tmp}/env', 5, []))
res = fuzz.run_test((f'{tmp}/t', body, 0, env, sys.argv[1] if len(sys.argv) > 1 else 'stock'))
bad = 0
MARK, START = 0x00050593, 0x7ff00513            # mv a1, a0 ; li a0, 0x7ff
for who, log, exc in (('spike', f'{tmp}/t/spike.log', fuzz.SPIKE_EXC), ('cva6', f'{tmp}/t/trace_rvfi_hart_00.dasm', fuzz.CVA6_EXC)):
    got, trap = [], False
    for e in fuzz.events(log, exc, who):
        if not env['lo'] <= e[1] < env['hi']:
            continue
        if e[0] == 'exc':
            trap = True
        elif e[2] == START:
            trap = False
        elif e[2] == MARK:
            got.append('trap' if trap else int(e[3][0].split('=')[1], 16))
    if len(got) != len(checks):
        print(f'FAIL {who}: saw {len(got)} of {len(checks)} checks')
        bad += 1
    for (n, want), g in zip(checks, got):
        ok = g == want or want == 'ok' and g != 'trap'
        bad += not ok
        if not ok or who == 'cva6':
            print(f'{"ok  " if ok else "FAIL"} {who:5s} {n:42s} -> {g if g == "trap" else hex(g)}')
print('mismatch between simulators:', res['mismatch'], ' error:', res['error'])
print('FAILED' if bad or res['mismatch'] or res['error'] else f'ALL {len(checks)} CHECKS PASSED ON BOTH')
shutil.rmtree(tmp)
