#!/usr/bin/env python3
"""Do guest programs, guest returns and guest-handled faults really work?

Every line has a known right answer: the result, the privilege it ran at (user or
kernel) and, for a trap, who handled it. Runs on Spike and CVA6, in both kinds of
environment. Argument: simulator (default stock).
"""
import shutil, subprocess, sys, tempfile
sys.path.insert(0, __import__('os').environ.get('FUZZER', '/home/kieran/trigcombo/fuzzer'))
sys.dont_write_bytecode = True
import fuzz
fuzz.FILL = False        # these answers assume pages full of zeros (fuzzer_v2 fills them)
from fuzz import C_ILL, C_UCALL, C_LPF, C_SPF, VTSR

MARK, START = 0x00050593, 0x7ff00513            # mv a1, a0 ; li a0, 0x7ff
sim = sys.argv[1] if len(sys.argv) > 1 else 'stock'
ld, probe = 'ld a0, 0(s8)', lambda insn: ['li a0, 0x7ff', insn, 'mv a1, a0']


def run(delegate):
    checks, body = [], []

    def hyp(csr, op, v):
        body.append(fuzz.hyp_call([f'li t0, {v:#x}; {op} {csr}, t0'], 't0'))

    def user(name, insn, want, by=None, page=None, mode='0'):
        body.append(fuzz.user_run([f'li s8, {page}'] * bool(page) + probe(insn), 't0', 't1'))
        checks.append((name, want, by, mode))

    def kernel(name, insn, want, by=None, page=None):
        body.extend([f'li s8, {page}'] * bool(page) + ['; '.join(probe(insn))])
        checks.append((name, want, by, '1'))

    low = 'hypervisor' if delegate else 'machine'       # who gets faults the guest does not
    kernel('kernel: write 0x111 to user page (SUM=1)', 'li a0, 0x111; sd a0, 0(s8)', 0x111, page='pg_user')
    user('program: read it back', ld, 0x111, page='pg_user')
    user('program: kernel page', ld, 'trap', low, 'pg_rw')
    user('program: user execute-only page', ld, 'trap', low, 'pg_uxo')
    user('program: kernel register', 'csrr a0, sscratch', 'trap', low)
    user('program: flush translations', 'sfence.vma', 'trap', low)
    user('program: cycle counter', 'csrr x0, cycle', 'ok')
    body.append('li t0, 0; csrw scounteren, t0')
    user('program: counter closed by kernel', 'csrr x0, cycle', 'trap', low)
    kernel('kernel: same counter still open', 'csrr x0, cycle', 'ok')
    body.append(fuzz.sret_to('t0', 't1', 80, False))
    kernel('kernel after sret to itself: still kernel', ld, 'ok', page='pg_rw')
    hyp('hstatus', 'csrs', VTSR)
    user('VTSR=1: program cannot be started', ld, 'ok', page='pg_rw', mode='1')
    hyp('hstatus', 'csrc', VTSR)
    user('VTSR=0: program starts again', ld, 'trap', low, 'pg_rw')
    if delegate:
        hyp('hedeleg', 'csrw', C_UCALL | C_LPF)
        user('load faults given to guest: program', ld, 'trap', 'guest', 'pg_rw')
        kernel('load faults given to guest: kernel', ld, 'trap', 'guest', 'pg_inv')
        user('store faults are not', 'sd a0, 0(s8)', 'trap', 'hypervisor', 'pg_rw')
        hyp('hedeleg', 'csrw', C_UCALL | C_SPF | C_ILL)
        user('store faults given to guest', 'sd a0, 0(s8)', 'trap', 'guest', 'pg_rw')
        user('load faults no longer are', ld, 'trap', 'hypervisor', 'pg_rw')
        kernel('illegal instruction given to guest', 'csrr a0, mstatus', 'trap', 'guest')
        kernel('guest page fault stays with hypervisor', ld, 'trap', 'hypervisor', 'pg_ginv')
        hyp('hedeleg', 'csrw', 0)
        user('hypervisor takes the program\'s call', ld, 0x111, page='pg_user')
        kernel('and the kernel continues', ld, 'ok', page='pg_rw')

    tmp = tempfile.mkdtemp()
    env = fuzz.build_env((f'{tmp}/env', 5, [], delegate))
    res = fuzz.run_test((f'{tmp}/t', body, 0, env, sim))
    nm = subprocess.run(['nm', env['elf']], capture_output=True, text=True).stdout
    at = {int(a, 16): n for a, _, n in (l.split() for l in nm.splitlines() if len(l.split()) == 3)}
    bad = 0
    for who, log, exc in (('spike', f'{tmp}/t/spike.log', fuzz.SPIKE_EXC), ('cva6', f'{tmp}/t/trace_rvfi_hart_00.dasm', fuzz.CVA6_EXC)):
        got, by, last = [], None, False
        for e in fuzz.events(log, exc, who):
            if last and e[0] == 'ins':
                by = {'vs_handler': 'guest', 'hs_handler': 'hypervisor'}.get(at.get(e[1]), 'machine')
            last = e[0] == 'exc'
            if e[0] == 'ins' and any(env['lo'] <= e[1] - x < env['hi'] for x in (0, env['delta'])):
                if e[2] == START:
                    by = None
                elif e[2] == MARK:
                    got.append(('trap' if by else int(e[3][0].split('=')[1], 16), by, e[4]))
        if len(got) != len(checks):
            print(f'FAIL {who}: saw {len(got)} of {len(checks)} checks')
            bad += 1
        for (n, want, whom, mode), g in zip(checks, got):
            ok = (g[0] == want or want == 'ok' and g[0] != 'trap') and g[1:] == (whom, mode)
            bad += not ok
            if not ok or who == 'cva6':
                print(f'{"ok  " if ok else "FAIL"} {who:5s} {n:42s} -> {g[0] if g[0] == "trap" else hex(g[0])}'
                      f'{" handled by " + g[1] if g[1] else ""} (ran as {"program" if g[2] == "0" else "kernel"})')
    print('mismatch between simulators:', res['mismatch'], ' error:', res['error'])
    shutil.rmtree(tmp)
    return len(checks), bad or res['mismatch'] or res['error']


print('--- faults go to the machine level')
n1, b1 = run(False)
print('--- faults are passed on')
n2, b2 = run(True)
print('FAILED' if b1 or b2 else f'ALL {n1 + n2} CHECKS PASSED ON BOTH')
