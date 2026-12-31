#!/usr/bin/env python3
"""Do ebreak, the device page and programs on the host really work?

Every line has a known right answer: the result, who ran it and, for a trap, who
handled it. Runs on Spike and CVA6, in both kinds of environment.
Argument: simulator (default stock).
"""
import shutil, subprocess, sys, tempfile
from concurrent.futures import ThreadPoolExecutor
sys.path.insert(0, __import__('os').environ.get('FUZZER', '/home/kieran/trigcombo/fuzzer'))
sys.dont_write_bytecode = True
import fuzz
fuzz.FILL = False        # these answers assume pages full of zeros (fuzzer_v2 fills them)
from fuzz import C_BRK, C_UCALL, HU

MARK, START = 0x00050593, 0x7ff00513            # mv a1, a0 ; li a0, 0x7ff
sim = sys.argv[1] if len(sys.argv) > 1 else 'stock'
ld, probe = 'ld a0, 0(s8)', lambda insn: ['li a0, 0x7ff', insn, 'mv a1, a0']
KERNEL, GUEST, HOST = 'kernel or hypervisor', 'guest program', 'host program'
V = 0x7fffffff12345678


def run(delegate):
    checks, body, low = [], [], 'hypervisor' if delegate else 'machine'

    def add(wrap, who):
        def f(name, insn, want, by=None, page=None):
            body.append(wrap([f'li s8, {page}'] * bool(page) + probe(insn)))
            checks.append((name, want, by, who))
        return f

    def hyp(*actions):
        body.append(fuzz.hyp_call(list(actions), 't0'))

    kernel = add('; '.join, KERNEL)
    hyper = add(lambda x: fuzz.hyp_call(x, 't0'), KERNEL)
    guest = add(lambda x: fuzz.user_run(x, 't0', 't1'), GUEST)
    host = add(lambda x: fuzz.hyp_call([fuzz.host_run(x, 't0', 't1')], 't0'), HOST)
    bits = lambda op, csr, v: f'li t0, {v:#x}; {op} {csr}, t0'
    write = lambda v, insn='sd a0, 0(s8)': f'li a0, {v:#x}; {insn}'

    # ebreak
    kernel('ebreak in the guest kernel', 'ebreak', 'trap', low)
    guest('ebreak in a guest program', 'ebreak', 'trap', low)
    host('ebreak in a host program', 'ebreak', 'trap', low)
    hyper('ebreak in the hypervisor', 'ebreak', 'trap', low)
    hyp(bits('csrw', 'hedeleg', C_UCALL | C_BRK))
    kernel('ebreak handed to the guest', 'ebreak', 'trap', 'guest' if delegate else 'machine')
    host('hedeleg does not affect the host', 'ebreak', 'trap', low)
    hyp(bits('csrw', 'hedeleg', C_UCALL))
    # device
    kernel('device: write and read back', write(V) + '; li a0, 0; ' + ld, V, page='pg_dev')
    kernel('device: read 4 bytes', 'lw a0, 4(s8)', V >> 32, page='pg_dev')
    kernel('device: read 1 byte', 'lbu a0, 1(s8)', V >> 8 & 0xff, page='pg_dev')
    kernel('device: write 2 bytes', 'li a0, 0x4444; sh a0, 2(s8); ' + ld, V & ~0xffff0000 | 0x44440000, page='pg_dev')
    kernel('device: write 1 byte', 'li a0, 0x55; sb a0, 0(s8); ' + ld, V & ~0xffff00ff | 0x44440055, page='pg_dev')
    kernel('device: FP store', 'li a0, 0x321; fmv.d.x f1, a0; fsd f1, 0(s8); li a0, 0; ' + ld, 0x321, page='pg_dev')
    guest('device: guest program may not', ld, 'trap', low, 'pg_dev')
    hyper('device: hypervisor sees the same', ld, 0x321, page='pg_dev')
    host('device: host program too', ld, 0x321, page='pg_dev')
    hyp('li t0, map_g2_hgatp + (1 << 44); csrw hgatp, t0')
    kernel('second host map: device read-only, read', ld, 0x321, page='pg_dev')
    kernel('second host map: device read-only, write', 'sd a0, 0(s8)', 'trap', low, 'pg_dev')
    hyp('li t0, map_os_hgatp; csrw hgatp, t0')
    body.append('li t0, map_b_vsatp + (1 << 44); csrw satp, t0')
    kernel('second guest map: normal memory instead', ld, 0, page='pg_dev')
    body.append('li t0, map_os_vsatp; csrw satp, t0')
    kernel('and the device again', ld, 0x321, page='pg_dev')
    # programs on the host
    kernel('guest writes 0x111 to its user page', write(0x111), 0x111, page='pg_user')
    host('host program: own memory, not the guest\'s', ld, 0, page='pg_user')
    host('host program: write 0x222', write(0x222), 0x222, page='pg_user')
    kernel('guest page unchanged', ld, 0x111, page='pg_user')
    host('host program: still 0x222', ld, 0x222, page='pg_user')
    host('host program: hypervisor page', ld, 'trap', low, 'pg_rw')
    host('host program: read-only page, write', 'sd a0, 0(s8)', 'trap', low, 'pg_ro')
    host('host program: unmapped page', ld, 'trap', low, 'pg_inv')
    host('host program: page guest cannot reach', ld, 'ok', page='pg_ginv')
    host('host program: kernel register', 'csrr a0, sscratch', 'trap', low)
    host('host program: hypervisor register', 'csrr a0, hgatp', 'trap', low)
    host('host program: hlv not allowed', 'hlv.d a0, (s8)', 'trap', low, 'pg_rw')
    hyp(bits('csrs', 'hstatus', HU))
    kernel('guest writes 0x333', write(0x333), 0x333, page='pg_rw')
    host('host program: hlv allowed by HU', 'hlv.d a0, (s8)', 0x333, page='pg_rw')
    hyp(bits('csrc', 'hstatus', HU))
    host('host program: counter open', 'csrr x0, cycle', 'ok')
    hyp(bits('csrw', 'scounteren', 0))
    host('host program: counter closed', 'csrr x0, cycle', 'trap', low)
    # scounteren is one register for host and guest: there is no copy for the guest
    guest('guest program: closed too, same register', 'csrr x0, cycle', 'trap', low)
    hyp(bits('csrw', 'scounteren', 7), bits('csrw', 'hcounteren', 0))
    host('hcounteren does not affect the host', 'csrr x0, cycle', 'ok')
    kernel('but does affect the guest', 'csrr x0, cycle', 'trap', low)
    hyp(bits('csrc', 'sstatus', fuzz.FS))
    host('host program: FP off', 'fadd.d f1, f2, f3', 'trap', low)
    hyp(bits('csrs', 'sstatus', fuzz.FS), bits('csrc', 'vsstatus', fuzz.FS))
    host('guest FP off does not affect the host', 'fadd.d f1, f2, f3', 'ok')
    kernel('guest is still a guest afterwards', 'csrr a0, hgatp', 'trap', low)

    env = fuzz.build_env((f'{tmp}/env{delegate}', 5, [], delegate))
    d = f'{tmp}/t{delegate}'
    res = fuzz.run_test((d, body, 0, env, sim))
    nm = subprocess.run(['nm', env['elf']], capture_output=True, text=True).stdout
    at = {int(a, 16): n for a, _, n in (x.split() for x in nm.splitlines() if len(x.split()) == 3)}
    place = lambda pc: next((w for x, w in ((0, KERNEL), (env['delta'], GUEST), (env['hdelta'], HOST))
                             if env['lo'] <= pc - x < env['hi']), None)
    out, bad = [f'--- faults {"are passed on" if delegate else "go to the machine level"}'], 0
    for who, log, exc in (('spike', f'{d}/spike.log', fuzz.SPIKE_EXC), ('cva6', f'{d}/trace_rvfi_hart_00.dasm', fuzz.CVA6_EXC)):
        got, by, last = [], None, False
        for e in fuzz.events(log, exc, who):
            if last and e[0] == 'ins':
                by = {'vs_handler': 'guest', 'hs_handler': 'hypervisor'}.get(at.get(e[1]), 'machine')
            last = e[0] == 'exc'
            if e[0] == 'ins' and place(e[1]):
                if e[2] == START:
                    by = None
                elif e[2] == MARK:
                    w = place(e[1])
                    assert e[4] == ('1' if w == KERNEL else '0'), 'unexpected privilege'
                    got.append(('trap' if by else int(e[3][0].split('=')[1], 16), by, w))
        if len(got) != len(checks):
            out.append(f'FAIL {who}: saw {len(got)} of {len(checks)} checks')
            bad += 1
        for (n, want, whom, w), g in zip(checks, got):
            ok = (g[0] == want or want == 'ok' and g[0] != 'trap') and g[1:] == (whom, w)
            bad += not ok
            if not ok or who == 'cva6':
                out.append(f'{"ok  " if ok else "FAIL"} {who:5s} {n:42s} -> {g[0] if g[0] == "trap" else hex(g[0])}'
                           f'{" handled by " + g[1] if g[1] else ""} ({g[2]})')
    out.append(f'mismatch between simulators: {res["mismatch"]}  error: {res["error"]}')
    print('\n'.join(out))
    return len(checks), bad or res['mismatch'] or res['error']


tmp = tempfile.mkdtemp()
with ThreadPoolExecutor(2) as pool:
    (n1, b1), (n2, b2) = pool.map(run, (False, True))
shutil.rmtree(tmp)
print('FAILED' if b1 or b2 else f'ALL {n1 + n2} CHECKS PASSED ON BOTH')
