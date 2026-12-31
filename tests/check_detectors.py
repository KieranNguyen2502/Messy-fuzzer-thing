#!/usr/bin/env python3
"""Do the pair detectors fire when they should, and stay silent when they should not?

Every pair has at least one short program that contains it and at least one near miss: the
same ingredients with one thing wrong (an instruction in between, another page, nothing that
depends on the change). Each program is its own test, run on Spike.
Then the model behind the detectors is broken on purpose in several ways: each must be noticed.
"""
import collections, random, shutil, sys, tempfile
from concurrent.futures import ProcessPoolExecutor
sys.path.insert(0, __import__('os').environ.get('FUZZER', '/home/kieran/trigcombo/fuzzer'))
sys.dont_write_bytecode = True
import detectors, fuzz
from fuzz import C_BRK, C_ILL, C_UCALL, VTSR, VTVM

SUM, MXR, FS = 1 << 18, 1 << 19, fuzz.FS
H = lambda *actions: fuzz.hyp_call(list(actions), 't0')
U = lambda *insns: fuzz.user_run(list(insns), 't0', 't1')
SRET = 'li t1, 0x100; csrc sstatus, t1; ' + fuzz.sret_to('t0', 't1', 80, False)
bits = lambda op, csr, v: f'li t1, {v:#x}; {op} {csr}, t1'
at = lambda reg, page: f'li {reg}, {page}'
sum_on, exits, nop = bits('csrs', 'sstatus', SUM), 'csrr a1, hgatp', 'nop'
G2, B = 'li t1, map_g2_hgatp + (1 << 44); csrw hgatp, t1', 'li t1, map_b_vsatp + (1 << 44); csrw satp, t1'
load, store, amo, fp = 'ld a2, 0(s8)', 'sd a2, 0(s8)', 'amoadd.d a3, a2, (s8)', 'fadd.d f1, f2, f3'
dev = at('s9', 'pg_dev')
user, ginv = at('s8', 'pg_user'), at('s8', 'pg_ginv')

# Tests start with SUM on, so every program first turns it off.
START = [bits('csrc', 'sstatus', SUM), nop]
# (pair, should it fire?, program[, only in environments that pass faults on?])
CASES = [
    (1, 1, [H(G2), user, sum_on, store]), (1, 0, [user, sum_on, store]), (1, 0, [at('s8', 'pg_gro'), sum_on, store]),
    (2, 1, [bits('csrc', 'sstatus', FS), fp]), (2, 1, ['fsrmi 1', fp]), (2, 0, [bits('csrc', 'sstatus', FS), nop, fp]),
    (2, 0, ['fsrmi 1', 'fld f1, 0(s8)']), (2, 0, [bits('csrs', 'sstatus', MXR), fp]),
    (3, 1, [dev, 'ld a2, 0(s9)', 'csrw sscratch, a3']), (3, 1, [dev, 'sd a2, 0(s9)', nop, 'csrw sscratch, a3']),
    (3, 0, [dev, 'ld a2, 0(s9)', nop, nop, 'csrw sscratch, a3']), (3, 0, [load, 'csrw sscratch, a3']),
    (4, 1, [H(bits('csrs', 'hstatus', VTVM)), 'csrr a1, satp']), (4, 0, [H(bits('csrs', 'hstatus', VTVM)), nop, 'csrr a1, satp']),
    (4, 1, [H(G2), load]), (4, 0, [at('s8', 'pg_big'), H(G2), load]),
    (5, 1, [user, sum_on, exits, load]), (5, 0, [user, sum_on, nop, exits, load]), (5, 0, [user, at('s9', 'pg_rw'), sum_on, exits, 'ld a2, 0(s9)', load]),
    (6, 1, [H(nop), 'ebreak']), (6, 0, [H(nop), nop, 'ebreak']),
    (7, 1, [fp, exits]), (7, 0, [fp, nop, exits]), (7, 0, ['add a1, a2, a3', exits]),
    (8, 1, [user, sum_on, 'fld f1, 0(s8)']), (8, 0, [user, sum_on, load, 'fld f1, 0(s8)']), (8, 0, [sum_on, 'fld f1, 0(s8)']),
    (9, 1, ['fdiv.d f1, f2, f3', 'ebreak']), (9, 0, [fp, 'ebreak']), (9, 0, ['fdiv.d f1, f2, f3', nop, 'ebreak']),
    (10, 1, [ginv, at('s9', 'pg_gro'), load, 'sd a2, 0(s9)']), (10, 0, [ginv, load, load]),
    (10, 0, [ginv, at('s9', 'pg_gro'), load, nop, nop, 'sd a2, 0(s9)']),
    (12, 1, ['csrw sepc, a2', exits, nop, 'csrr a3, sepc']), (12, 0, ['csrw sepc, a2', exits, 'csrw sepc, a4', 'csrr a3, sepc']),
    (12, 0, ['csrw sepc, a2', nop, exits, 'csrr a3, sepc']), (12, 0, ['csrw sepc, a2', H('csrw vsepc, a4'), 'csrr a3, sepc']),
    (13, 1, ['csrw scause, a2', 'ebreak']), (13, 0, ['csrw scause, a2', nop, 'ebreak']),
    (14, 1, [user, sum_on, 'csrw sscratch, a3', load]), (14, 0, [user, sum_on, nop, load]), (14, 0, [sum_on, 'csrw sscratch, a3', load]),
    (15, 1, [load, H(G2), B, load]), (15, 0, [load, H(G2, 'hfence.gvma'), B, load]), (15, 0, [load, H(G2), load]), (15, 0, [load, B, load]),
    (16, 1, [H(G2), load]), (16, 0, [at('s9', 'pg_big'), H(G2), 'ld a2, 0(s9)', load]), (16, 0, [H('hfence.gvma'), load]),
    (17, 1, ['csrw sscratch, a3', amo]), (17, 0, ['csrw sscratch, a3', nop, amo]), (17, 0, ['csrw sscratch, a3', load]),
    (17, 1, ['lr.d a1, (s8)', 'csrw sscratch, a3', 'sc.d a2, a3, (s8)']), (17, 0, ['csrw sscratch, a3', 'lr.d a1, (s8)', 'sc.d a2, a3, (s8)']),
    (18, 1, [ginv, 'fld f1, 0(s8)']), (18, 0, [at('s8', 'pg_inv'), 'fld f1, 0(s8)']), (18, 0, [ginv, load]),
    (19, 1, ['andn a2, a4, a5', amo]), (19, 1, [amo, nop, 'andn a4, a3, a5']), (19, 0, ['add a2, a4, a5', amo]),
    (19, 0, ['andn a2, a4, a5', 'li a2, 1', amo]), (19, 0, ['andn a2, a4, a5', nop, nop, amo]), (19, 1, ['fmv.x.d a2, f1', amo]),
    (20, 1, [SRET, 'ebreak']), (20, 0, [SRET, nop, 'ebreak']), (20, 0, [H(nop), 'ebreak']),
    (21, 1, [dev, B, 'ld a2, 0(s9)']), (21, 0, [dev, B, load, 'ld a2, 0(s9)']), (21, 0, [dev, sum_on, 'ld a2, 0(s9)']),
    (22, 1, [H(bits('csrc', 'vsstatus', FS)), nop, fp]), (22, 1, [H(bits('csrc', 'sstatus', FS)), fp]), (22, 0, [H(bits('csrs', 'vsstatus', MXR)), fp]),
    (22, 0, [bits('csrc', 'sstatus', FS), H(nop), fp]),
    (26, 1, ['feq.d a2, f1, f2', 'andn a1, a2, a3']), (26, 1, ['andn a2, a1, a3', 'fmv.d.x f1, a2']), (26, 0, ['feq.d a2, f1, f2', 'andn a1, a4, a3']),
    (26, 0, ['feq.d a2, f1, f2', 'add a1, a2, a3']), (26, 0, ['fmv.x.d a2, f1', 'fmv.d.x f2, a2']),
    (27, 1, [H(G2), dev, 'sd a2, 0(s9)']), (27, 0, [H(G2), dev, 'ld a2, 0(s9)']), (27, 0, [H(G2), at('s8', 'pg_ro'), load]),
    (28, 1, [SRET, exits]), (28, 0, [SRET, nop, exits]),
    (30, 1, [dev, 'fld f1, 0(s9)']), (30, 0, [dev, 'ld a2, 0(s9)']), (30, 0, ['fld f1, 0(s8)']),
    (31, 1, [dev, 'sd a2, 0(s9)', exits]), (31, 0, [dev, 'ld a2, 0(s9)', exits]), (31, 0, [dev, 'sd a2, 0(s9)', nop, exits]), (31, 0, [store, exits]),
    (32, 1, [U(fp)]), (32, 0, [U(nop, fp)]), (32, 0, [SRET, fp]),
    (32, 1, ['lla t0, 80f; li t1, user_delta; add t0, t0, t1; csrw sepc, t0; li t1, 0x100; csrc sstatus, t1; fdiv.d f1, f2, f3; sret; 80: nop; li x31, 0x5a5; ecall; li x31, 0']),
    (33, 1, [ginv, 'csrw sepc, a2', load]), (33, 0, [ginv, 'csrw sepc, a2', nop, load]), (33, 0, [at('s8', 'pg_inv'), 'csrw sepc, a2', load]),
    (36, 1, [H(bits('csrw', 'hedeleg', C_UCALL | C_BRK)), nop, 'ebreak'], True), (36, 0, [H(bits('csrw', 'hedeleg', C_UCALL | C_BRK)), 'ebreak'], False),
    (36, 0, [H(bits('csrw', 'hedeleg', C_UCALL | C_ILL)), 'ebreak'], True),
    (37, 1, [SRET]), (37, 0, [SRET.replace('; sret', '; nop; sret')]),
    (38, 1, [H(bits('csrs', 'hstatus', VTSR)), SRET]), (38, 0, [H(bits('csrs', 'hstatus', VTVM)), SRET]), (38, 0, [H(nop), SRET]),
    (39, 1, [H(bits('csrw', 'hcounteren', 0)), 'csrr x0, cycle']), (39, 0, [H(bits('csrw', 'hcounteren', 1)), 'csrr x0, cycle']),
    (39, 1, [H(bits('csrs', 'hstatus', VTVM)), nop, 'csrr a1, satp']), (39, 0, ['csrr x0, cycle', 'csrr a1, satp']),
    (40, 1, [user, sum_on, amo]), (40, 0, [user, sum_on, store, amo]), (40, 1, [B, 'sfence.vma', amo]), (40, 0, [B, amo]), (40, 0, [sum_on, amo]),
]
assert {c[0] for c in CASES if c[1]} == {c[0] for c in CASES if not c[1]} == set(detectors.NAMES)


def run(job):
    i, deleg, (pair, want, body, *_) = job
    res = fuzz.run_test((f'{tmp}/c{i}{deleg}', START + body, 0, envs[deleg], 'none'))
    if res['error'] or res['model'] or (pair in res['combos']) != bool(want):
        return f'FAIL pair {pair}, want {"hit" if want else "no hit"}, got {res["combos"]} {res["error"]} {res["model"][:2]}: {body}'


F = detectors.V | detectors.R | detectors.W | detectors.X | detectors.AD
MISTAKES = {'second guest table: pg_noa for the kernel': lambda m: m.second.update(pg_noa=F),
            'first guest table: pg_ro writable': lambda m: m.first.update(pg_ro=(F, 1, 1, 1)),
            'first host map: pg_ginv valid': lambda m: m.first.update(pg_ginv=(F, 1, 1, 1)),
            'second host map: pg_ro valid': lambda m: m.host2.update(pg_ro=(False, F | detectors.U)),
            'second host map: device writable': lambda m: m.host2.update(pg_dev=(False, F | detectors.U)),
            'traps never go to the guest': lambda m: setattr(m, 'handler', lambda s, c: c and ('M' if not s['medeleg'] >> c & 1 else 'HS'))}


class Broken(detectors.Model):
    def __init__(self, env):
        super().__init__(env)
        self.second = dict(self.second)
        MISTAKES[self.mistake](self)


class Counting(detectors.Model):
    def outcome(self, s, e, user, va):
        o = super().outcome(s, e, user, va)
        if detectors.access(e.enc):
            count['predicted' if o else 'skipped'] += 1
        return o


def random_program(i):
    """(does the model disagree with Spike?, coverage, which planted mistakes are noticed)"""
    global count
    count, env, right = collections.Counter(), envs[bool(i % 2)], detectors.Model
    r = random.Random(f'model{i}')
    d = f'{tmp}/r{i}'
    res = fuzz.run_test((d, [fuzz.gen_insn(r) for _ in range(50)], 0, env, 'none'))
    noticed = []
    try:
        detectors.Model = Counting
        detectors.detect(f'{d}/spike.log', env)
        detectors.Model = Broken
        for name in MISTAKES:
            Broken.mistake = name
            if detectors.detect(f'{d}/spike.log', env)[1]:
                noticed.append(name)
    finally:
        detectors.Model = right
    return bool(res['model'] or res['error']), count, noticed


N = 300
tmp = tempfile.mkdtemp()
with ProcessPoolExecutor(2) as pool:
    envs = dict(zip((False, True), pool.map(fuzz.build_env, [(f'{tmp}/e0', 5, [], False), (f'{tmp}/e1', 6, [], True)])))
jobs = [(i, deleg, c) for i, c in enumerate(CASES) for deleg in (c[3:] or (False, True))]
with ProcessPoolExecutor(10) as pool:           # started after envs exists, so the workers see it
    failed = [x for x in pool.map(run, jobs) if x]
    checked = list(pool.map(random_program, range(N)))
print('\n'.join(failed))
print(f'{len(CASES)} programs ({sum(c[1] for c in CASES)} with the pair, {sum(not c[1] for c in CASES)} near misses), '
      f'{len(jobs)} runs, {len(failed)} wrong')
wrong, covered = sum(w for w, _, _ in checked), sum((c for _, c, _ in checked), collections.Counter())
print(f'random programs where the model disagrees with Spike: {wrong} of {N}; guest memory accesses: {dict(covered)}')
seen = collections.Counter(x for _, _, noticed in checked for x in noticed)
for name in MISTAKES:
    print(f'planted mistake "{name}": noticed in {seen[name]} of {N} programs')
shutil.rmtree(tmp)
print('FAILED' if failed or wrong or len(seen) < len(MISTAKES) else 'ALL DETECTOR CHECKS PASSED')
