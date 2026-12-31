#!/usr/bin/env python3
"""Programs aimed at the bugs that 2,000 random tests did not find (pilot rounds 1 and 2).

Every program runs on Spike, on the CPU with the bug and on hlv_fixed. "SHOWS" = differs from Spike only
on the CPU with the bug. The probe CPU (scripts/build_probe_cpu.py) tells whether the bug's condition occurred at
all: cycles beyond those of an empty program. Argument: names of bugs (default all).
"""
import collections, os, re, shutil, sys, tempfile
from concurrent.futures import ThreadPoolExecutor
sys.path.insert(0, __import__('os').environ.get('FUZZER', '/home/kieran/trigcombo/fuzzer'))
sys.dont_write_bytecode = True
import fuzz
SUM, MXR, FS, HU = 1 << 18, 1 << 19, 3 << 13, 1 << 9
hyp = lambda *a: fuzz.hyp_call(list(a), 't0')
bits = lambda op, csr, v: f'li t0, {v:#x}; {op} {csr}, t0'
nops = lambda n: '; '.join(['nop'] * n) or 'nop'
gmap2 = f'li t0, {fuzz.HMAPS[1]} + (1 << 44); csrw hgatp, t0'
flush = 'sfence.vma; hfence.gvma; hfence.vvma'
P = {}

# HLVX on a page without X whose translation is already cached
P['3843'] = {
    'hypervisor: hlv, hlvx on the same page': ['li s8, pg_rw', hyp('hlv.d a1, (s8)', 'hlvx.wu a2, (s8)')],
    'guest ld, then hypervisor hlvx': ['li s8, pg_rw', 'ld a1, 0(s8)', hyp('hlvx.wu a2, (s8)')],
    'control: hlvx alone, nothing cached': ['li s8, pg_rw', hyp(flush, 'hlvx.wu a2, (s8)')],
    'NEW PAGE without X: hlv, hlvx': ['li s8, pg_ro', hyp('hlv.d a1, (s8)', 'hlvx.wu a2, (s8)')],
    'NEW PAGE without X: guest ld, hlvx': ['li s8, pg_ro', 'ld a1, 0(s8)', hyp('hlvx.wu a2, (s8)')],
    'NEW PAGE without X: hlvx, nothing cached': ['li s8, pg_ro', hyp(flush, 'hlvx.wu a2, (s8)')]}

# second stage of pg_xo is execute-only in map 2; the guest's own MXR opens only the first stage
opened = [hyp(gmap2, bits('csrs', 'vsstatus', MXR)), 'li s8, pg_xo']
P['hlvreuse'] = {
    'hlvx, then hlv': [*opened, hyp('hlvx.wu a1, (s8)', 'hlv.d a2, (s8)')],
    'hlvx, then guest ld': [*opened, hyp('hlvx.wu a1, (s8)'), 'ld a2, 0(s8)'],
    'control: hlv alone': [*opened, hyp('hlv.d a2, (s8)')]}

# SD one cycle behind FS: read the status right after the instruction that makes FS dirty
clean = f'li t0, {FS:#x}; csrc sstatus, t0; li t0, {1 << 13:#x}; csrs sstatus, t0'
P['sdbit'] = {f'{op.split()[0]}, {n} nop, csrr sstatus': [clean, 'nop; nop; nop; nop', f'{op}; ' + (nops(n) + '; ' if n else '') + 'csrr a1, sstatus']
              for op in ('fadd.d f1, f2, f3', 'fmv.d.x f1, a0', 'fld f1, 0(s8)') for n in (0, 1, 2, 3, 6)}

# a load faults on a cached translation in the cycle an earlier load's data arrives
warm = ['li s8, pg_user; li s9, pg_rw', bits('csrs', 'sstatus', SUM), 'ld a1, 0(s8); ld a2, 0(s9)', bits('csrc', 'sstatus', SUM), nops(20)]
P['faultlost'] = {f'{m} good load(s), {n} nop, faulting load': [*warm, '; '.join(['ld a3, 0(s9)', 'ld a4, 8(s9)', 'ld a5, 16(s9)'][:m] + ['nop'] * n + ['ld a6, 0(s8)'])]
                  for m in (1, 2, 3) for n in (0, 1, 2, 3, 4)}

# a faulting load is released twice (loadtwice) or not at all (loadfault): is anything behind or before it lost?
after = {'loads': 'ld a3, 0(s9); ld a4, 8(s9); ld a5, 16(s9)', 'stores': 'sd a1, 24(s9); sd a2, 32(s9)', 'nothing': 'nop', 'atomic': 'amoadd.d a3, a1, (s9)'}
fault = {'cached': warm, 'walk': ['li s8, pg_inv; li s9, pg_rw', 'ld a2, 0(s9)', nops(20)], 'second stage': ['li s8, pg_ginv; li s9, pg_rw', 'ld a2, 0(s9)', nops(20)]}
stress = {f'{k} fault, {s or "no"} delay, then {a}': [*w, 'li a1, 77; li a2, 3', (f'{s} a7, a1, a2; ' if s else '') + f'sd a1, 40(s9); ld a6, 0(s8); {x}',
                                                    'ld a3, 0(s9); ld a4, 24(s9); ld a5, 32(s9); ld a7, 40(s9)']
          for k, w in fault.items() for s in ('', 'div') for a, x in after.items()}
P['loadtwice'], P['loadfault'] = stress, stress

# an instruction walk overlaps the walk of an hlv: different result only where host and guest maps differ
hs = 'sfence.vma; hlv.d a1, (s8); '
P['walkside'] = {f'hypervisor code: fence, hlv, {n} nop': ['li s8, pg_rw', hyp(*[hs + nops(n)] * 4)] for n in (0, 1, 2, 3, 5)}
for far in (0, 1, 2, 4):        # a host program (its address exists only in the host's table) that enters a new page around an hlv
    P['walkside'][f'host program: hlv, {far} nop, jump to a new page'] = [
        'li s8, pg_rw', hyp(bits('csrs', 'hstatus', HU)),
        hyp(flush, fuzz.host_run([f'hlv.d a1, (s8); {nops(far)}; j 91f; .fill 1100, 4, 0x13; 91: nop; nop'], 't0', 't1'))]
P['walkside']['control: the same without hlv'] = [
    'li s8, pg_rw', hyp(bits('csrs', 'hstatus', HU)), hyp(flush, fuzz.host_run(['nop; j 91f; .fill 1100, 4, 0x13; 91: nop; nop'], 't0', 't1'))]

for off in ('vsatp', 'hgatp'):      # the hypervisor reads the guest's memory with one of the two stages switched off
    P['walkside'][f'{off} off, hlv'] = [hyp(f'csrr s3, {off}; csrw {off}, x0; {flush}; li s8, {"PG_RW_GPA" if off == "vsatp" else "pg_rw"}', 'hlv.d a1, (s8)', f'csrw {off}, s3; {flush}')]

P['hlvxwalk'] = {'hlvx on an executable page, nothing cached': ['li s8, pg_xo', hyp(flush, 'hlvx.wu a1, (s8)')],
                 'NEW TABLES without X: the same': ['li s8, pg_xo', hyp(flush, 'hlvx.wu a1, (s8)')],
                 'NEW TABLES without X: hlv instead': ['li s8, pg_rw', hyp(flush, 'hlv.d a1, (s8)')]}
P['3835'] = {}


def tables_without_x(elf, equ, room, code):
    """split_tables(), then take X from the second-stage entries of the guest's page tables for pg_xo and pg_rw."""
    g2 = split(elf, equ, room, code)
    data = bytearray(open(elf, 'rb').read())
    segs = [(int(f[3], 16), int(f[4], 16), int(f[1], 16)) for f in map(str.split, fuzz.tool('riscv64-unknown-elf-readelf', '-lW', elf).splitlines()) if f and f[0] == 'LOAD']
    where = lambda pa: next(off + pa - base for base, size, off in segs if base <= pa < base + size)
    read = lambda pa: int.from_bytes(data[where(pa):where(pa) + 8], 'little')

    def second(gpa):                    # (address of the leaf entry, physical address, size of the page)
        table = (equ('map_os_hgatp') & (1 << 44) - 1) << 12
        for shift in (30, 21, 12):
            at = table + 8 * (gpa >> shift & (2047 if shift == 30 else 511))
            pte = read(at)
            table = (pte >> 10 & (1 << 44) - 1) << 12
            if pte & 14:
                return at, table | gpa & (1 << shift) - 1, shift
    todo = {}
    for page in ('pg_xo', 'pg_rw'):
        gpa = (equ('map_os_vsatp') & (1 << 44) - 1) << 12
        for shift in (30, 21, 12):
            at, pa, size = second(gpa)
            todo[at] = size
            gpa = (read(pa + 8 * (equ(page) >> shift & 511)) >> 10 & (1 << 44) - 1) << 12
    assert set(todo.values()) == {12}, f'page tables sit in large pages: {todo}'
    for at in todo:
        data[where(at):where(at) + 8] = (read(at) & ~8).to_bytes(8, 'little')
    open(elf, 'wb').write(data)
    return g2


def run(job):
    i, name, body, sim = job
    env = envs['page' if 'NEW PAGE' in name else 'tables' if 'NEW TABLES' in name else 'normal']
    gpa = re.search(r'^\s*\.equ\s+pg_rw__gpa\s*,\s*(\w+)', env['text'], re.M).group(1)
    body = [x.replace('PG_RW_GPA', gpa) for x in body]
    r = fuzz.run_test((f'{tmp}/{i}', body, 0, env, sim))
    seen = collections.Counter(re.findall(r'^PROBE (\w+)$', open(f'{tmp}/{i}/cva6.log', errors='replace').read(), re.M)) if sim == 'probe' else None
    shutil.rmtree(f'{tmp}/{i}')
    return seen if sim == 'probe' else r['error'] or r['mismatch']


if __name__ == '__main__':
    tmp = tempfile.mkdtemp()
    split, envs = fuzz.split_tables, {}
    envs['normal'] = fuzz.build_env((f'{tmp}/env', 5, [], False))
    fuzz.PAGES['pg_ro'] += ', x=0'
    envs['page'] = fuzz.build_env((f'{tmp}/env2', 5, [], False))
    fuzz.PAGES['pg_ro'] = fuzz.PAGES['pg_ro'].removesuffix(', x=0')
    fuzz.split_tables = tables_without_x
    envs['tables'] = fuzz.build_env((f'{tmp}/env3', 5, [], False))
    for k, f in zip(envs, ('env', 'env2', 'env3')):
        envs[k]['text'] = ''.join(open(f'{tmp}/{f}/r/{x}').read() for x in os.listdir(f'{tmp}/{f}/r') if x.endswith(('.inc', '.S')))
    jobs = [(b, n, body) for b in (sys.argv[1:] or P) for n, body in P[b].items()]
    base = [(f'b_{k}', 'NEW ' + k.upper() if k != 'normal' else k, ['nop'], 'probe') for k in envs]
    with ThreadPoolExecutor(6) as pool:
        base = dict(zip(envs, pool.map(run, base)))
        got = list(pool.map(run, [(f'{i}_{s}', n, body, s) for i, (b, n, body) in enumerate(jobs) for s in ('real_' + b, 'hlv_fixed', 'probe')]))
    for i, (b, n, _) in enumerate(jobs):
        bug, ref, seen = got[3 * i:3 * i + 3]
        seen = seen - base['page' if 'NEW PAGE' in n else 'tables' if 'NEW TABLES' in n else 'normal']
        print(f'{b:10s} {n:50s} {"FIXED CPU DIFFERS TOO" if ref else "SHOWS" if bug else "same as Spike"}  probe: {dict(seen)}  {str(ref or bug or "")[:130]}')
    shutil.rmtree(tmp)
