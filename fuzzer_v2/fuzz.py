#!/usr/bin/env python3
"""Hypervisor-aware differential fuzzer: Riescue environment + CSR feedback.

  fuzz.py --out DIR [--tests N] [--feedback csr|none|pairs|random-pairs] [--sim stock] [--seed S]

Each test is a list of random instructions run by a guest kernel (VS-mode) with
both translation stages on. Riescue builds a pool of environments (boot code,
page tables, trap handlers) once per campaign; a test's instructions are then
patched into one of them. The test runs on Spike and CVA6 and the traces are
compared.

Feedback "csr" is ProcessorFuzz's CSR-transition coverage (HOST'23, section
3.3), extended with the hypervisor CSRs: see transitions(). "none" is plain
random generation. "pairs" prefers tests that reach rare, close-together pairs from
real errata, and "random-pairs" is its control: see reward.py. The budget is counted in tests, and results are processed in
a fixed order, so a campaign is reproducible from its seed.
"""
import argparse
import collections
import itertools
import json
import os
import random
import hashlib
import struct
import re
import shutil
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor

ROOT = '/home/kieran/trigcombo'
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from compare_traces import events, same, SPIKE_EXC, CVA6_EXC  # noqa: E402
import detectors  # noqa: E402
import reward  # noqa: E402

ISA = 'rv64imafdch_zicsr_zifencei_zba_zbb_zbs_zbc_zcb_zicntr_zihpm_zicbom'
RIESCUED = f'{ROOT}/riescue-venv/bin/riescued'
SPIKE = f'{ROOT}/tools/install/bin/spike'
CONFIG = f'{ROOT}/riescue-cva6/cpu_config_256.json'

# ---------------------------------------------------------------- generator
DATA = ['t0', 't1', 't2', 'a0', 'a1', 'a2', 'a3', 'a4', 'a5', 'a6', 'a7',
        's2', 's3', 's4', 's5', 's6', 's7', 't3', 't4', 't5', 't6']
PTR = ['s8', 's9', 's10', 's11']
# Guest pages; each breaks a different translation rule.
PAGES = {
    'pg_rw':   "v=1, r=1, w=1, a=1, d=1, pagesize=['4kb'], gstage_vs_leaf_pagesize=['4kb']",
    'pg_big':  "v=1, r=1, w=1, a=1, d=1, pagesize=['2mb'], gstage_vs_leaf_pagesize=['4kb', '2mb']",
    'pg_ro':   "v=1, r=1, w=0, a=1, d=1, pagesize=['4kb']",
    'pg_inv':  "v=0, r=1, w=1, a=1, d=1, pagesize=['4kb']",
    'pg_noa':  "v=1, r=1, w=1, a=0, d=0, pagesize=['4kb']",
    'pg_ginv': "v=1, r=1, w=1, a=1, d=1, pagesize=['4kb'], v_leaf_gleaf=0",
    'pg_gro':  "v=1, r=1, w=1, a=1, d=1, pagesize=['4kb'], w_leaf_gleaf=0",
    'pg_user': "v=1, r=1, w=1, u=1, a=1, d=1, pagesize=['4kb']",               # needs sstatus.SUM
    'pg_xo':   "v=1, r=0, w=0, x=1, a=1, d=1, pagesize=['4kb']",               # readable only with MXR
    'pg_uxo':  "v=1, r=0, w=0, x=1, u=1, a=1, d=1, pagesize=['4kb']",          # needs both
    'pg_nx':   "v=1, r=1, w=1, x=0, a=1, d=1, pagesize=['4kb']",               # hlvx must fault
    'pg_gxo':  "v=1, r=1, w=1, a=1, d=1, pagesize=['4kb'], r_leaf_gleaf=0, w_leaf_gleaf=0",     # second stage: only hlvx may read
    'pg_dev':  "v=1, r=1, w=1, a=1, d=1, pagesize=['4kb'], gstage_vs_leaf_pagesize=['4kb']",    # a device, see DEV
}
# The timer's compare register, the one device register that behaves the same on both
# simulators: it keeps what is written. Only its 8 bytes are used, and never by atomics:
# CVA6 hangs on an AMO there, because this testbench's timer does not answer AMOs. So
# pg_dev is never put in a pointer register. In the second guest table it is normal memory.
DEV = 0x2004000
# The same addresses in the guest's second page table: other memory and other
# permissions, so a stale translation gives a different result. Riescue makes two
# equal tables; split_tables() then rewrites the second one's leaf entries.
V, R, W, X, U, AD = 1, 2, 4, 8, 16, 0xc0
PAGES_B = dict.fromkeys(PAGES, V | R | W | X | AD)
PAGES_B.update(pg_noa=V | R | W | X | U | AD, pg_user=R | W | X | AD, pg_uxo=V | R | X | AD, pg_big=V | R | X | AD)      # invalid, read-only, read-only
MAPS = ['map_os_vsatp', 'map_b_vsatp']          # satp values, ASID 0
# Without a fence, reusing an ASID for another table may legally give old or new
# translations. So each table has its own ASID, and the shared one is always fenced.
OWN_ASID, SHARED_ASID = {'map_os_vsatp': 0, 'map_b_vsatp': 1}, 2
# The hypervisor's second map of guest memory (stage 2 of translation), by the
# same rules: entries that differ from the first map, as (page, own host memory?, flags).
# U is required in this stage. pg_ginv and pg_gro lose the fault they have in the first map.
PAGES_G = [('pg_rw', True, V | R | W | X | U | AD), ('pg_user', True, V | R | X | U | AD), ('pg_ro', False, R | W | X | U | AD),
           ('pg_ginv', False, V | R | W | X | U | AD), ('pg_gro', False, V | R | W | X | U | AD),
           ('pg_xo', False, V | X | U | AD), ('pg_rw_b', False, R | W | X | U | AD),
           ('pg_nx_b', False, V | R | W | U | AD), ('pg_gxo', False, V | R | W | U | AD),        # readable, not executable
           ('pg_dev', False, V | R | U | AD)]           # the device, read-only
HMAPS = ['map_os_hgatp', 'map_g2_hgatp']        # hgatp values, VMID 0
OWN_VMID, SHARED_VMID = {'map_os_hgatp': 0, 'map_g2_hgatp': 1}, 2
# The same addresses in the hypervisor's own page table, for itself and for programs on the
# host. Each page has its own memory, except the device.
PAGES_H = {'pg_rw': V | R | W | AD, 'pg_big': V | R | W | U | AD, 'pg_ro': V | R | U | AD, 'pg_inv': R | W | U | AD,
           'pg_noa': V | R | W | U, 'pg_ginv': V | R | W | X | U | AD, 'pg_gro': V | R | U | AD, 'pg_user': V | R | W | U | AD,
           'pg_nx': V | R | W | U | AD, 'pg_gxo': V | R | W | U | AD, 'pg_xo': V | X | AD, 'pg_uxo': V | X | U | AD, 'pg_dev': V | R | W | U | AD}
GUEST_CSRS = ['sscratch', 'sepc', 'scause', 'stval']
HYP_CSRS = ['hstatus', 'hedeleg', 'hideleg', 'hgatp', 'hvip', 'htval', 'hcounteren',
            'vsstatus', 'vsscratch', 'vsepc', 'vscause', 'vstval', 'vsatp']
M_CSRS = ['mstatus', 'mepc', 'mscratch', 'mtvec', 'medeleg', 'pmpcfg0']
ALU3 = ('add sub sll slt sltu xor srl sra or and addw subw sllw srlw sraw mul mulh mulhu mulhsu div divu '
        'rem remu mulw divw remw andn orn xnor max min rol ror sh1add sh2add clmul bset bext').split()
LOADS = {'lb': 1, 'lbu': 1, 'lh': 2, 'lhu': 2, 'lw': 4, 'lwu': 4, 'ld': 8}
STORES = {'sb': 1, 'sh': 2, 'sw': 4, 'sd': 8}
KINDS = {'alu': 14, 'imm': 8, 'li': 6, 'load': 14, 'store': 12, 'amo': 4, 'lrsc': 2, 'ptr': 8, 'gcsr': 6,
         'sstatus': 5, 'hcsr': 7, 'mcsr': 2, 'fence': 4, 'hfence': 2, 'hlv': 2, 'branch': 5, 'fp': 9, 'satp': 5, 'hyp': 7, 'counter': 2, 'user': 6, 'sret': 3,
         'ebreak': 3, 'dev': 5, 'fpstatus': 3}
# What a guest program tries; everything reserved for the kernel must trap.
USER_KINDS = {'alu': 5, 'li': 2, 'load': 10, 'store': 9, 'amo': 3, 'lrsc': 1, 'ptr': 7, 'gcsr': 2, 'sstatus': 2, 'hcsr': 1,
              'fence': 2, 'hlv': 1, 'branch': 1, 'fp': 6, 'counter': 3, 'satp': 1, 'ebreak': 1, 'dev': 1}


# hstatus: guest sfence/satp trap (VTVM), guest sret traps (VTSR), privilege of hlv/hsv (SPVP),
# programs on the host may use hlv/hsv (HU)
VTVM, VTSR, SPVP, HU = 1 << 20, 1 << 22, 1 << 8, 1 << 9


def hyp_call(actions, d):
    """Guest calls the hypervisor, which runs the actions in HS-mode and re-enters the guest.

    The trap hook turns the ecall into a return to HS-mode just after it, so the
    hypervisor's code sits in line. d is overwritten.
    """
    back = f'lla {d}, 78f; csrw sepc, {d}; li {d}, 0x100; csrs sstatus, {d}; li {d}, 0x80; csrs hstatus, {d}; sret; 78:'
    return '; '.join(['ecall', *actions, back])


# Trap causes: illegal instruction, ebreak, call from a program, load and store page fault
C_ILL, C_BRK, C_UCALL, C_LPF, C_SPF = 1 << 2, 1 << 3, 1 << 8, 1 << 13, 1 << 15
# In every other environment the machine level passes faults on to the hypervisor (these, plus
# guest page faults and virtual instructions), and hedeleg says which go on to the guest kernel.
# A guest program's call never goes to the machine level: it is the way back to the kernel.
DELEGATE = {False: C_UCALL, True: C_ILL | C_BRK | C_UCALL | C_LPF | C_SPF | 0xf << 20}
USER_DONE = 0x5a5       # in x31 when a guest program calls the kernel


def sret_to(d, a, target, user):
    """Guest kernel returns to target, in the guest program (at its own address of this code) or in itself."""
    there = f'li {a}, user_delta; add {d}, {d}, {a}; ' if user else ''
    return f'lla {d}, {target}f; {there}csrw sepc, {d}; li {a}, 0x100; {"csrc" if user else "csrs"} sstatus, {a}; sret; {target}:'


def user_run(insns, d, a, before=''):
    """Guest kernel starts a program, which runs the instructions and calls the kernel to come back.
    x31 is cleared at the end, or a later call to the hypervisor would look like this one."""
    return '; '.join([before + sret_to(d, a, 79, True), *insns, f'li x31, {USER_DONE:#x}; ecall; li x31, 0'])


def host_run(insns, d, a):
    """Hypervisor starts a program directly on the host, outside any virtual machine. The program
    runs the instructions and calls the hypervisor to come back (hs_handler)."""
    return '; '.join([f'lla {d}, 81f; li {a}, host_delta; add {d}, {d}, {a}; csrw sepc, {d}; li {a}, 0x100; csrc sstatus, {a}; '
                      f'li {a}, 0x80; csrc hstatus, {a}; sret; 81:', *insns, 'ecall'])


def dev_access(r, d, a, b):
    """Load or store in the device register; a holds the address."""
    if r.random() < .15:
        f = f'f{r.randrange(8)}'
        return f'{r.choice(["fld", "fsd"])} {f}, 0({a})'
    op, size = r.choice(list(r.choice([LOADS, STORES]).items()))
    return f'{op} {d if op in LOADS else b}, {r.randrange(0, 8, size)}({a})'


def fp_status(r, d, a, p, reads):
    """A floating-point instruction with a status read into a register close behind it: is FS up to date?
    The value is overwritten at once, so an allowed difference in FS (see fp_modified) goes no further."""
    f = [f'f{r.randrange(8)}' for _ in range(3)]
    clean = f'li {a}, {FS:#x}; csrc sstatus, {a}; li {a}, {r.choice([1, 2]) << 13:#x}; csrs sstatus, {a}; ' if r.random() < .8 else ''
    op = r.choice([f'fld {f[0]}, {r.randrange(0, 255) * 8}({p})'] * 3 + [f'fmv.d.x {f[0]}, {a}', f'fadd.d {f[0]}, {f[1]}, {f[2]}'])
    return clean + '; '.join([op, *['nop'] * r.choice([0, 0, 1, 2]), f'csrr {d}, {r.choice(reads)}', f'li {d}, 0'])


def guest_reads(r, d, a, b, p):
    """The hypervisor uses the guest's translation: one access, or two of different kinds to one page."""
    ops = [f'hlvx.wu {d}, ({p})', r.choice([f'hlv.d {b}, ({p})', f'hlv.b {b}, ({p})', f'hsv.d {a}, ({p})'])]
    r.shuffle(ops)
    return '; '.join(ops) if r.random() < .5 else r.choice([ops[0], f'hlv.d {d}, ({p})', f'hsv.d {a}, ({p})'])


def paging_off(r):
    """The hypervisor reaches guest memory while the guest's own paging is off, sometimes the second stage too.
    Addresses are then guest-physical or physical. x30 and x31 cannot hold the old settings (see handler)."""
    keep, keep2, d, a, b = r.sample([x for x in DATA if x not in ('t5', 't6')], 5)
    p, page, both = r.choice(PTR), r.choice([n for n in PAGES if n != 'pg_dev']), r.random() < .3
    fence = 'hfence.vvma; hfence.gvma'
    off = f'csrrw {keep}, vsatp, x0; ' + (f'csrrw {keep2}, hgatp, x0; ' if both else '') + fence
    on = f'csrw vsatp, {keep}; ' + (f'csrw hgatp, {keep2}; ' if both else '') + fence
    return f'{off}; li {p}, {page}_{"pa" if both else "gpa"}; {guest_reads(r, d, a, b, p)}; {on}; li {p}, {page}'


def hyp_action(r):
    """One thing the hypervisor does between two stretches of guest code."""
    d, a, b, p = r.choice(DATA), r.choice(DATA), r.choice(DATA), r.choice(PTR)
    kind = r.choices(['hgatp', 'hstatus', 'hcounteren', 'vsstatus', 'vsatp', 'sstatus', 'fence', 'hlv', 'vscsr', 'hedeleg',
                      'host', 'scounteren', 'mem', 'ebreak', 'paging off', 'fpstatus'],
                     [6, 4, 2, 3, 3, 3, 1, 5, 1, 3, 6, 3, 2, 1, 2, 1])[0]
    if kind == 'paging off':
        return paging_off(r)
    if kind == 'fpstatus':
        d, a = r.sample(DATA, 2)
        return fp_status(r, d, a, p, ['sstatus', 'sstatus', 'vsstatus'])
    if kind == 'host':
        d, a = r.sample(DATA, 2)
        return host_run([gen_insn(r, USER_KINDS) for _ in range(r.randint(1, 6))], d, a)
    if kind == 'scounteren':            # which counters programs on the host may read
        return f'li {a}, {r.choice([0, 1, 2, 4, 7])}; csrw scounteren, {a}'
    if kind == 'mem':                   # the hypervisor's own memory, or the device
        d, a = r.sample(DATA, 2)
        return r.choice([f'ld {d}, 0({p})', f'sd {b}, 0({p})', f'li {a}, pg_dev; {dev_access(r, d, a, b)}'])
    if kind == 'ebreak':
        return 'ebreak'
    if kind == 'hgatp':                 # switch the guest's memory map
        m = r.choice(HMAPS)
        # The guest's shared ASID may hold either table under the VMID switched to.
        clean = f'li {b}, {SHARED_ASID}; hfence.vvma x0, {b}'
        if r.random() < .6:
            return f'li {a}, {m} + ({OWN_VMID[m]} << 44); csrw hgatp, {a}; {clean}'
        fence = r.choice(['hfence.gvma', f'li {b}, {SHARED_VMID}; hfence.gvma x0, {b}'])
        return f'li {a}, {m} + ({SHARED_VMID} << 44); csrw hgatp, {a}; {fence}; {clean}'
    if kind == 'hstatus':
        return f'li {a}, {r.choice([VTVM, VTVM, VTSR, SPVP, HU]):#x}; {r.choice(["csrs", "csrc"])} hstatus, {a}'
    if kind == 'hedeleg':               # which faults the guest kernel handles itself
        v = r.choice([0, C_UCALL, C_UCALL | C_ILL, C_UCALL | C_LPF, C_UCALL | C_SPF, C_UCALL | C_BRK, C_ILL | C_BRK | C_UCALL | C_LPF | C_SPF])
        return f'li {a}, {v:#x}; csrw hedeleg, {a}'
    if kind == 'hcounteren':
        return f'li {a}, {r.choice([0, 1, 2, 4, 7])}; csrw hcounteren, {a}'
    if kind in ('vsstatus', 'sstatus'):  # FP unit off or on; page permission settings
        if r.random() < .5:
            return f'li {a}, {FS:#x}; csrc {kind}, {a}; li {a}, {r.choice([0, 0, 1, 2, 3]) << 13:#x}; csrs {kind}, {a}'
        return f'li {a}, {r.choice([1 << 18, 1 << 19]):#x}; {r.choice(["csrs", "csrc"])} {kind}, {a}'
    if kind == 'vsatp':
        m = r.choice(MAPS)
        if r.random() < .6:
            return f'li {a}, {m} + ({OWN_ASID[m]} << 44); csrw vsatp, {a}'
        return f'li {a}, {m} + ({SHARED_ASID} << 44); csrw vsatp, {a}; li {b}, {SHARED_ASID}; hfence.vvma x0, {b}'
    if kind == 'fence':
        return r.choice(['hfence.gvma', 'hfence.vvma', f'hfence.vvma {p}, x0'])
    if kind == 'hlv':                   # hypervisor reads or writes through the guest's translation
        return guest_reads(r, *r.sample(DATA, 3), p)
    return f'csrrw {d}, {r.choice(["vsscratch", "vsepc", "vscause", "vstval"])}, {a}'


# Start and end of every test: both maps, all permissions and the FP unit in a fixed state.
# FS starts as Initial, not Dirty, or a CPU that forgets to mark it Dirty would go unnoticed.
KNOWN_STATE = ['li x31, 0', hyp_call(
    ['li t0, map_os_hgatp', 'csrw hgatp, t0', 'hfence.gvma', 'hfence.vvma', f'li t0, {VTVM | VTSR | HU:#x}', 'csrc hstatus, t0',
     f'li t0, {SPVP:#x}', 'csrs hstatus, t0', 'li t0, 7', 'csrw hcounteren, t0', 'csrw scounteren, t0', f'li t0, {C_UCALL:#x}', 'csrw hedeleg, t0',
     'lla t0, hs_handler', 'csrw stvec, t0', 'lla t0, vs_handler', 'csrw vstvec, t0', 'li t0, 0x86000', 'csrc sstatus, t0',
     'csrc vsstatus, t0', 'li t0, 0x42000', 'csrs sstatus, t0', 'csrs vsstatus, t0'], 't0'),
    'li t0, map_os_vsatp', 'csrw satp, t0', 'sfence.vma', 'li t0, 7', 'csrw scounteren, t0']


def handler(name, reads):
    """Trap handler of the guest kernel or the hypervisor: show the trap's registers in the
    trace, then step over the instruction. A call from a program (cause 8)
    continues in the kernel or hypervisor. Programs see the code at user_code or host_code,
    both 16 KB aligned. x30 and x31 are overwritten."""
    return ['.balign 4', f'{name}:', *(f'    csrr x31, {c}' for c in reads), '    csrr x31, sepc', '    addi x31, x31, 4',
            '    csrw sepc, x31', '    csrr x30, scause', '    addi x30, x30, -8', '    bnez x30, 1f',
            '    slli x31, x31, 50', '    srli x31, x31, 50', '    lla x30, fuzz_begin', '    srli x30, x30, 12',
            '    slli x30, x30, 12', '    add x31, x31, x30', '    csrw sepc, x31', '    li x30, 0x100', '    csrs sstatus, x30',
            '1:  li x30, 0', '    sret']


HANDLERS = handler('vs_handler', ['stval', 'sstatus', 'scause']) + \
    handler('hs_handler', ['stval', 'htval', 'htinst', 'hstatus', 'vsstatus', 'sstatus', 'scause'])


def gen_insn(r, kinds=KINDS):
    d, a, b, p = r.choice(DATA), r.choice(DATA), r.choice(DATA), r.choice(PTR)
    kind = r.choices(list(kinds), list(kinds.values()))[0]
    if kind == 'alu':
        return f'{r.choice(ALU3)} {d}, {a}, {b}'
    if kind == 'imm':
        op = r.choice(['addi', 'xori', 'ori', 'andi', 'slti', 'addiw'])
        return f'{op} {d}, {a}, {r.randint(-2048, 2047)}'
    if kind == 'li':
        v = r.choice([0, 1, (1 << 64) - 1, 1 << 63, (1 << 63) - 1,
                      0x3ff0000000000000, 0x7ff0000000000000, 0x7ff8000000000000, 0xffffffff3f800000,
                      r.getrandbits(12), r.getrandbits(32), r.getrandbits(64)])
        return f'li {d}, {v:#x}'
    if kind in ('load', 'store'):
        op, size = r.choice(list((LOADS if kind == 'load' else STORES).items()))
        # Aligned only: whether a misaligned access traps, and which trap wins
        # over a page fault, is up to the implementation.
        off = r.randrange(0, 2040)
        off -= off % size
        return f'{op} {d if kind == "load" else a}, {off}({p})'
    if kind == 'amo':
        op = r.choice(['add', 'swap', 'xor', 'or', 'and', 'max', 'minu'])
        return f'amo{op}.{r.choice("wd")} {d}, {a}, ({p})'
    if kind == 'lrsc':
        return f'lr.d {d}, ({p}); sc.d {a}, {b}, ({p})'
    if kind == 'ptr':
        return f'li {p}, {r.choice([n for n in PAGES if n != "pg_dev"])}'
    if kind in ('gcsr', 'hcsr', 'mcsr'):
        c = r.choice({'gcsr': GUEST_CSRS, 'hcsr': HYP_CSRS, 'mcsr': M_CSRS}[kind])
        return r.choice([f'csrr {d}, {c}', f'csrrw {d}, {c}, {a}', f'csrrs {d}, {c}, {a}', f'csrrc {d}, {c}, {a}'])
    if kind == 'sstatus' and r.random() < .15:      # its three counter-enable bits only
        return f'li {a}, {r.choice([1, 2, 4, 7])}; {r.choice(["csrrs", "csrrc"])} {d}, scounteren, {a}'
    if kind == 'sstatus':               # SUM, MXR, SPP, SPIE, FS; SIE stays off
        if r.random() < .3:             # FS as a whole: Off, Initial, Clean or Dirty
            fs = r.choice([0, 1, 2, 3]) << 13
            return f'li {a}, {FS:#x}; csrc sstatus, {a}; li {a}, {fs:#x}; csrs sstatus, {a}'
        m = r.choice([1 << 18, 1 << 19, 1 << 8, 1 << 5])
        # Result goes to x0: the allowed FS difference (see fp_modified) must not
        # leak into branches or memory. The trap hook compares vsstatus instead.
        return f'li {a}, {m:#x}; {r.choice(["csrs", "csrc"])} sstatus, {a}'
    if kind in ('user', 'sret'):
        d, a = r.sample(DATA, 2)
        # sometimes with a slow floating-point instruction still running
        before = f'fdiv.d f{r.randrange(8)}, f{r.randrange(8)}, f{r.randrange(8)}; ' if r.random() < .3 else ''
        if kind == 'sret':
            return before + sret_to(d, a, 80, False)
        return user_run([gen_insn(r, USER_KINDS) for _ in range(r.randint(1, 6))], d, a, before)
    if kind == 'hyp':
        return hyp_call([hyp_action(r) for _ in range(r.randint(1, 3))], d)
    if kind == 'fpstatus':
        d, a = r.sample(DATA, 2)
        return fp_status(r, d, a, p, ['sstatus'])
    if kind == 'ebreak':                # alone, or right after something still in progress
        d, a = r.sample(DATA, 2)
        before = ['', '', f'fdiv.d f{r.randrange(8)}, f{r.randrange(8)}, f{r.randrange(8)}; ', f'csrrw {d}, {r.choice(GUEST_CSRS)}, {a}; ']
        if kinds is KINDS:              # or as the first instruction after a return
            before.append(sret_to(d, a, 80, False) + ' ')
        return r.choice(before) + 'ebreak'
    if kind == 'dev':                   # sometimes with a register write next to it
        d, a, b = r.sample(DATA, 3)
        status = f'csrrw {d}, {r.choice(GUEST_CSRS)}, {b}'
        parts = [dev_access(r, d, a, b)] + [status] * (r.random() < .3)
        r.shuffle(parts)
        return '; '.join([f'li {a}, pg_dev', *parts])
    if kind == 'counter':               # value discarded: only whether it traps is comparable
        return f'csrr x0, {r.choice(["cycle", "instret"])}'
    if kind == 'satp':                  # switch page table; both map the code
        m = r.choice(MAPS)
        if r.random() < .6:
            return f'li {a}, {m} + ({OWN_ASID[m]} << 44); csrrw {d}, satp, {a}'
        fence = r.choice(['sfence.vma', f'li {b}, {SHARED_ASID}; sfence.vma x0, {b}'])
        return f'li {a}, {m} + ({SHARED_ASID} << 44); csrw satp, {a}; {fence}'
    if kind == 'fence':
        return r.choice(['fence', 'fence.i', 'sfence.vma', f'sfence.vma {p}, x0'])
    if kind == 'hfence':
        return r.choice(['hfence.vvma', 'hfence.gvma'])
    if kind == 'hlv':
        return r.choice([f'hlv.d {d}, ({p})', f'hsv.d {a}, ({p})', f'hlvx.wu {d}, ({p})'])
    if kind == 'branch':
        return f'{r.choice(["beq", "bne", "blt", "bgeu"])} {a}, {b}, 77f; addi {d}, {d}, 1; 77:'
    f1, f2, f3 = (f'f{r.randrange(8)}' for _ in range(3))
    t = r.choice('sd')
    return r.choice([f'fmv.d.x {f1}, {a}', f'fmv.x.d {d}, {f1}', f'csrr {d}, fcsr', f'fsrmi {r.randrange(5)}',
                     f'{r.choice(["fadd", "fsub", "fmul", "fdiv", "fmin"])}.{t} {f1}, {f2}, {f3}',
                     f'fsqrt.{t} {f1}, {f2}', f'fmadd.{t} {f1}, {f2}, {f3}, {f1}', f'fcvt.w.{t} {d}, {f2}',
                     f'fcvt.{t}.l {f1}, {a}', f'feq.{t} {d}, {f1}, {f2}', f'flt.{t} {d}, {f1}, {f2}',
                     f'fld {f1}, {r.randrange(0, 255) * 8}({p})', f'fsd {f1}, {r.randrange(0, 255) * 8}({p})'])


def mutate(r, parent, pick, length):
    """New body from a kept one. Returns (body, name of the mutation)."""
    body, how = list(parent['body']), r.choice(['edit', 'extend', 'cross'])
    if how == 'extend':         # keep how the parent got somewhere, then explore from there
        cut = r.randint(len(body) // 4, len(body) * 3 // 4)
        body = body[:cut] + [gen_insn(r) for _ in range(length - cut)]
    elif how == 'cross':        # first part of one test, last part of another
        other = pick()['body']
        body = body[:r.randint(5, len(body))] + other[r.randrange(len(other)):]
    else:
        for _ in range(max(1, len(body) // r.choice([4, 8, 16]))):
            op, i = r.choice(['replace', 'replace', 'insert', 'delete', 'swap']), r.randrange(len(body))
            if op == 'replace':
                body[i] = gen_insn(r)
            elif op == 'insert':
                body.insert(i, gen_insn(r))
            elif op == 'delete' and len(body) > 10:
                del body[i]
            elif op == 'swap':
                k = r.randrange(len(body))
                body[i], body[k] = body[k], body[i]
    return (body + [gen_insn(r) for _ in range(length - len(body))])[:length], how     # same length for every test


# Read by the trap hook into a register, so the trace comparison sees them.
HOOK_CSRS = ['mepc', 'mtval', 'mtval2', 'mtinst', 'mstatus', 'hstatus', 'hedeleg', 'hideleg', 'hvip',
             'vsstatus', 'vsscratch', 'vsepc', 'vscause', 'vstval', 'vsatp', 'hgatp']


G2_ROOM = 0x40000
USER_PAGES = 4         # covers the body wherever it starts in a page
SLOTS = 3000      # instruction slots reserved for the body in each environment


def body_asm(body):
    """The fuzzed part: the instructions, a jump over the unused slots, nop filling."""
    return ['fuzz_begin:'] + [f'    {x}' for x in body] + \
           ['    j fuzz_end', f'    .fill {SLOTS} - (. - fuzz_begin) / 4, 4, 0x13', 'fuzz_end:']


FILL = True     # fresh pages hold recognisable values, so that reading a wrong page shows (False: zeros)


def page_words(name):
    """What a page of memory holds at the start: other values in every page and at every place, always the same.
    In turn any 64 bits, an ordinary double, an ordinary single, and a small number."""
    r = random.Random(name)
    kinds = [lambda: r.getrandbits(64), lambda: struct.unpack('<Q', struct.pack('<d', r.uniform(-1e6, 1e6)))[0],
             lambda: 0xffffffff << 32 | struct.unpack('<I', struct.pack('<f', r.uniform(-1e3, 1e3)))[0], lambda: r.getrandbits(32)]
    return [kinds[i % 4]() for i in range(512)]


def filled(name):
    w = page_words(name)
    return [f';#init_memory @{name}'] + ['    .dword ' + ', '.join(f'{x:#x}' for x in w[i:i + 8]) for i in range(0, 512, 8)]


def render(body, delegate=False):
    memory = []
    out = [';#test.name       fuzz', ';#test.arch       rv64', ';#test.priv       super',
           ';#test.env        virtualized', ';#test.paging     sv39', ';#test.paging_g   sv39',
           ';#page_map(name=map_b, mode=sv39)', '.section .code, "ax"', 'test_setup:', '    ;#test_passed()']
    for n, attrs in PAGES.items():
        out += [f';#random_addr(name={n}, type=linear, size=0x1000, and_mask=0xfffffffffffff000)',
                f';#random_addr(name={n}_p, type=physical, size=0x1000, and_mask=0xfffffffffffff000)',
                f";#page_mapping(lin_name={n}, phys_name={n}_p, {attrs}, page_maps=['map_os', 'map_b'])"]
        if n != 'pg_dev':
            memory += filled(n)
        if any(own and n == g for g, own, _ in PAGES_G):
            out += [f';#random_addr(name={n}_g, type=linear, size=0x1000, and_mask=0xfffffffffffff000)',
                    f';#random_addr(name={n}_g_p, type=physical, size=0x1000, and_mask=0xfffffffffffff000)',
                    f";#page_mapping(lin_name={n}_g, phys_name={n}_g_p, v=1, r=1, w=1, a=1, d=1, pagesize=['4kb'])"]
            memory += filled(f'{n}_g')
        if n != 'pg_big':           # the memory behind this address in the second table
            out += [f';#random_addr(name={n}_b, type=linear, size=0x1000, and_mask=0xfffffffffffff000)',
                    f';#random_addr(name={n}_b_p, type=physical, size=0x1000, and_mask=0xfffffffffffff000)',
                    f';#page_mapping(lin_name={n}_b, phys_name={n}_b_p, v=1, r=1, w=1, a=1, d=1, pagesize=[\'4kb\'])']
            memory += filled(f'{n}_b')
    out += [';#discrete_test(test=fuzz_body)', 'fuzz_body:', '.option push', '.option norvc']
    out += KNOWN_STATE
    out += [f'    li {d}, {i * 0x1111111111:#x}' for i, d in enumerate(DATA)]
    out += [f'    li {p}, pg_rw' for p in PTR]
    out += body_asm(body) + KNOWN_STATE + ['    j after_handlers', *HANDLERS, 'after_handlers:', '.option pop', '    ;#test_passed()']
    out += ['test_cleanup:', '    ;#test_passed()', 'excp_handler_pre:']
    out += [f'    csrr t0, {c}' for c in HOOK_CSRS]
    # An ecall from the guest that is not one of Riescue's own (0xf000xxxx in x31):
    # return to HS-mode instead of the guest, and let the handler step over the ecall.
    # If a guest program was never started (its sret trapped), its closing ecall is only skipped.
    out += ['    csrr t0, mcause', '    li t1, 10', '    bne t0, t1, 1f', '    srli t0, x31, 16', '    li t1, 0xf000',
            '    beq t0, t1, 1f', f'    li t0, {USER_DONE:#x}', '    beq t0, x31, 2f', '    li t0, (1 << 39) | (3 << 11)', '    csrc mstatus, t0', '    li t0, 1 << 11',
            '    csrs mstatus, t0', '    li t0, 7', '    csrw mcounteren, t0', f'    li t0, {DELEGATE[delegate]:#x}',
            '    csrw medeleg, t0', '2:  li t0, 2', '    csrw mcause, t0', '1:']
    # The test code's second address for guest programs, and third for programs on the host;
    # split_tables() points both at the code.
    for n, u, maps in (('user_code', 1, "page_maps=['map_os', 'map_b']"), ('host_code', 0, "page_maps=['map_os']")):
        out += [f';#random_addr(name={n}, type=linear, size={USER_PAGES * 0x1000:#x}, and_mask=0xffffffffffffc000)']
        for i in range(USER_PAGES):
            out += [f';#random_addr(name={n}_p{i}, type=physical, size=0x1000, and_mask=0xfffffffffffff000)',
                    f';#page_mapping(lin_name={n}+{i * 0x1000:#x}, phys_name={n}_p{i}, v=1, r=1, w=0, x=1, u={u}, a=1, d=1, '
                    f"pagesize=['4kb'], {maps})"]
    out += ['    ret', 'excp_handler_post:', '    ret']
    # Reserved room for tables and memory added by split_tables(): the hypervisor's second
    # map, additions to its own page table, and the memory of programs on the host.
    out += [f';#random_addr(name=g2_room, type=linear, size={G2_ROOM:#x}, and_mask=0xffffffffffffc000)',
            f';#random_addr(name=g2_room_p, type=physical, size={G2_ROOM:#x}, and_mask=0xffffffffffffc000)',
            ";#page_mapping(lin_name=g2_room, phys_name=g2_room_p, v=1, r=1, w=1, a=1, d=1, pagesize=['4kb'])",
            ';#init_memory @g2_room', 'g2_tables:', f'    .fill {G2_ROOM // 8}, 8, 0', *(memory if FILL else []), '.section .data']
    return '\n'.join(out) + '\n'


# ---------------------------------------------------------------- comparison
# CSRs whose reset value the two implementations choose differently and Riescue
# only reads. A register loaded from one is "tainted": differences that flow
# from it are accepted until the register is overwritten.
KNOWN_RESET_DIFF = {0x3a0: 'pmpcfg0', 0x10a: 'senvcfg'}


def zero_allowed(enc, a, b):
    """mtinst/htinst may always be 0 instead of the trapping instruction."""
    return is_csr(enc) and enc >> 20 in (0x34a, 0x64a) and any(x[3] and x[3][0].endswith('=0x0') for x in (a, b))


FS, SD = 3 << 13, 1 << 63


def fp_modified(log, vs_handler):
    """For each event compare() sees: was FP state really modified since FS was last set below Dirty?

    Spike marks FS Dirty on every FP comparison or conversion, even one that
    changes nothing; the spec allows that, and CVA6 is more precise.
    One answer per copy of FS: mstatus (also seen as sstatus by the hypervisor) and vsstatus.
    Outside the virtual machine (hypervisor, programs on the host) only the first changes. So this follows
    who is running: vs_handler, the guest kernel's trap handler, tells a trap the guest gets from others.
    Must list the same events as events() in compare_traces.py, or the answers shift.
    """
    started = False
    out, real, flags = [], {'mstatus': False, 'vsstatus': False}, {}
    virt, trapped, csr = False, False, {'mstatus': 0, 'hstatus': 0}
    for line in open(log, errors='replace'):
        m = DONE.match(line)
        e = None if m else EXC_ANY.search(line)
        if not started:
            started = bool(m or e) and int(m.group(1) if m else e.group(1), 16) >= 0x80000000
            if not started:
                continue
        if m:
            rest = m.group(3)
            enc = int(m.group(2), 16)
            if trapped:
                virt, trapped = virt and int(m.group(1), 16) == vs_handler, False
            dirty = dict.fromkeys(real, True) if virt else {**real, 'mstatus': True}
            if enc == 0x30200073:                           # mret
                virt = bool(csr['mstatus'] >> 39 & 1)
            elif enc == 0x10200073 and not virt:            # sret of the hypervisor
                virt = bool(csr['hstatus'] >> 7 & 1)
            for k, v in CSRW.findall(rest):
                if k in csr:
                    csr[k] = int(v, 16)
                if k in ('fflags', 'frm'):
                    if flags.get(k, 0) != int(v, 16):
                        real = dirty
                    flags[k] = int(v, 16)
                elif k in real and is_csr(int(m.group(2), 16)) and int(v, 16) & FS != FS:
                    real = {**real, k: False}
            if re.search(r'\bf\d+\s+0x', rest):
                real = dirty
            out.append(real)
        elif e:
            trapped = True
            out.append(real)
    return out


def only_overreported_dirty(a, b, modified):
    """Status read where Spike says FS=Dirty, CVA6 does not, and nothing was modified."""
    copies = {0x200: ['vsstatus'], 0x300: ['mstatus'], 0x100: ['vsstatus', 'mstatus']}.get(a[2] >> 20)
    if not is_csr(a[2]) or not copies or all(modified[c] for c in copies) or not (a[3] and b[3]):
        return False
    x, y = (int(e[3][0].split('=')[1], 16) for e in (a, b))
    return (x ^ y) & ~(FS | SD) == 0 and x & FS == FS and y & FS != FS


def is_csr(enc):
    return enc & 0x7f == 0x73 and enc >> 12 & 3 != 0


def compare(s, c, modified=()):
    """None if the traces agree, else a dict describing the first difference."""
    # Once the test has reported its result, both idle in a wfi loop in machine mode
    # until the simulator notices, which may be before or after wfi is logged.
    for t in (s, c):
        while t and t[-1][0] == 'ins' and t[-1][2] == 0x10500073 and t[-1][4] == '3':
            t.pop()
    taint = set()
    for i in range(max(len(s), len(c))):
        a = s[i] if i < len(s) else None
        b = c[i] if i < len(c) else None
        tolerated = False
        if a and a[0] == 'ins':
            enc = a[2]
            if is_csr(enc):
                tolerated = enc >> 20 in KNOWN_RESET_DIFF
            elif enc & 3 == 3:
                tolerated = bool({enc >> 15 & 31, enc >> 20 & 31} & taint)
        if not same(a, b):
            same_insn = a and b and a[0] == b[0] == 'ins' and a[1:3] == b[1:3]
            if same_insn and (zero_allowed(a[2], a, b) or
                              (i < len(modified) and only_overreported_dirty(a, b, modified[i]))):
                tolerated = True
            if not (tolerated and same_insn):
                return {'row': i, 'spike': repr(a), 'cva6': repr(b), 'sig': signature(a, b)}
        if a and a[0] == 'ins':
            for reg in a[3]:
                name = reg.split('=')[0]
                if name[0] == 'x':
                    (taint.add if tolerated else taint.discard)(int(name[1:]))
    return None


def signature(a, b):
    """Short label that groups mismatches with the same likely cause."""
    if a is None or b is None:
        return ('cva6' if b is None else 'spike') + '-ended-early'
    kind = {('ins', 'ins'): 'value' if a[1] == b[1] else 'path', ('exc', 'exc'): 'trap-pc',
            ('exc', 'ins'): 'only-spike-traps', ('ins', 'exc'): 'only-cva6-traps'}[a[0], b[0]]
    ev = a if a[0] == 'ins' else b
    if ev[0] != 'ins':
        return kind
    e = ev[2]
    return f'{kind}:csr-{e >> 20:#x}' if is_csr(e) else f'{kind}:op-{e & 0x707f:#x}'


# ---------------------------------------------------------------- feedback
INSN = re.compile(r'^core\s+0: (0x[0-9a-f]{16}) \(0x[0-9a-f]+\) (\S+)')
DONE = re.compile(r'^core\s+0: \d (0x[0-9a-f]{16}) \((0x[0-9a-f]+)\)(.*)')
CSRW = re.compile(r'\bc\d+_(\w+) 0x([0-9a-f]+)')
EXC = re.compile(r'exception trap_(\w+), epc (0x[0-9a-f]+)')
EXC_ANY = re.compile(r'exception \w+, epc (0x[0-9a-f]+)')
X5 = re.compile(r'\bx5\s+0x([0-9a-f]+)')
STATUS = ('mstatus', 'vsstatus', 'hstatus')         # ProcessorFuzz criterion C1
CONFIG_CSRS = ('scounteren',)                       # C2: writes to these do count
HOOK_READ = {0x300022f3: 'mstatus', 0x200022f3: 'vsstatus', 0x600022f3: 'hstatus'}


def transitions(log, lo, hi, *deltas):
    """CSR transitions caused by the fuzzed instructions (PCs in [lo, hi)).

    As in ProcessorFuzz, a transition is (mnemonic, state before, state after),
    where a state is all monitored CSR values together, in two groups:
    privileged (status CSRs, last trap cause, scounteren) and floating point
    (frm, fflags). An explicit write to a status CSR changes the state but is
    not itself a transition. Spike does not log what a trap does to the CSRs,
    so the state after a trap comes from the registers our trap hook reads.
    Also returns the (mnemonic, trap cause) pairs, as an independent yardstick.
    """
    priv, fp = {'cause': None}, {'frm': 0, 'fflags': 0}
    seen, traps, mnem, pending = set(), set(), '?', None
    snap = lambda d: tuple(sorted((k, str(v)) for k, v in d.items()))
    for line in open(log, errors='replace'):
        m = DONE.match(line)
        if m:
            pc, enc, rest = int(m.group(1), 16), int(m.group(2), 16), m.group(3)
            pc = next((pc - x for x in deltas if lo <= pc - x < hi), pc)
            if pending and ': 3 0x' not in line:    # handled below machine mode, so the hook shows nothing
                seen.add((pending[0], pending[1], snap(priv)))
                pending = None
            inside = lo <= pc < hi
            if pending and enc in HOOK_READ:
                v = X5.search(rest)
                if v:
                    priv[HOOK_READ[enc]] = int(v.group(1), 16)
                if enc == 0x200022f3:               # last of the three in the hook
                    seen.add((pending[0], pending[1], snap(priv)))
                    pending = None
                continue
            writes = [(k, int(v, 16)) for k, v in CSRW.findall(rest)]
            if not writes:
                continue
            p0, f0 = snap(priv), snap(fp)
            for k, v in writes:
                if k in STATUS or k in CONFIG_CSRS:
                    priv[k] = v
                elif k in fp:
                    fp[k] = v
            if inside:
                explicit = is_csr(enc)
                if snap(priv) != p0 and (not explicit or any(k in CONFIG_CSRS for k, _ in writes)):
                    seen.add((mnem, p0, snap(priv)))
                if snap(fp) != f0 and (not explicit or any(k == 'frm' for k, _ in writes)):
                    seen.add((mnem, f0, snap(fp)))
            continue
        m = INSN.match(line)
        if m:
            mnem = m.group(2)
            continue
        m = EXC.search(line)
        if m and any(lo <= int(m.group(2), 16) - x < hi for x in (0, *deltas)):
            traps.add((mnem, m.group(1)))
            pending = (mnem, snap(priv))
            priv['cause'] = m.group(1)
    return seen, traps


# ---------------------------------------------------------------- one test
def tool(*cmd):
    return subprocess.run(cmd, capture_output=True, text=True, check=True).stdout


def split_tables(elf, equ, room, code):
    """Give the second guest page table its own leaf entries for the fuzzed pages (see PAGES_B),
    and build the hypervisor's second map in the memory at virtual address room (see PAGES_G). Returns its hgatp."""
    segs = []                           # (physical address, size, file offset)
    for line in tool('riscv64-unknown-elf-readelf', '-lW', elf).splitlines():
        f = line.split()
        if f and f[0] == 'LOAD':
            segs.append((int(f[3], 16), int(f[4], 16), int(f[1], 16)))
            if int(f[2], 16) <= room < int(f[2], 16) + int(f[4], 16):
                room_pa = int(f[3], 16) + room - int(f[2], 16)
    with open(elf, 'rb') as f:
        data = bytearray(f.read())
    read = lambda at: int.from_bytes(data[at:at + 8], 'little')
    where = lambda pa: next(off + pa - base for base, size, off in segs if base <= pa < base + size)

    def walk(root, va, vpn2_bits, to_host, last=12):
        """(file offset of the leaf entry for va, address it translates to, log2 of the page size). A leaf at `last` may be invalid."""
        table = (root & (1 << 44) - 1) << 12
        for shift in (30, 21, 12):
            pa = to_host(table) + 8 * (va >> shift & (1 << (vpn2_bits if shift == 30 else 9)) - 1)
            at = where(pa)
            pte = read(at)
            table = (pte >> 10 & (1 << 44) - 1) << 12
            if shift == last or pte & (R | W | X):
                return at, table | va & (1 << shift) - 1, shift
            assert pte & V, f'no table for {va:#x}'

    def host(gpa):                      # guest-physical to physical
        return walk(equ('map_b_hgatp'), gpa, 11, lambda t: t)[1]

    for n, flags in PAGES_B.items():
        last = 21 if n == 'pg_big' else 12
        mine, other = (walk(equ(m), equ(n), 9, host, last)[0] for m in ('map_b_vsatp', 'map_os_vsatp'))
        assert mine != other, 'the two tables share an entry'
        ppn = read(mine) >> 10 if n == 'pg_big' else equ(f'{n}_b__gpa') >> 12
        data[mine:mine + 8] = (ppn << 10 | flags).to_bytes(8, 'little')

    for i in range(USER_PAGES):         # guest programs see the test code at user_code
        gpa = walk(equ('map_os_vsatp'), (code & ~0xfff) + i * 0x1000, 9, host)[1]
        for m in MAPS:
            at = walk(equ(m), equ('user_code') + i * 0x1000, 9, host)[0]
            data[at:at + 8] = (gpa >> 12 << 10 | V | R | X | U | AD).to_bytes(8, 'little')

    # The guest's first page table lies in memory the hypervisor made readable but not executable. Only the
    # last-stage entries of 4 KB pages: a larger page could hold code too. The second table keeps X.
    for n in PAGES:
        gpa = (equ('map_os_vsatp') & (1 << 44) - 1) << 12
        for shift in (30, 21, 12):
            at, pa, size = walk(equ('map_os_hgatp'), gpa, 11, lambda t: t)
            if size == 12:
                data[at:at + 8] = (read(at) & ~X).to_bytes(8, 'little')
            pte = read(where(pa + 8 * (equ(n) >> shift & 511)))
            if not pte & V or pte & (R | W | X):
                break
            gpa = (pte >> 10 & (1 << 44) - 1) << 12

    # Second map: a copy of the first map's root, plus copies of just the tables
    # on the way to the entries that differ. Everything else stays shared.
    first = equ('map_os_hgatp')
    root = room_pa
    assert root & 0x3fff == 0 and room_pa == equ('g2_room__phys'), 'second map is not where it was reserved'
    free = root + 0x4000

    def copy(src, dst, size):
        data[where(dst):where(dst) + size] = data[where(src):where(src) + size]

    copy((first & (1 << 44) - 1) << 12, root, 0x4000)
    # The device: only the last-stage entry of the first map changes.
    at = walk(first, equ('pg_dev__gpa'), 11, lambda t: t)[0]
    data[at:at + 8] = (DEV >> 12 << 10 | V | R | W | U | AD).to_bytes(8, 'little')
    copied = set()
    for n, own, flags in PAGES_G:
        gpa, table = equ(f'{n}__gpa'), root
        for shift in (30, 21):
            at = where(table + 8 * (gpa >> shift & (1 << (11 if shift == 30 else 9)) - 1))
            pte = read(at)
            assert pte & V and not pte & (R | W | X), f'{n}: expected a table'
            table = pte >> 10 << 12
            if table not in copied:
                copy(table, free, 0x1000)
                table, free = free, free + 0x1000
                copied.add(table)
                assert free <= room_pa + G2_ROOM, 'second map does not fit'
                data[at:at + 8] = (table >> 12 << 10 | V).to_bytes(8, 'little')
        at = where(table + 8 * (gpa >> 12 & 511))
        data[at:at + 8] = ((DEV if n == 'pg_dev' else equ(f'{n}_g__phys' if own else f'{n}__phys')) >> 12 << 10 | flags).to_bytes(8, 'little')

    def take():
        nonlocal free
        free += 0x1000
        assert free <= room_pa + G2_ROOM, 'room is full'
        return free - 0x1000

    # The hypervisor's own page table gets the same page addresses and a user-owned copy of the test code.
    # Riescue already mirrors the guest pages there, for its own use; those entries are replaced.
    todo = [(equ(n), DEV if n == 'pg_dev' else take(), flags, equ(f'{n}__phys')) for n, flags in PAGES_H.items()]
    todo += [(equ('host_code') + i * 0x1000, walk(equ('map_hs_sptbr') >> 12, (code & ~0xfff) + i * 0x1000, 9, lambda t: t)[1],
              V | R | X | U | AD, equ(f'host_code_p{i}')) for i in range(USER_PAGES)]
    for va, pa, flags, mirror in todo:
        table = equ('map_hs_sptbr')
        for shift in (30, 21):
            at = where(table + 8 * (va >> shift & 511))
            # nothing here yet, or the mirror of pg_big as one large page
            if not read(at) & V or read(at) & (R | W | X) and mirror and read(at) >> 10 << 12 == mirror & -1 << shift:
                data[at:at + 8] = (take() >> 12 << 10 | V).to_bytes(8, 'little')
            assert not read(at) & (R | W | X), 'host page inside a large page'
            table = read(at) >> 10 << 12
        name = next((n for n in PAGES_H if n != 'pg_dev' and equ(n) == va), None)
        if name and FILL:
            data[where(pa):where(pa) + 0x1000] = struct.pack('<512Q', *page_words(f'{name}_h'))
        at = where(table + 8 * (va >> 12 & 511))
        assert not read(at) & V or read(at) >> 10 << 12 == mirror, 'host page already in use'
        data[at:at + 8] = (pa >> 12 << 10 | flags).to_bytes(8, 'little')
    with open(elf, 'wb') as f:
        f.write(data)
    return first >> 60 << 60 | root >> 12


def build_env(job):
    """Have Riescue build one environment; returns what patching a body needs."""
    d, seed, body, *delegate = job
    os.makedirs(d)
    with open(f'{d}/fuzz.s', 'w') as f:
        f.write(render(body, *delegate))
    env = dict(os.environ, PATH=f'{ROOT}/riescue-venv/bin:' + os.environ['PATH'])
    with open(f'{d}/gen.log', 'w') as f:
        subprocess.run([RIESCUED, '--testfile', f'{d}/fuzz.s', '--cpuconfig', CONFIG, '--seed', str(seed),
                        '--run_dir', f'{d}/r', '--setup_pmp', '--deleg_excp_to', 'machine',
                        '--interrupts_disabled', '--skip_instruction_for_unexpected', '--save_restore_gprs',
                        '--excp_hooks', '--repeat_times', '1', '--run_iss', '--iss', 'spike',
                        '--third_party_spike', '--spike_path', SPIKE, '--spike_isa', ISA,
                        '--spike_max_instr', '300000'], stdout=f, stderr=f, env=env, cwd=d, timeout=120)
    elf = f'{d}/r/fuzz'
    sym = {n: int(v, 16) for v, n in re.findall(r'^(\w+) \w (\w+)$', tool('riscv64-unknown-elf-nm', elf), re.M)}
    lo, hi = sym['fuzz_begin'], sym['fuzz_end']
    assert hi - lo == SLOTS * 4
    off = None
    for line in tool('riscv64-unknown-elf-readelf', '-lW', elf).splitlines():
        f = line.split()
        if f and f[0] == 'LOAD' and int(f[2], 16) <= lo and hi <= int(f[2], 16) + int(f[4], 16):
            off = int(f[1], 16) + lo - int(f[2], 16)
    assert off is not None, 'body not in one segment'
    text = ''.join(open(f'{d}/r/{x}').read() for x in os.listdir(f'{d}/r') if x.endswith(('.inc', '.S')))
    equ = lambda n: int(re.search(rf'^\s*\.equ\s+{n}\s*,\s*(\w+)', text, re.M).group(1), 0)
    g2 = split_tables(elf, equ, sym['g2_tables'], lo)
    delta = equ('user_code') - (lo & ~0xfff)
    hdelta = equ('host_code') - (lo & ~0xfff)
    pages = {n: equ(n) for n in [*PAGES, *MAPS, HMAPS[0]]} | {HMAPS[1]: g2, **{f'{n}_gpa': equ(f'{n}__gpa') for n in PAGES}, **{f'{n}_pa': equ(f'{n}__phys') for n in PAGES}, 'user_delta': delta & (1 << 64) - 1,
                                                                          'host_delta': hdelta & (1 << 64) - 1}
    return {'elf': elf, 'lo': lo, 'hi': hi, 'off': off, 'tohost': sym['tohost'], 'vs_handler': sym['vs_handler'], 'pages': pages, 'delta': delta, 'hdelta': hdelta}


def patch(env, body, d):
    """Assemble the body on its own and write it over the environment's body slots."""
    src = [f'.equ {n}, {v:#x}' for n, v in env['pages'].items()] + ['.option norvc'] + body_asm(body)
    with open(f'{d}/body.s', 'w') as f:
        f.write('\n'.join(src) + '\n')
    tool('riscv64-unknown-elf-gcc', '-c', '-march=' + ISA, '-mabi=lp64d', f'{d}/body.s', '-Wl,--no-relax',
         '-o', f'{d}/body.o')
    # Link at the real address so every branch is resolved, then take the bytes.
    tool('riscv64-unknown-elf-ld', '--no-relax', f'-Ttext={env["lo"]:#x}', '-e', 'fuzz_begin', f'{d}/body.o',
         '-o', f'{d}/body.elf')
    tool('riscv64-unknown-elf-objcopy', '-O', 'binary', '-j', '.text', f'{d}/body.elf', f'{d}/body.bin')
    code = open(f'{d}/body.bin', 'rb').read()
    if len(code) != SLOTS * 4:
        raise ValueError(f'body is {len(code)} bytes')
    data = bytearray(open(env['elf'], 'rb').read())
    data[env['off']:env['off'] + len(code)] = code
    with open(f'{d}/fuzz', 'wb') as f:
        f.write(data)


def run_test(job):
    d, body, env_i, env, sim = job
    os.makedirs(d)
    res = {'dir': d, 'body': body, 'env': env_i, 'mismatch': None, 'error': None}
    try:
        patch(env, body, d)
        elf, slog = f'{d}/fuzz', f'{d}/spike.log'
        with open(slog, 'w') as f:
            subprocess.run([SPIKE, '-l', '--log-commits', '--priv=msu', f'--isa={ISA}_zicclsm', elf],
                           stdout=f, stderr=f, timeout=20)
        res['trans'], res['pairs'] = transitions(slog, env['lo'], env['hi'], env['delta'], env['hdelta'])
        # which risky pairs the test reached, and where the detectors' model was wrong (never, it should be)
        trace = []
        res['combos'], res['model'] = detectors.detect(slog, env, trace)
        res['control'] = {' > '.join(p): ds for p, ds in reward.find(trace, env.get('control', {})).items()}
        if sim == 'none':
            return res
        with open(f'{d}/cva6.log', 'w') as f:
            try:
                subprocess.run([f'{ROOT}/sims/{sim}', '--seed', '1', '+debug_disable=1', elf, '+tb_performance_mode',
                                f'+elf_file={elf}', '+core_name=cv64a6', f'+tohost_addr={env["tohost"]:x}'],
                               stdout=f, stderr=f, cwd=d, timeout=30)
            except subprocess.TimeoutExpired:
                res['error'] = 'cva6-timeout'
        s = events(slog, SPIKE_EXC, 'spike')
        c = events(f'{d}/trace_rvfi_hart_00.dasm', CVA6_EXC, 'cva6')
        res['traps'] = sum(e[0] == 'exc' for e in s)
        res['events'] = len(s)
        modified = fp_modified(slog, env['vs_handler'])
        assert len(modified) == len(s), 'fp_modified() and events() disagree on the events'
        res['mismatch'] = compare(s, c, modified)
    except subprocess.CalledProcessError as e:
        res['error'] = 'tool: ' + e.stderr.strip().splitlines()[-1][-100:]
    except Exception as e:              # keep the campaign alive, but report it
        res['error'] = f'{type(e).__name__}: {e}'
    return res


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--out', required=True)
    ap.add_argument('--tests', type=int, default=200)
    ap.add_argument('--feedback', choices=['csr', 'none', 'pairs', 'random-pairs'], required=True)
    ap.add_argument('--sim', default='stock', help='binary in ~/trigcombo/sims, or "none" to run Spike only')
    ap.add_argument('--envs', type=int, default=24, help='number of Riescue environments')
    ap.add_argument('--seed', type=int, default=1)
    ap.add_argument('--jobs', type=int, default=10)
    ap.add_argument('--length', type=int, default=50)
    ap.add_argument('--stop-after', type=int, default=0, help='stop at this many failing tests (mismatch or error); 0: never')
    a = ap.parse_args()
    out = os.path.abspath(a.out)
    os.makedirs(out)                    # refuses to reuse a folder, so results never mix
    git = lambda *x: subprocess.run(['git', '-C', HERE, *x], capture_output=True, text=True).stdout.strip()
    with open(f'{out}/run.json', 'w') as f:
        json.dump({**vars(a), 'fuzzer': HERE, 'commit': git('rev-parse', 'HEAD'), 'uncommitted': git('status', '--short', '--', HERE).splitlines(),
                   'sim_sha256': None if a.sim == 'none' else hashlib.sha256(open(f'{ROOT}/sims/{a.sim}', 'rb').read()).hexdigest(),
                   'started': time.strftime('%Y-%m-%d %H:%M:%S')}, f, indent=1)
    r, pool, covered, pairs = random.Random(a.seed), [], set(), set()
    er = random.Random(f'env{a.seed}')
    with ThreadPoolExecutor(a.jobs) as ex:
        envs = list(ex.map(build_env, [(f'{out}/env{i:02d}', er.randrange(1, 1 << 30), [], bool(i % 2)) for i in range(a.envs)]))
    sigs, first, errors, t0, n = collections.Counter(), {}, collections.Counter(), time.time(), 0
    combos, wrong = collections.Counter(), 0
    # The control pairs are looked for in every mode, but steer only their own.
    control, control_hits = reward.choose(a.seed) if a.feedback == 'random-pairs' else {}, collections.Counter()
    with open(f'{out}/control_pairs.json', 'w') as f:
        json.dump({' > '.join(p): real for p, real in control.items()}, f, indent=1)
    for env in envs:
        env['control'] = control
    guide = {'pairs': 'combos', 'random-pairs': 'control'}.get(a.feedback)
    rewards, weights = reward.Reward(), None
    pick = lambda: r.choices(pool, cum_weights=weights)[0] if guide else r.choice(pool)
    with ThreadPoolExecutor(a.jobs) as ex, open(f'{out}/results.jsonl', 'w') as log:
        while n < a.tests and not (a.stop_after and sum(sigs.values()) + sum(errors.values()) >= a.stop_after):
            batch, hows, parents = [], [], []
            if guide and pool:
                weights = list(itertools.accumulate(rewards.weights()))
            for k in range(min(20, a.tests - n)):
                fresh = not pool or r.random() < .2
                if fresh:
                    body, e = [gen_insn(r) for _ in range(a.length)], r.randrange(a.envs)
                    hows.append('fresh')
                    parents.append(None)
                else:
                    parent = pick()
                    parents.append(parent['n'])
                    body, how = mutate(r, parent, pick, a.length)
                    # any environment that hands faults to the same place as the parent's
                    e = r.choice(range(parent['env'] % 2, a.envs, 2)) if a.envs > 1 else 0
                    hows.append(how)
                batch.append((f'{out}/t{n + k + 1:05d}', body, e, envs[e], a.sim))
            for res, how, parent_n in zip(ex.map(run_test, batch), hows, parents):
                n += 1
                combos.update(res.get('combos', {}).keys())
                control_hits.update(res.get('control', {}).keys())
                wrong += bool(res.get('model'))
                new = res.pop('trans', set()) - covered
                covered |= new
                pairs |= res.pop('pairs', set())
                res.update(n=n, how=how, parent=parent_n, new=len(new), covered=len(covered), pairs=len(pairs))
                if new and a.feedback == 'csr' and not res['error']:
                    pool.append(res)
                elif guide and not res['error']:
                    pool.append({'n': n, 'body': res['body'], 'env': res['env']})
                    rewards.add(res[guide])
                if res['error']:
                    errors[res['error'][:60]] += 1
                keep = bool(res['error'])
                if res['mismatch']:
                    sig = res['mismatch']['sig']
                    sigs[sig] += 1
                    first.setdefault(sig, n)
                    keep = keep or sigs[sig] <= 3
                log.write(json.dumps(res) + '\n')
                if not keep:
                    shutil.rmtree(res['dir'])
            log.flush()
    dt = time.time() - t0
    print(f'{n} tests in {dt:.0f} s ({n / dt:.1f}/s)  feedback={a.feedback} sim={a.sim} seed={a.seed}')
    print(f'CSR transitions covered: {len(covered)}   trap kinds: {len(pairs)}   seeds kept: {len(pool)}   errors: {dict(errors)}')
    print(f'pairs reached: {len(combos)} of {len(detectors.NAMES)}   tests where the detectors were wrong about Spike: {wrong}')
    print('  tests per pair: ' + '  '.join(f'{p}:{combos[p]}' for p in detectors.NAMES))
    print(f'control pairs reached: {len(control_hits)} of {len(control)}')
    print(f'mismatching tests: {sum(sigs.values())}')
    for sig, k in sigs.most_common():
        print(f'  {k:5d} x {sig:32s} first at test {first[sig]}')


if __name__ == '__main__':
    main()
