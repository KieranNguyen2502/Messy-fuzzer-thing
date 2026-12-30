#!/usr/bin/env python3
"""Side-by-side comparison of a Spike commit log and a CVA6 RVFI trace.

Usage: compare_traces.py SPIKE_LOG CVA6_TRACE ELF [--all]

Both traces are reduced to the same events, in program order:
  - a committed instruction: PC, encoding, and integer/FP register written
  - an exception
Boot code (everything before the first PC at or above 0x80000000) is skipped, since
Spike and CVA6 boot differently. Later code may run below it (guest programs do).
Rows are paired in order; the first row where the two disagree is a mismatch,
which is what a differential fuzzer reports as a possible bug.
"""
import re
import subprocess
import sys

COMMIT = re.compile(r'^(?:core\s+\d+:\s+)?(\d) (0x[0-9a-f]+) \((0x[0-9a-f]+)\)(.*)$')
REG = re.compile(r'\b([xf])\s*(\d+)\s+(0x[0-9a-f]+)')
SPIKE_EXC = re.compile(r'exception (\w+), epc (0x[0-9a-f]+)')
CVA6_EXC = re.compile(r'^\s*(\w*)\s*exception @ (0x[0-9a-f]+)')
START = 0x80000000
OBJDUMP = '/home/kieran/trigcombo/tools/xpack-riscv-none-elf-gcc-15.2.0-1/bin/riscv-none-elf-objdump'

RED, GREEN, DIM, RESET = ('\033[31m', '\033[32m', '\033[2m', '\033[0m') if sys.stdout.isatty() else ('',) * 4


def disassembly(elf):
    """Map PC -> 'mnemonic operands' from objdump."""
    out = subprocess.run([OBJDUMP, '-d', '-M', 'no-aliases', elf], capture_output=True, text=True).stdout
    asm = {}
    for line in out.splitlines():
        m = re.match(r'\s*([0-9a-f]+):\s+[0-9a-f]+\s+(.*)', line)
        if m:
            asm[int(m.group(1), 16)] = ' '.join(m.group(2).split('#')[0].split())
    return asm


def events(path, exc_re, label):
    evs, started = [], False
    for line in open(path, errors='replace'):
        line = line.rstrip()
        e = exc_re.search(line)
        if e:
            pc = int(e.group(2), 16)
            name = e.group(1) or 'exception'
            if started or pc >= START:
                started = True
                evs.append(('exc', pc, name))
            continue
        m = COMMIT.match(line)
        if not m:
            continue
        pc = int(m.group(2), 16)
        if not started and pc < START:
            continue
        started = True
        if label == 'cva6' and int(m.group(3), 16) == 0x73:
            # cva6_rvfi.sv logs an ecall as committed, except from VS-mode; it always traps.
            evs.append(('exc', pc, 'ecall'))
            continue
        regs = tuple(f'{k}{int(n)}={int(v, 16):#x}' for k, n, v in REG.findall(m.group(4)))
        evs.append(('ins', pc, int(m.group(3), 16), regs, m.group(1)))
    return evs


def describe(ev, asm):
    if ev is None:
        return '(trace ended)'
    if ev[0] == 'exc':
        return f'!! {ev[2]} at {ev[1]:#x}'
    _, pc, enc, regs, priv = ev
    text = f'{pc:#010x} {asm.get(pc, hex(enc)):<26.26}'
    return text + (' ' + ' '.join(regs) if regs else '')


def same(a, b):
    if a is None or b is None:
        return a is b
    if a[0] != b[0]:
        return False
    if a[0] == 'exc':
        return a[1] == b[1]          # names differ between tools; compare the PC
    return a[1:4] == b[1:4]          # pc, encoding, register writes


def main():
    if len(sys.argv) < 4:
        sys.exit(__doc__)
    spike_log, cva6_trace, elf = sys.argv[1:4]
    show_all = '--all' in sys.argv
    asm = disassembly(elf)
    s = events(spike_log, SPIKE_EXC, 'spike')
    c = events(cva6_trace, CVA6_EXC, 'cva6')

    # Spike keeps spinning in the final "j ." loop until it notices tohost;
    # CVA6's harness stops at the tohost write. Drop Spike's extra spins.
    while len(s) > len(c) and s[-1] == s[-2]:
        s.pop()

    w = 62
    print(f'{"#":>4}  {"SPIKE (reference)":<{w}} {"CVA6 (RTL under test)":<{w}}')
    print('-' * (8 + 2 * w))
    first_bad = None
    n = max(len(s), len(c))
    for i in range(n):
        a = s[i] if i < len(s) else None
        b = c[i] if i < len(c) else None
        ok = same(a, b)
        if not ok and first_bad is None:
            first_bad = i
        near_bad = first_bad is not None and i - first_bad < 6
        if show_all or not ok or near_bad or first_bad is None:
            colour = '' if ok else RED
            mark = '  ' if ok else '<>'
            print(f'{colour}{i:>4}{mark}{describe(a, asm):<{w}} {describe(b, asm):<{w}}{RESET}')
        if first_bad is not None and i - first_bad >= 6 and not show_all:
            print(f'{DIM}  ... {n - i - 1} more rows (use --all){RESET}')
            break
    print('-' * (8 + 2 * w))
    if first_bad is None:
        print(f'{GREEN}MATCH: {len(c)} events identical on Spike and CVA6{RESET}')
    else:
        print(f'{RED}MISMATCH at row {first_bad}: CVA6 and Spike diverge here{RESET}')
    return 0 if first_bad is None else 1


if __name__ == '__main__':
    sys.exit(main())
