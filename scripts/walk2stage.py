#!/usr/bin/env python3
"""Walk RISC-V two-stage (VS-stage Sv39 + G-stage Sv39x4) page tables stored
in an ELF's memory image, the way hardware does, printing every PTE.

  walk2stage.py <elf> <vsatp> <hgatp> <guest-virtual-address>
"""
import subprocess, struct, sys

def load_mem(elf):
    """Physical memory image from the ELF's LOAD segments (by p_paddr)."""
    mem = {}
    out = subprocess.run(['riscv64-unknown-elf-objcopy', '-O', 'binary', '--dump-section', 'x=/dev/null', elf, '/dev/null'],
                         capture_output=True)
    hdr = subprocess.run(['riscv64-unknown-elf-readelf', '-lW', elf], capture_output=True, text=True).stdout
    data = open(elf, 'rb').read()
    for line in hdr.splitlines():
        f = line.split()
        if f and f[0] == 'LOAD':
            off, paddr, filesz = int(f[1], 16), int(f[3], 16), int(f[4], 16)
            mem[paddr] = data[off:off + filesz]
    return mem

def rd64(mem, pa):
    for base, blob in mem.items():
        if base <= pa < base + len(blob) - 7:
            return struct.unpack_from('<Q', blob, pa - base)[0]
    return None  # not initialised by the ELF (reads as 0 in the harness)

def bits(pte):
    return ''.join(c if pte >> i & 1 else '-' for i, c in enumerate('VRWXUGAD'))

def walk(mem, root, va, levels_vpn, tag, gtrans=None, indent=''):
    """levels_vpn: list of (shift, width). gtrans translates table addresses (VS-stage)."""
    a = root
    for lvl, (sh, w) in enumerate(levels_vpn):
        idx = (va >> sh) & ((1 << w) - 1)
        pte_addr = a + idx * 8
        pa = gtrans(pte_addr, f'{indent}  (G-stage for {tag} L{2-lvl} PTE read) ') if gtrans else pte_addr
        if pa is None:
            return None
        pte = rd64(mem, pa)
        if pte is None:
            print(f'{indent}{tag} L{2-lvl}: PTE @ {pa:#x} NOT IN ELF (reads 0) -> fault')
            return None
        print(f'{indent}{tag} L{2-lvl}: PTE @ {pa:#x} = {pte:#018x} [{bits(pte)}]')
        if not pte & 1:
            print(f'{indent}  -> V=0: page fault'); return None
        ppn = (pte >> 10) & ((1 << 44) - 1)
        if pte & 0xe:  # leaf
            pagebits = sh
            out = ((ppn << 12) & ~((1 << pagebits) - 1)) | (va & ((1 << pagebits) - 1))
            print(f'{indent}  -> leaf, page {1 << pagebits:#x} bytes, {va:#x} -> {out:#x}')
            return out
        a = ppn << 12
    print(f'{indent}  -> no leaf: fault'); return None

def main():
    elf, vsatp, hgatp, gva = sys.argv[1], *(int(x, 16) for x in sys.argv[2:5])
    mem = load_mem(elf)
    vs_root = (vsatp & ((1 << 44) - 1)) << 12
    g_root = (hgatp & ((1 << 44) - 1)) << 12
    print(f'vsatp mode {vsatp >> 60} root GPA {vs_root:#x}; hgatp mode {hgatp >> 60} root PA {g_root:#x}')
    G = [(30, 11), (21, 9), (12, 9)]      # Sv39x4: 41-bit GPA, 2-bit wider root index
    VS = [(30, 9), (21, 9), (12, 9)]
    def gt(gpa, prefix):
        print(prefix + f'GPA {gpa:#x}')
        return walk(mem, g_root, gpa, G, 'G', indent='      ')
    print(f'\n=== translate guest VA {gva:#x} ===')
    gpa = walk(mem, vs_root, gva, VS, 'VS', gtrans=gt)
    if gpa is not None:
        print(f'\n=== final G-stage for GPA {gpa:#x} ===')
        walk(mem, g_root, gpa, G, 'G', indent='  ')

main()
