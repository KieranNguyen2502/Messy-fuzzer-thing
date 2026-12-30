# Risky pairs: proposed exact definitions

Draft for review, 28 December 2026. Covers all 40 pairs that share at least 5 errata and can be expressed on CVA6 with the hypervisor extension. No detector has been built yet.

## Rules for every pair

1. **Order and distance count.** "Next" means the next guest instruction executed. Where a distance is given, it is a starting value to adjust after measuring.
2. **The second event must depend on the first where possible.** Being nearby is not enough: in 71 saved test logs, a loose "within 10 instructions" rule was already met by most pairs in most tests. (Those logs are mostly tests kept because they mismatched, so this is an indication, not a measured rate.)
3. **One instruction never counts as both halves of a pair.**

## What each status needs

| Status | Pairs | What is missing |
|---|---|---|
| Now | 9 | Nothing. The generator already produces both halves; the tight version still has to be counted |
| Stage 1 | 5 | Nothing any more. Added to `fuzz.py` on 28 December 2026: a user-owned page (SUM), an execute-only page (MXR), one that is both, and a second guest page table reached with `satp`. `tests/check_paging_effects.py` confirms each setting takes effect. How often random tests meet the exact definitions is not measured yet |
| Stage 2 | 6 | Added to `fuzz.py` on 28 December 2026: the guest calls the hypervisor, which runs 1-3 random actions in hypervisor mode and re-enters the guest. It can switch between two memory maps for the guest (`hgatp`), and change `hstatus`, `hcounteren`, `vsstatus`, `vsatp` and `sstatus`. `tests/check_hypervisor_effects.py` confirms these take effect. `hedeleg` and the guest's own `sret` (pair 38) came with stage 3. How often random tests meet the exact definitions is not measured yet |
| Stage 3 | 3 | Added to `fuzz.py` on 28 December 2026: the guest kernel runs `sret`, either to itself or into a guest program (user mode), which runs 1-6 random instructions and calls the kernel to come back. In half of the test environments faults are passed on to the hypervisor and, through `hedeleg`, to the guest kernel, instead of all going to machine mode. `tests/check_user_effects.py` confirms this. How often random tests meet the exact definitions is not measured yet |
| Device page | 6 | A device address mapped for the guest. Values that depend on time will differ between simulators |
| Timer | 2 | Interrupts are switched off. Spike and CVA6 must be made to interrupt at the same instruction |
| Debug | 7 | `ebreak` can be added easily. Breakpoints are switched off in this CPU build (`Sdtrig` = 0), so they need a rebuild |
| Counter | 2 | Counters preset close to wrapping. CVA6 appears to have no overflow interrupt, and counts differ between simulators |

## Suggested order

New pages (stage 1, done), then the hypervisor step (stage 2, done), then guest return (stage 3, done). That took the usable pairs from 9 to 14, then 20, then 23 of 40. Device pages would add 6 more. Debug, timer and counter pairs are the least practical here.

## The pairs

SUM lets the guest kernel touch user-owned pages. MXR lets it read execute-only pages. `satp` selects the guest's page table (the hardware register behind it is `vsatp`).

"Missed / hang" is how many of the pair's errata involved a fault that failed to appear, and how many a hang or crash. These are the effects closest to security problems, but they are not all vulnerabilities.

| # | Errata | Pair | Exact event | Vulnerability to look for | Missed / hang | Status |
|---|---|---|---|---|---|---|
| 1 | 28 | Paging settings + Two-stage translation<br>`CFG_pag` + `MOP_nst` | Guest changes SUM/MXR or `satp`; the next access that depends on the change ends in a guest page fault (hypervisor-level). | Guest reads or writes memory the hypervisor blocked | 0 / 7 | Stage 1 |
| 2 | 21 | Control-register access + Extension instructions<br>`CFG_wrg` + `FEA_cus` | Write to `sstatus.FS`, `fcsr` or `frm`; the very next extension instruction depends on it (e.g. FP with FS=Off must trap). | Disabled unit still runs; stale FP data from another program leaks | 1 / 3 | **Now** |
| 3 | 21 | Control-register access + Device memory<br>`CFG_wrg` + `MOP_mmp` | Control-register write with a device load/store still outstanding (next 1-2 instructions). | Device access done with the wrong permissions, or done twice | 7 / 4 | Device page |
| 4 | 21 | VM settings + VM entry/exit<br>`CFG_vmc` + `PRV_vmt` | Hypervisor changes `hstatus`, `hedeleg` or `hgatp`; the first guest instruction after entry depends on the new value. | Guest runs with the previous guest's rights | 4 / 2 | Stage 2 |
| 5 | 17 | Paging settings + VM entry/exit<br>`CFG_pag` + `PRV_vmt` | Guest changes SUM/MXR or `satp`, and the next instruction causes a VM exit; the first memory access after re-entry uses the changed setting. | Permission change lost or half applied across the exit | 1 / 2 | Stage 1 |
| 6 | 16 | Debug features + VM entry/exit<br>`FEA_dbg` + `PRV_vmt` | `ebreak` as the first instruction after VM entry, or a breakpoint hit on the instruction that exits. | Debug trap goes to the wrong privilege level | 4 / 0 | Debug |
| 7 | 16 | Extension instructions + VM entry/exit<br>`FEA_cus` + `PRV_vmt` | Extension instruction changes FP state or is still executing (e.g. `fdiv`) when the next instruction exits the VM. | FP state not saved, so it leaks between guests (#3678 is this type) | 3 / 2 | **Now** |
| 8 | 16 | Paging settings + Extension instructions<br>`CFG_pag` + `FEA_cus` | Guest changes SUM/MXR, then an FP load/store is the first access whose permission depends on it. | FP accesses skip a permission check | 0 / 4 | Stage 1 |
| 9 | 13 | Extension instructions + Debug features<br>`FEA_cus` + `FEA_dbg` | `ebreak` or breakpoint directly after a long extension instruction (`fdiv`, `fsqrt`). | Result written after the trap, corrupting saved state | 0 / 2 | Debug |
| 10 | 13 | Two-stage translation + VM entry/exit<br>`MOP_nst` + `PRV_vmt` | First or second instruction after VM entry causes a guest page fault, and the previous exit was also a guest page fault on a different page. | Fault reports the wrong address, so the hypervisor maps the wrong page | 1 / 2 | **Now** |
| 11 | 13 | Timer interrupt + Device memory<br>`FLT_tmr` + `MOP_mmp` | Timer interrupt arrives while a device load/store is outstanding. | Lost interrupt, or device access repeated | 7 / 3 | Timer |
| 12 | 12 | Control-register access + VM entry/exit<br>`CFG_wrg` + `PRV_vmt` | Write to a guest status register, and the next instruction exits; the value is read back after re-entry. | Register write lost, or applied to the hypervisor's copy | 1 / 0 | **Now** |
| 13 | 12 | Control-register access + Debug features<br>`CFG_wrg` + `FEA_dbg` | `ebreak` or breakpoint directly after a status-register write. | Trap saves the old privilege state | 1 / 2 | Debug |
| 14 | 11 | Paging settings + Control-register access<br>`CFG_pag` + `CFG_wrg` | SUM/MXR change, a second control-register write, then an access that depends on SUM/MXR, all consecutive. | Second write cancels or delays the permission change | 0 / 3 | Stage 1 |
| 15 | 11 | Paging settings + VM settings<br>`CFG_pag` + `CFG_vmc` | Hypervisor changes `hgatp` or `hstatus` and guest paging settings change before the next guest access, with no fence where the spec allows old entries only. | Old translation used where it must not be | 0 / 1 | Stage 2 |
| 16 | 11 | VM settings + Two-stage translation<br>`CFG_vmc` + `MOP_nst` | `hgatp` changed (new VMID or root), then the first guest access needs a two-stage walk under the new setting. | One guest reaches another guest's memory | 0 / 1 | Stage 2 |
| 17 | 11 | Control-register access + Atomics<br>`CFG_wrg` + `MOP_atp` | Control-register write between `lr` and `sc`, or directly before an AMO. | Atomic succeeds when it must fail | 3 / 2 | **Now** |
| 18 | 11 | Extension instructions + Two-stage translation<br>`FEA_cus` + `MOP_nst` | FP load/store causes a guest page fault. | FP register or memory changed although the access faulted | 1 / 3 | **Now** |
| 19 | 11 | Extension instructions + Atomics<br>`FEA_cus` + `MOP_atp` | AMO or `sc` whose data comes from an extension instruction in the previous 1-2 instructions, or the reverse. | Wrong data stored, breaking a lock | 0 / 2 | **Now** |
| 20 | 10 | Debug features + Return instruction<br>`FEA_dbg` + `PRV_ret` | `sret`/`mret` lands directly on an `ebreak` or a breakpoint. | Trap records the privilege from before the return | 0 / 1 | Debug |
| 21 | 10 | Paging settings + Device memory<br>`CFG_pag` + `MOP_mmp` | Paging change, then the first access to a device page that depends on it. | Guest reaches a device it should not | 0 / 2 | Device page |
| 22 | 10 | VM settings + Extension instructions<br>`CFG_vmc` + `FEA_cus` | Hypervisor changes `hstatus` or turns FP off in `sstatus` for the guest; first guest FP instruction follows. | Guest uses a unit the hypervisor disabled | 1 / 3 | Stage 2 |
| 23 | 10 | Paging settings + Debug features<br>`CFG_pag` + `FEA_dbg` | `ebreak` or breakpoint on a page whose permissions just changed. | Wrong one of two competing faults reported | 0 / 3 | Debug |
| 24 | 9 | Control-register access + Counter overflow<br>`CFG_wrg` + `FLT_ovf` | Counter wraps to zero within 1-2 instructions of a write to that counter or `mcountinhibit`. | Mostly wrong counts; low security value | 1 / 0 | Counter |
| 25 | 9 | Control-register access + Timer interrupt<br>`CFG_wrg` + `FLT_tmr` | Timer interrupt becomes pending within 1-2 instructions of a write to `sie`, `sstatus.SIE` or `hvip`. | Interrupt taken at the wrong level, or lost | 5 / 1 | Timer |
| 26 | 8 | Extension instructions + Floating point<br>`FEA_cus` + `FEA_fpu` | FP instruction next to a bit-manipulation instruction, one using the other's result. FP alone does not count as both. | Wrong data passed between units | 0 / 0 | **Now** |
| 27 | 8 | Device memory + Two-stage translation<br>`MOP_mmp` + `MOP_nst` | Guest access to a device address that the second translation stage blocks or redirects. | Guest controls a host device | 0 / 2 | Device page |
| 28 | 8 | Return instruction + VM entry/exit<br>`PRV_ret` + `PRV_vmt` | Guest runs `sret`, and the first instruction at the target exits the VM. | Exit records the wrong guest privilege | 1 / 1 | Stage 3 |
| 29 | 8 | Extension instructions + Counter overflow<br>`FEA_cus` + `FLT_ovf` | Counter wraps while a long extension instruction is executing. | Mostly wrong counts; low security value | 0 / 0 | Counter |
| 30 | 8 | Extension instructions + Device memory<br>`FEA_cus` + `MOP_mmp` | FP load/store to a device page. | Device access repeated or wrong size | 1 / 2 | Device page |
| 31 | 7 | Device memory + VM entry/exit<br>`MOP_mmp` + `PRV_vmt` | Device store outstanding when the next instruction exits the VM. | Access finishes with the hypervisor's rights | 1 / 0 | Device page |
| 32 | 7 | Extension instructions + Return instruction<br>`FEA_cus` + `PRV_ret` | `sret` to user level with an FP instruction still executing, or FP as first instruction after it. | FP state leaks to the lower level | 1 / 2 | Stage 3 |
| 33 | 7 | Control-register access + Two-stage translation<br>`CFG_wrg` + `MOP_nst` | Write to `sepc`, `scause`, `stval` or `sstatus`; the next instruction causes a guest page fault. | Fault overwrites the guest's registers, or records wrong ones | 0 / 2 | **Now** |
| 34 | 7 | Debug features + Two-stage translation<br>`FEA_dbg` + `MOP_nst` | `ebreak` or breakpoint on an instruction that also causes a guest page fault. | Wrong fault reported | 0 / 2 | Debug |
| 35 | 6 | Atomics + Device memory<br>`MOP_atp` + `MOP_mmp` | AMO or `lr`/`sc` to a device page. | CPU hangs: a guest can stop the machine | 1 / 4 | Device page |
| 36 | 6 | VM settings + Debug features<br>`CFG_vmc` + `FEA_dbg` | Hypervisor changes `hedeleg` for breakpoints; the guest then runs `ebreak`. | Debug trap goes to the wrong level | 2 / 1 | Debug |
| 37 | 5 | Control-register access + Return instruction<br>`CFG_wrg` + `PRV_ret` | Write to `sstatus.SPP` or `sepc`, with `sret` as the next instruction. | Return to a higher privilege than allowed | 0 / 0 | Stage 3 |
| 38 | 5 | VM settings + Return instruction<br>`CFG_vmc` + `PRV_ret` | Hypervisor changes `hstatus.SPV`/`SPVP`/`VTSR`; then `sret`, or the guest's next `sret`. | Return lands at the wrong privilege or in the wrong VM | 1 / 2 | Stage 2 |
| 39 | 5 | VM settings + Control-register access<br>`CFG_vmc` + `CFG_wrg` | Hypervisor changes `hstatus.VTVM` or `hcounteren`; guest then accesses a register it controls. | Guest reads or changes a protected register (CVE-2023-42311 was a similar access-check bug) | 1 / 1 | Stage 2 |
| 40 | 5 | Paging settings + Atomics<br>`CFG_pag` + `MOP_atp` | SUM change, or `satp` change plus `sfence.vma`, then an AMO or `sc` is the first access that depends on it. | Atomic write to a page that is read-only | 0 / 2 | Stage 1 |

## Limits

- The errata are from Intel and AMD, so each definition is a translation. The weakest is "extension instructions": there it mostly means things like AVX, SGX and performance recording; here it means floating point, bit manipulation and similar.
- "Return instruction" mostly means leaving x86 system-management mode or `IRET`; `sret`/`mret` is only the closest match.
- Comparing with Spike finds wrong results, missing faults and hangs. It cannot find timing leaks such as Spectre.
- "Vulnerability to look for" is a hypothesis for each pair, not something observed on CVA6 unless a bug is named.
