# hyp_smoke.S - minimal hypervisor-extension (H) smoke test, bare metal, RV64.
#
# M-mode enables H, enters a guest (VS-mode, V=1) with mret, and checks two
# VM exits:
#   1. the guest reads hstatus (hypervisor-only CSR) -> virtual-instruction
#      exception (mcause 22); M-mode skips it and re-enters the guest
#   2. the guest executes ecall -> mcause 10 (environment call from VS-mode)
#
# Result in tohost: 1 = pass, (code << 1) | 1 = failed check <code>:
#   2 = misa.H cannot be set      3 = trap did not come from a guest (MPV=0)
#   4 = first trap not cause 22   5 = second trap not cause 10
#   6 = guest register a0 corrupted across the exits

#define MSTATUS_MPP  (3 << 11)
#define MPP_S        (1 << 11)
#define MSTATUS_MPV_BIT 39
#define CAUSE_VIRTUAL_INSTRUCTION 22
#define CAUSE_ECALL_VS 10

  .section .text.init
  .globl _start
_start:
  la    t0, m_trap
  csrw  mtvec, t0

  # 1. Make sure the hypervisor extension is on (misa bit 7 = 'H')
  li    t1, (1 << 7)
  csrs  misa, t1
  csrr  t0, misa
  and   t0, t0, t1
  li    a7, 2
  beqz  t0, done

  # 1b. PMP: allow lower privilege modes to access all memory. PMP reset
  #     state is implementation-defined (Spike allows everything, CVA6
  #     nothing), so program one region covering the whole address space.
  li    t0, -1
  csrw  pmpaddr0, t0
  li    t0, 0x1f              # pmp0cfg: A=NAPOT, R=W=X=1
  csrw  pmpcfg0, t0

  # 2. No address translation in either stage (Bare mode)
  csrw  hgatp, zero
  csrw  vsatp, zero

  # 3. VM entry: previous mode = VS (MPP=S, MPV=1), return into the guest
  li    t0, MSTATUS_MPP
  csrc  mstatus, t0
  li    t0, MPP_S
  csrs  mstatus, t0
  li    t0, 1
  slli  t0, t0, MSTATUS_MPV_BIT
  csrs  mstatus, t0
  la    t0, guest
  csrw  mepc, t0
  li    s0, 0                 # s0 = number of guest exits seen so far
  mret

  # ---------------- guest: runs in VS-mode (V=1) ----------------
guest:
  csrr  t0, hstatus           # not allowed in a guest -> VM exit (cause 22)
  li    a0, 0x1234
  ecall                       # VM exit (cause 10)
1: j 1b                       # not reached

  # ---------------- M-mode trap handler ----------------
m_trap:
  csrr  t0, mcause
  csrr  t1, mstatus
  srli  t1, t1, MSTATUS_MPV_BIT
  andi  t1, t1, 1             # MPV = 1 if the trap came from a guest
  li    a7, 3
  beqz  t1, done
  bnez  s0, second_exit

  # first exit: virtual-instruction exception
  li    t2, CAUSE_VIRTUAL_INSTRUCTION
  li    a7, 4
  bne   t0, t2, done
  csrr  t2, mepc
  addi  t2, t2, 4             # skip the csrr (4 bytes)
  csrw  mepc, t2
  li    s0, 1
  mret                        # VM re-entry (hardware set MPP=S, MPV=1)

second_exit:                  # second exit: ecall from VS-mode
  li    t2, CAUSE_ECALL_VS
  li    a7, 5
  bne   t0, t2, done
  li    t2, 0x1234
  li    a7, 6
  bne   a0, t2, done
  li    a7, 0                 # all checks passed

done:
  slli  a7, a7, 1
  ori   a7, a7, 1
  la    t0, tohost
  sd    a7, 0(t0)
2: j 2b

  .section .tohost, "aw", @progbits
  .align 6
  .globl tohost
tohost: .dword 0
  .align 6
  .globl fromhost
fromhost: .dword 0
