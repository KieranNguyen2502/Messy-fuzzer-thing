# c9_counteren.S - trigger for Cascade bug C9 (CVE-2023-42311) in CVA6.
#
# Rule (RISC-V privileged spec): a U-mode read of the cycle counter is
# allowed only if BOTH mcounteren.CY (set by M-mode) AND scounteren.CY
# (set by the S-mode OS) are 1. Here M-mode allows it but the OS forbids
# it, so the read must trap with an illegal-instruction exception.
# The buggy CVA6 used AND instead of OR when combining the two "forbidden"
# bits, so it trapped only when BOTH forbade it, and let the read through.
#
# Result in tohost: 1 = pass (read trapped as it should),
#   (code << 1) | 1 = fail:
#   3 = the read did NOT trap: user code reached its ecall (the bug)
#   4 = some other unexpected trap

#define MSTATUS_MPP       (3 << 11)
#define MSTATUS_MPV_BIT   39
#define CAUSE_ILLEGAL     2
#define CAUSE_ECALL_U     8

  .section .text.init
  .globl _start
_start:
  la    t0, m_trap
  csrw  mtvec, t0

  # PMP: let lower privilege modes access all memory (CVA6 resets to deny)
  li    t0, -1
  csrw  pmpaddr0, t0
  li    t0, 0x1f
  csrw  pmpcfg0, t0

  # The two permission registers for the counters (bit 0 = CY = cycle)
  li    t0, 7
  csrw  mcounteren, t0        # M-mode: lower modes MAY read cycle/time/instret
  csrw  scounteren, zero      # S-mode OS: user programs may NOT

  # Drop to U-mode (MPP=0, MPV=0), entering at "user"
  li    t0, MSTATUS_MPP
  csrc  mstatus, t0
  li    t0, 1
  slli  t0, t0, MSTATUS_MPV_BIT
  csrc  mstatus, t0
  la    t0, user
  csrw  mepc, t0
  mret

  # ---------------- user program (U-mode) ----------------
user:
  csrr  a0, cycle             # must trap: scounteren.CY = 0
  ecall                       # only reached if the read was allowed
1: j 1b

  # ---------------- M-mode trap handler ----------------
  .align 2                    # mtvec needs a 4-byte aligned address
m_trap:
  csrr  t0, mcause
  li    t1, CAUSE_ILLEGAL
  li    a7, 0
  beq   t0, t1, done          # trapped on the read -> correct
  li    t1, CAUSE_ECALL_U
  li    a7, 3
  beq   t0, t1, done          # read went through -> bug
  li    a7, 4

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
