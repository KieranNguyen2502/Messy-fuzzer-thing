  .text
  .globl _start
_start:
  li a0, 5
  li a1, 7
  add a2, a0, a1      # a2 = 12
  li t0, 1
  la t1, tohost
  sd t0, 0(t1)        # signal "done" to Spike
1: j 1b

  .section .tohost,"aw",@progbits
  .align 6
  .globl tohost
tohost: .dword 0
  .align 6
  .globl fromhost
fromhost: .dword 0
