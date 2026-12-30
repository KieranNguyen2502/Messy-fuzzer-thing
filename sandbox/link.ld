OUTPUT_ARCH(riscv)
ENTRY(_start)
SECTIONS
{
  . = 0x80000000;           /* start of Spike's RAM */
  .text   : { *(.text*) }
  . = ALIGN(0x1000);
  .tohost : { *(.tohost) }  /* Spike watches this to know when to stop */
  .data   : { *(.data*) }
  .bss    : { *(.bss*) }
}
