# RemembERR trigger -> what a RISC-V core needs to exercise it
#   'base' = any RV64 core with an MMU (Sv39)
#   'H'    = also needs the hypervisor extension
#   'no'   = no counterpart in a core-only simulation
MAPPING = {
    # paging and virtualization
    'trg_CFG_pag': ('base', 'satp writes, PTE bits, sfence.vma'),
    'trg_MOP_nst': ('H',    'G-stage translation via hgatp'),
    'trg_PRV_vmt': ('H',    'VS<->HS traps, sret with hstatus.SPV'),
    'trg_CFG_vmc': ('H',    'hstatus/hedeleg/hgatp/vs* CSR writes'),
    # registers, instructions, memory operations
    'trg_CFG_wrg': ('base', 'CSR read/write'),
    'trg_FEA_cus': ('base', 'F/D/A/C extension instructions'),
    'trg_FEA_fpu': ('base', 'floating-point instructions'),
    'trg_FEA_cid': ('base', 'misa/mvendorid/marchid CSR reads'),
    'trg_FEA_dbg': ('base', 'ebreak, trigger CSRs (support varies)'),
    'trg_FEA_mon': ('base', 'wfi (closest to MONITOR/MWAIT)'),
    'trg_MOP_mmp': ('base', 'MMIO loads/stores (CLINT, UART)'),
    'trg_MOP_atp': ('base', 'lr/sc, AMOs'),
    'trg_MOP_fen': ('base', 'fence, fence.i'),
    'trg_MOP_flc': ('base', 'sfence.vma, fence.i'),
    'trg_MOP_cam': ('base', 'cache misses'),
    'trg_MBR_pbr': ('base', 'accesses crossing a page boundary'),
    'trg_MBR_cbr': ('base', 'misaligned / cache-line-crossing accesses'),
    'trg_MBR_mbr': ('base', 'address-space limits, Sv39 canonical edge'),
    # faults and interrupts
    'trg_FLT_tmr': ('base', 'mtimecmp timer interrupt'),
    'trg_FLT_swf': ('base', 'illegal instruction, page fault, exceptions'),
    'trg_FLT_ovf': ('base', 'hpm counter overflow (if supported)'),
    'trg_FLT_mca': ('no',   'no machine-check architecture'),
    # not available in a core-only simulation
    'trg_POW_pwc': ('no', 'power states'),
    'trg_POW_tht': ('no', 'throttling'),
    'trg_MOP_seg': ('no', 'x86 segmentation'),
    'trg_FEA_tra': ('no', 'Intel PT / LBR tracing'),
    'trg_EXT_ram': ('no', 'DRAM'),
    'trg_EXT_pci': ('no', 'PCIe'),
    'trg_EXT_usb': ('no', 'USB'),
    'trg_EXT_iom': ('no', 'IOMMU'),
    'trg_EXT_bus': ('no', 'system bus / IPIs (multi-core)'),
    'trg_EXT_rst': ('no', 'reset signal (testbench later)'),
    'trg_PRV_ret': ('base', 'mret/sret (closest to IRET/SYSRET/RSM)'),
    'trg_MOP_ptw': ('base', 'hardware page-table walk on TLB miss'),
    'trg_MOP_spe': ('base', 'speculative execution (weak on in-order cores)'),
}