#!/usr/bin/env python3
"""Pilot round 2: bugs/pilot-<name>.patch = the fix for #3427 + one real CVA6 fix undone by hand.

Only the lines that the fix added are changed; every text must occur exactly once. core/ is restored.
"""
import subprocess
CVA6 = '/home/kieran/trigcombo/cva6'
MMU, PTW, LSU, LD, AMO, ST, CSR, IRO = (f'core/{f}.sv' for f in ('cva6_mmu/cva6_mmu', 'cva6_mmu/cva6_ptw', 'load_store_unit', 'load_unit',
                                        'amo_buffer', 'store_unit', 'csr_regfile', 'issue_read_operands'))
UNDO = {
    # e1485b28c (#3836): the walk takes its stages from the side that asked for it, not from either side
    'walkside': [(PTW, 'assign walk_en_s = walk_is_instr ? enable_translation_i : en_ld_st_translation_i;', 'assign walk_en_s = enable_translation_i || en_ld_st_translation_i;'),
                 (PTW, 'assign walk_en_g = walk_is_instr ? enable_g_translation_i : en_ld_st_g_translation_i;', 'assign walk_en_g = enable_g_translation_i || en_ld_st_g_translation_i;'),
                 (PTW, 'if ((itlb_req_i ? v_i : ld_st_v_i) && CVA6Cfg.RVH)', 'if ((v_i || ld_st_v_i) && CVA6Cfg.RVH)')],
    # 34f21833c (#3753): lr is checked as a load, not as a store
    'lrstore': [(LSU, 'assign mmu_is_store   = st_translation_req && !lsu_ctrl_is_lr;', 'assign mmu_is_store   = st_translation_req;')],
    # 2d2d0c11b (#3468): read permission of the second stage is checked again on a DTLB hit
    'hlvreuse': [(MMU, '                          !dtlb_gpte_q.a ||\n                          (!lsu_is_store_q && !g_load_access_ok) ||\n', '')],
    # 9a0e01e38 (#3435): hlvx needs execute permission on the page itself, not on the guest's page tables
    'hlvxwalk': [(PTW, 'assign hlvx_eff = hlvx_inst_i && !(CVA6Cfg.RVH && ptw_stage_q == G_INTERMED_STAGE);', 'assign hlvx_eff = hlvx_inst_i;')],
    # f7fae486f (#2916): the data TLB is searched with the ASID of the data access, not of the fetch
    'dtlbasid': [(MMU, '.lu_asid_i     (dtlb_lu_asid),', '.lu_asid_i     (itlb_lu_asid),')],
    # 6ee41edb2 (#3469): SD follows the new FS, not the old one
    'sdbit': [(CSR, 'mstatus_d.sd = (mstatus_d.xs == riscv::Dirty) | (mstatus_d.fs == riscv::Dirty);', 'mstatus_d.sd = (mstatus_q.xs == riscv::Dirty) | (mstatus_q.fs == riscv::Dirty);'),
              (CSR, 'vsstatus_d.sd = (vsstatus_d.xs == riscv::Dirty) | (vsstatus_d.fs == riscv::Dirty);', 'vsstatus_d.sd = (vsstatus_q.xs == riscv::Dirty) | (vsstatus_q.fs == riscv::Dirty);')],
    # 0e244613f: a load that faults in the cycle an earlier load's data arrives keeps its fault
    'faultlost': [(LD, 'if (CVA6Cfg.TwoPhaseReq && ex_s1 && !ex_s1_held_q) begin', 'if (1\'b0) begin')],
    # ccc411a18: an atomic stays in its buffer until its answer arrives
    'amobuffer': [(AMO, 'amo_valid_commit_i & amo_valid & !amo_sent_q;', 'amo_valid_commit_i & amo_valid;'),
                  (AMO, '.pop_i     (ypb_amo_rsp_i.rvalid && ypb_amo_req_o.rready)', '.pop_i     (ypb_amo_req_o.preq && ypb_amo_rsp_i.pgnt)')],
    # 398727c74: a second atomic right behind the first one has to wait
    'amotwice': [(ST, 'if (amo_buffer_ready && !(CVA6Cfg.MmuPresent && amo_buffer_valid_q)) begin', 'if (amo_buffer_ready) begin')],
    # d4a779b9a: the third operand of a fused multiply-add waits for the instruction that produces it
    'fmaoperand': [(IRO, '      if (rs3_has_raw[i]) begin', '      if (CVA6Cfg.NrRgprPorts == 3 && rs3_has_raw[i]) begin')],
}


def git(*a):
    return subprocess.run(['git', *a], cwd=CVA6, check=True, capture_output=True, text=True).stdout


def clean():
    return git('diff', '--ignore-submodules=all', '--', 'core') == ''


assert clean(), 'core/ has changes'
for name, edits in UNDO.items():
    git('apply', '../bugs/upstream-pr3944-fix.patch')
    try:
        for f, old, new in edits:
            t = open(f'{CVA6}/{f}').read()
            assert t.count(old) == 1, (name, f, t.count(old), old)
            open(f'{CVA6}/{f}', 'w').write(t.replace(old, new))
        p = git('diff', '--ignore-submodules=all', '--', 'core')
        open(f'{CVA6}/../bugs/pilot-{name}.patch', 'w').write(p)
    finally:        # core/ was clean before, so this only drops the edits made above
        git('checkout', '--', *{f for f, _, _ in edits} | {MMU, *git('diff', '--ignore-submodules=all', '--name-only', '--', 'core').split()})
    assert clean()
    print(name, 'ok', len(edits))
