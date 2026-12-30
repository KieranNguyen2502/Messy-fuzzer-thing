#!/usr/bin/env python3
"""sims/probe = hlv_fixed that also prints "PROBE <name>" (into cva6.log) in every cycle in which the CPU with
that missed bug would act differently. Behaviour is unchanged. With the argument "timing" it makes sims/probe_timing
instead, which prints the cycle of every accepted load, response and late fault. core/ is restored and the stock build remade.
"""
import os, shutil, subprocess, sys
T = '/home/kieran/trigcombo'
C = f'{T}/cva6'
OUT = f'{C}/build/profile_rva23s64/elab/sim_rtl_verilator_testharness/Variane_testharness'
SAY = lambda name, cond: f"  always_ff @(posedge clk_i) if (rst_ni && ({cond})) $display(\"PROBE {name}\");\n"
HIT = 'dtlb_hit_q && lsu_req_q && !misaligned_ex_q.valid && !lsu_is_store_q'
FREE = '!data_rvalid && !ex_s1_held_q'
WALK = 'shared_tlb_access_i && ~shared_tlb_hit_i && itlb_req_i && (enable_translation_i || enable_g_translation_i)'
MIX = '((en_ld_st_translation_i && !enable_translation_i) || (en_ld_st_g_translation_i && !enable_g_translation_i))'
DATA_WALK = 'shared_tlb_access_i && ~shared_tlb_hit_i && !itlb_req_i && (en_ld_st_translation_i || en_ld_st_g_translation_i)'
MIX2 = '((enable_translation_i && !en_ld_st_translation_i) || (enable_g_translation_i && !en_ld_st_g_translation_i))'
STATUS = 'csr_read && (conv_csr_addr.address inside {riscv::CSR_MSTATUS, riscv::CSR_SSTATUS, riscv::CSR_VSSTATUS})'
PROBES = {
    'cva6_mmu/cva6_mmu': SAY('hlvx_on_hit', f'{HIT} && hlvx_inst_q && en_ld_st_translation_i')
    + SAY('3843', f'{HIT} && hlvx_inst_q && ((en_ld_st_translation_i && !dtlb_pte_q.x) || (en_ld_st_g_translation_i && !dtlb_gpte_q.x))')
    + SAY('hlvreuse', f'{HIT} && en_ld_st_g_translation_i && dtlb_gpte_q.u && (!dtlb_gpte_q.a || !g_load_access_ok)'),
    'cva6_mmu/cva6_ptw': SAY('walkside', f'state_q == IDLE && {WALK} && {MIX}')      # an instruction walk with an hlv beside it
    + SAY('walkside_data', f'state_q == IDLE && {DATA_WALK} && {MIX2}')  # the hlv's own walk, guest paging partly off
    + SAY('walkside_during', f'state_q != IDLE && is_instr_ptw_q && {MIX}')
    + SAY('hlvx_walks_tables', 'state_q == PTE_LOOKUP && data_rvalid_q && hlvx_inst_i && !is_instr_ptw_q && ptw_stage_q == G_INTERMED_STAGE && pte.v && pte.r')
    + SAY('hlvxwalk', 'state_q == PTE_LOOKUP && data_rvalid_q && hlvx_inst_i && !is_instr_ptw_q && ptw_stage_q == G_INTERMED_STAGE && pte.v && pte.r && !pte.x'),
    'load_unit': SAY('faultlost', 'data_rvalid && ex_s1 && !ex_s1_held_q')
    + SAY('late_fault', 'ex_s1')
    + SAY('loadtwice', f'{FREE} && ex_s1 && !stall_translation && !ldbuf_w')
    + SAY('loadtwice_drops_a_load', f'{FREE} && ex_s1 && !stall_translation && !ldbuf_w && valid_i')
    + SAY('loadfault', f'{FREE} && !ex_s1 && ex_s0'),
    'csr_regfile': '  logic probe_sd_q, probe_vsd_q;\n  always_ff @(posedge clk_i) begin\n    probe_sd_q <= mstatus_q.fs == riscv::Dirty;\n'
    '    probe_vsd_q <= vsstatus_q.fs == riscv::Dirty;\n  end\n'
    + SAY('status_read', STATUS)
    + SAY('sdbit', f'{STATUS} && (conv_csr_addr.address == riscv::CSR_VSSTATUS ? probe_vsd_q != (vsstatus_q.fs == riscv::Dirty) : probe_sd_q != (mstatus_q.fs == riscv::Dirty))')}

NAME = 'probe'
if sys.argv[1:] == ['timing']:
    NAME = 'probe_timing'
    PROBES = {'load_unit': '''  longint unsigned probe_t;
  always_ff @(posedge clk_i) begin
    probe_t <= rst_ni ? probe_t + 1 : 0;
    if (rst_ni && (ldbuf_w || data_rvalid || ex_s1 || (valid_i && !ypb_load_rsp_i.vgnt)))
      $display("TIMING %0d%s%s%s%s %h", probe_t, ldbuf_w ? " accept" : "", data_rvalid ? " response" : "", ex_s1 ? " fault" : "",
               valid_i && !ypb_load_rsp_i.vgnt ? " cache-busy" : "", lsu_ctrl_i.vaddr);
  end
'''}


def git(*a):
    return subprocess.run(['git', *a], cwd=C, check=True, capture_output=True, text=True).stdout


def build():
    r = subprocess.run(['bash', '-c', 'source ../cook-config/setenv.sh >/dev/null 2>&1; export NUM_JOBS=6; ./cook.py verilator-testharness-comp -t profile_rva23s64'],
                       cwd=C, capture_output=True, text=True)
    if r.returncode:
        print('BUILD FAILED', *[x for x in (r.stdout + r.stderr).splitlines() if 'rror' in x][:12], sep='\n')
    return not r.returncode


clean = lambda: git('diff', '--ignore-submodules=all', '--', 'core') == ''
assert clean(), 'core/ has changes'
files = [f'core/{f}.sv' for f in PROBES]
try:
    git('apply', '../bugs/upstream-pr3944-fix.patch')
    for f, code in zip(files, PROBES.values()):
        t = open(f'{C}/{f}').read()
        i = t.rindex('endmodule')
        open(f'{C}/{f}', 'w').write(t[:i] + code + t[i:])
    open(f'{T}/patches/{NAME}-missed-bugs.patch', 'w').write(git('diff', '--ignore-submodules=all', '--', 'core'))
    if build():
        shutil.copy(OUT, f'{T}/sims/{NAME}')
        print(f'sims/{NAME} built')
finally:                                # core/ was clean before, so only the edits above are dropped
    git('checkout', '--', *{*files, *git('diff', '--ignore-submodules=all', '--name-only', '--', 'core').split()})
    print('core clean:', clean())
    build()
    print('build folder = stock:', open(OUT, 'rb').read() == open(f'{T}/sims/stock', 'rb').read())
