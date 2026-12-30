#!/bin/bash
# Run an already-built ELF (e.g. from Riescue) on the CVA6 Verilator harness
# and compare its trace with a Spike commit log.
#
#   scripts/run_elf_cva6.sh <elf> <spike.log> [--all]
#
# tohost is found from the ELF's symbol table, so tests that place it anywhere
# work. Output (cva6.trace, cva6.log) goes next to the ELF.
set -u
ROOT=/home/kieran/trigcombo
ELF=$(readlink -f "$1"); SPIKELOG=$(readlink -f "$2"); shift 2
DIR=$(dirname "$ELF")
SIM=$ROOT/cva6/build/profile_rva23s64/elab/sim_rtl_verilator_testharness/Variane_testharness
TOHOST=$(riscv64-unknown-elf-nm "$ELF" | awk '$3=="tohost"{print $1}')
[ -n "$TOHOST" ] || { echo "no tohost symbol in $ELF"; exit 1; }
WORK=$(mktemp -d)
cd "$WORK"
timeout 600 "$SIM" --seed 1 +debug_disable=1 "$ELF" +tb_performance_mode +UVM_VERBOSITY=UVM_NONE \
  +elf_file="$ELF" +core_name=cv64a6 +signature=signature_output \
  +UVM_TESTNAME=uvmt_cva6_firmware_test_c +report_file=testharness.log.yaml \
  +tohost_addr=$TOHOST > "$DIR/cva6.log" 2>&1
echo "   CVA6 exit=$?: $(grep -o -e '\*\*\* SUCCESS.*' -e '\*\*\* FAILED.*' "$DIR/cva6.log" | head -1)"
cp trace_rvfi_hart_00.dasm "$DIR/cva6.trace"
cd "$DIR"; rm -rf "$WORK"
python3 $ROOT/scripts/compare_traces.py "$SPIKELOG" "$DIR/cva6.trace" "$ELF" "$@"
