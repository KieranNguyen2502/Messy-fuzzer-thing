#!/bin/bash
# Run one bare-metal test on Spike and on the CVA6 simulator, then compare.
#
#   ~/trigcombo/scripts/run_both.sh tests/hyp_smoke.S
#
# Outputs go to ~/trigcombo/tests/build/<name>/ (ELF, Spike log, CVA6 trace).
set -u
ROOT=/home/kieran/trigcombo
T=profile_rva23s64
ISA=rv64imafdch_zicsr_zifencei_zba_zbb_zbs_zbc_zcb
# Spike also needs the counter extensions named; CVA6 has them built in
SPIKE_ISA=${ISA}_zicntr_zihpm_zicbom
GCC=$ROOT/tools/xpack-riscv-none-elf-gcc-15.2.0-1/bin/riscv-none-elf-gcc
SPIKE=$ROOT/tools/install/bin/spike

SRC=$(readlink -f "$1")
NAME=$(basename "$SRC" .S | tr '_' '-')
OUT=$ROOT/tests/build/$NAME
mkdir -p "$OUT"

echo "== 1. compile $NAME"
$GCC -march=$ISA -mabi=lp64d -nostdlib -nostartfiles \
  -T $ROOT/cva6/config/target/$T/link.ld "$SRC" -o "$OUT/$NAME.elf" || exit 1

echo "== 2. run on Spike (reference model)"
# 60 s cap: a test that never writes tohost would otherwise log forever
timeout 60 $SPIKE -l --log-commits --isa=$SPIKE_ISA "$OUT/$NAME.elf" > "$OUT/spike.log" 2>&1
RC=$?
if [ $RC -eq 124 ]; then echo "   Spike TIMED OUT (test never finished)"; truncate -s 20M "$OUT/spike.log"
else echo "   Spike exit code: $RC (0 = test passed)"; fi

echo "== 3. run on CVA6 (Verilator simulation of the RTL)"
cd $ROOT/cva6 && source ../cook-config/setenv.sh >/dev/null
./cook.py sw-compile "$SRC" -t $T -c gcc-15 --linker config/target/$T/link.ld \
  --options nostdlib --options nostartfiles --out "$NAME" -q > "$OUT/cook.log" 2>&1 || {
  echo "   cook sw-compile failed, see $OUT/cook.log"; exit 1; }
./cook.py verilator-testharness-run -t $T -n "$NAME" >> "$OUT/cook.log" 2>&1
grep -o -e '\*\*\* SUCCESS.*' -e '\*\*\* FAILED.*' "$OUT/cook.log" | head -1 | sed 's/^/   CVA6: /'
cp build/$T/simulation/sim_rtl_verilator_testharness/$NAME/trace_rvfi_hart_00.dasm "$OUT/cva6.trace"

echo "== 4. compare"
python3 $ROOT/scripts/compare_traces.py "$OUT/spike.log" "$OUT/cva6.trace" "$OUT/$NAME.elf" "${@:2}"
