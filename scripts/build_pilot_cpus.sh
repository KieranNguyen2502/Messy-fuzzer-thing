#!/bin/bash
# Build one simulator per candidate bug: CVA6 + the proposed fix for #3427 + one real fix undone.
# Uses bugs/pilot-<name>.patch for the names given, or all of them. CVA6's core/ is always restored, and the stock simulator rebuilt at the end.
cd ~kieran/trigcombo/cva6 || exit 1
source ../cook-config/setenv.sh >/dev/null 2>&1
OUT=build/profile_rva23s64/elab/sim_rtl_verilator_testharness/Variane_testharness
clean() { git diff --quiet --ignore-submodules=all -- core; }
clean || { echo "core/ has changes, not touching it"; exit 1; }
current=
restore() { [ -n "$current" ] && git apply -R "$current" && current=; clean && echo "core restored"; }
trap restore EXIT
names=("$@"); [ $# -gt 0 ] || names=($(ls ../bugs/pilot-*.patch | sed 's/.*pilot-//; s/.patch$//'))
for p in "${names[@]/#/../bugs/pilot-}"; do
  p=$p.patch
  n=$(basename "$p" .patch); n=${n#pilot-}
  git apply "$p" || { echo "$n: patch failed"; continue; }
  current=$p
  if ./cook.py verilator-testharness-comp -t profile_rva23s64 > /tmp/build_$n.log 2>&1; then
    cp $OUT ../sims/real_$n && echo "$n built"
  else echo "$n: BUILD FAILED"; tail -5 /tmp/build_$n.log; fi
  git apply -R "$p" && current=
done
./cook.py verilator-testharness-comp -t profile_rva23s64 > /tmp/build_stock.log 2>&1
cmp $OUT ../sims/stock && echo "build folder = stock"
