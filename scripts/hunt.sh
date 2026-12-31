#!/bin/bash
# Hunt for new bugs with fuzzer_v2, three campaigns of JOBS jobs (default 4) at a time, each with its own seed.
# Usage: hunt.sh SIM END_TIME FIRST_SEED [JOBS]     e.g. hunt.sh main_2026-12-30 "2026-12-31 09:00" 10001 2
# Two of three campaigns prefer rare errata pairs, one is plain random. Results: fuzzer_v2/runs/hunt_*.
# Ends after the campaigns under way at END_TIME, or once the file fuzzer_v2/runs/STOP exists.
SIM=$1; END=$(date -d "$2" +%s); SEED=$3; JOBS=${4:-4}
cd "$(dirname "$0")/../fuzzer_v2" || exit 1
[ -x ../sims/$SIM ] && [ -n "$END" ] && [ -n "$SEED" ] || { sed -n 3p "$0"; exit 1; }
mkdir -p runs
worker() {      # $1: which of the three
    local seed=$((SEED + $1)) mode=pairs
    [ $1 = 2 ] && mode=none
    while [ $(date +%s) -lt $END ] && [ ! -e runs/STOP ]; do
        local out=runs/hunt_${mode}_$seed
        [ -e $out ] || python3 -B fuzz.py --out $out --tests 1000 --seed $seed --feedback $mode --sim $SIM --jobs $JOBS --stop-after 25 > runs/hunt_${mode}_$seed.log 2>&1 \
            || { echo "$out ended with an error" >> runs/hunt_errors.log; sleep 20; }
        seed=$((seed + 3))
    done
}
for i in 0 1 2; do worker $i & done
wait
echo "hunt ended $(date)"
