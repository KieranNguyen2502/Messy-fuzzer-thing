#!/bin/bash
# Pilot round 2, the rest: finished campaigns are skipped, so this can be stopped and started again.
cd ~kieran/trigcombo || exit 1
exec >> fuzzer/runs/pilot2.log 2>&1
echo "resumed $(date)"
python3 scripts/pilot.py real_walkside real_lrstore real_hlvreuse real_hlvxwalk real_dtlbasid real_sdbit real_faultlost real_amobuffer real_amotwice real_fmaoperand
echo "finished $(date)"
