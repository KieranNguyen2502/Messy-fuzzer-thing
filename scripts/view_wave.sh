#!/bin/bash
# Open the hyp_smoke waveform in GTKWave with the prepared signal layout.
#   ~/trigcombo/scripts/view_wave.sh
# The window appears on the Windows desktop (WSLg).
F=/home/kieran/trigcombo/tests/build/hyp-smoke/verilator.fst
[ -f "$F" ] || { echo "No recording at $F"; exit 1; }
setsid gtkwave "$F" /home/kieran/trigcombo/scripts/hyp_smoke.gtkw >/tmp/gtkwave.out 2>&1 &
echo "GTKWave starting (log: /tmp/gtkwave.out)"
