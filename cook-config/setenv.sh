# trigcombo settings for cva6/cook.py. Use from ~/trigcombo/cva6:
#   source ../cook-config/setenv.sh
export CONFIG_DIR=/home/kieran/trigcombo/cook-config
export NUM_JOBS=14
export VERILATOR_INSTALL_DIR=/home/kieran/trigcombo/cva6/tools/verilator-v5.050
export VENV_PATH=$PWD/.venv
export PATH=$VERILATOR_INSTALL_DIR/bin:$PATH
if [ -f "$VENV_PATH/bin/activate" ]; then . "$VENV_PATH/bin/activate"; fi
