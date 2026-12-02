#!/usr/bin/env bash
# build_gateware.sh: regenerate build/sim (Verilator model + generated headers/libs).
# These flags are THE production SoC; keep them identical for every rebuild.
# Usage: scripts/build_gateware.sh            (2 RX slots -> build/sim)
#        RX_SLOTS=8 scripts/build_gateware.sh  (then move build/sim aside, e.g. build/sim_rx8)
#   --eth-rx-slots   : MAC RX slots. Production = 2, the stock LiteX/LiteEth SoC the problem
#                      statement provides (RX_SLOTS=8 builds the sensitivity model; ROADMAP I3).
#   --ram-init       : BIOS boots main_ram directly (sim_run.sh refreshes the .init per run)
# Python: litex-env is a 3.13 venv on a 3.14 system and Migen's tracer breaks on 3.14,
# so this uses a uv-made 3.12 venv in build/py312 (packaging pyyaml requests pyserial colorama).
# The final step tries to launch Vsim via sudo and fails without a tty: expected.
set -u; cd "$(dirname "$0")/.." || exit 1
R=$PWD
[ -x build/py312/bin/python ] || { uv venv -q --python 3.12 build/py312 &&
  uv pip install -q --python build/py312/bin/python packaging pyyaml requests pyserial colorama; } || exit 1
PYTHONPATH="$R/litex:$R/migen:$R/liteeth:$R/litedram:$R/litescope:$R/pythondata-cpu-vexriscv:$R/pythondata-software-picolibc:$R/pythondata-software-compiler_rt:$R/pythondata-misc-tapcfg" \
  build/py312/bin/python litex/litex/tools/litex_sim.py \
  --cpu-type=vexriscv --cpu-variant=standard --integrated-main-ram-size=0x06400000 \
  --with-ethernet --csr-json csr.json --eth-rx-slots ${RX_SLOTS:-2} --ram-init=boot/boot.bin \
  --non-interactive "$@" < /dev/null > build/litex_sim.log 2>&1
grep -q "^#define ETHMAC_RX_SLOTS ${RX_SLOTS:-2}$" build/sim/software/include/generated/soc.h &&
  [ build/sim/gateware/obj_dir/Vsim -nt build/sim/gateware/sim.v ] &&
  echo "gateware ok (log: build/litex_sim.log); now: cd boot && make clean && make" ||
  { echo "gateware build FAILED, see build/litex_sim.log"; exit 1; }
