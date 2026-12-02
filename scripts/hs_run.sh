#!/usr/bin/env bash
# hs_run.sh <name> [make args...] : clean-build the firmware with the given make
# args, run one full handshake against the host server (sim_run.sh, no sudo),
# keep the ELF next to the evidence for symbolization.
set -u; cd "$(dirname "$0")/.." || exit 1
name=$1; shift
( cd boot && make clean >/dev/null && make -j"$(nproc)" "$@" 2>&1 | grep -E ' error|Error' ) && { echo "build failed"; exit 1; }
cp boot/boot.elf "evidence/${name}_boot.elf"
scripts/sim_run.sh "$name" 900 --server --pcap ${SIMRUN_ARGS:-}
