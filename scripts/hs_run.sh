#!/usr/bin/env bash
# hs_run.sh <name> [make args...] : clean-build the firmware with the given make
# args, run one full handshake against the host server (sim_run.sh, no sudo),
# keep the ELF next to the evidence for symbolization.
set -u; cd "$(dirname "$0")/.." || exit 1
name=$1; shift
# make DSA=65|87 -> matching server identity (and client trust anchor) for the server.
# make PKI=1 -> the CA-signed chain for that level (certs/pkiNN); RPK=1 -> raw keys (certs/rpkNN).
dsa=44; pki=0
for a in "$@"; do case "$a" in DSA=*) dsa=${a#DSA=};; PKI=1) pki=1;; RPK=1) pki=rpk;; esac; done
if [ $pki = 1 ]; then export DTLS_CERT_DIR=certs/pki$dsa
elif [ $pki = rpk ]; then export DTLS_CERT_DIR=certs/rpk$dsa
elif [ $dsa != 44 ]; then export DTLS_CERT_DIR=certs/mldsa$dsa; fi
( cd boot && make clean >/dev/null && make -j"$(nproc)" "$@" 2>&1 | grep -E ' error|Error' ) && { echo "build failed"; exit 1; }
cp boot/boot.elf "evidence/${name}_boot.elf"
scripts/sim_run.sh "$name" "${SIM_TMO:-900}" --server --pcap ${SIMRUN_ARGS:-}
