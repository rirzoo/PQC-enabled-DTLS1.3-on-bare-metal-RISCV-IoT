#!/usr/bin/env bash
# Run the current boot/boot.bin in the prebuilt Verilator model WITHOUT sudo:
# re-execs itself inside an unprivileged user+network namespace (unshare -rn), where
# it may create tap0, run tcpdump, and run obj_dir/Vsim. The host server runs inside
# the same namespace, so nothing touches the real network.
#
# Usage: scripts/sim_run.sh <name> [timeout_s] [--server] [--mutual] [--pcap]
#   writes evidence/<name>_sim.log (+ _server.log, .pcap)
# Stops as soon as the firmware prints a terminal marker.
set -u
cd "$(dirname "$0")/.." || exit 1
ROOT="$PWD"
if [ "$(id -u)" != 0 ]; then exec unshare -rn "$0" "$@"; fi

NAME="$1"; TMO="${2:-600}"; shift; [ $# -gt 0 ] && shift
# Server env defaults (override from the caller's environment):
#   DTLS_MUTUAL=1          require + verify the client's ML-DSA cert (production; 0 = server-auth)
#   DTLS_PACE_US=5000      gap between server datagrams. The sim PHY delivers ~1 byte/cycle,
#                          ~8x a 100 Mbps link relative to a 100 MHz core, and the stock SoC
#                          has 2 MAC RX slots; 5 ms wall ~= 0.1 ms device time at the sim's
#                          ~50x slowdown ~= one 1.4 KB frame time at 100 Mbps.
#   DTLS_TIMEOUT_INIT=50   server RTO scaled the same way (~1 s device time); 1 = stock.
#   DTLS_NO_HRR_ON_RESUME=1  no cookie round trip for a valid resumption PSK.
SERVER=0; MUTUAL=${DTLS_MUTUAL:-1}; PCAP=0
for a in "$@"; do case "$a" in --server) SERVER=1;; --mutual) MUTUAL=1;; --pcap) PCAP=1;; esac; done
EV="$ROOT/evidence"; GW="${GW:-$ROOT/build/sim/gateware}"   # GW=... selects another model (e.g. build/sim_rx2_backup/gateware)
SIMLOG="$EV/${NAME}_sim.log"

ip tuntap add mode tap tap0 && ip addr add 192.168.1.100/24 dev tap0 && ip link set tap0 up || exit 1
ip link set lo up

# Fresh firmware into the model (litex_sim only rewrites the .init when it builds).
# PYTHONPATH: the venv is 3.13 but the system python is now 3.14 -> import the
# pure-python litex/migen trees directly until litex-env is rebuilt.
PYTHONPATH="$ROOT/litex:$ROOT/migen" "$ROOT/litex-env/bin/python3" "$ROOT/scripts/gen_raminit.py" "$ROOT/boot/boot.bin" "$GW/sim_main_ram.init" >/dev/null || exit 1
[ "$GW/obj_dir/Vsim" -nt "$GW/sim.v" ] || { echo "stale obj_dir/Vsim"; exit 1; }

PIDS=()
if [ $PCAP = 1 ]; then
  tcpdump -Z root -i tap0 -n -w "$EV/${NAME}.pcap" 'udp or arp' > /dev/null 2>&1 & PIDS+=($!)
fi
if [ $SERVER = 1 ]; then
  ( cd "$ROOT/host" && DTLS_MUTUAL=$MUTUAL DTLS_PACE_US=${DTLS_PACE_US:-5000} DTLS_TIMEOUT_INIT=${DTLS_TIMEOUT_INIT:-50} DTLS_NO_HRR_ON_RESUME=${DTLS_NO_HRR_ON_RESUME:-1} stdbuf -oL ./server_dtls ) > "$EV/${NAME}_server.log" 2>&1 & PIDS+=($!)
fi
sleep 0.5

( cd "$GW" && exec timeout "$TMO" obj_dir/Vsim < /dev/null ) > "$SIMLOG" 2>&1 & VS=$!
T0=$(date +%s)
while kill -0 $VS 2>/dev/null; do
  if grep -qE '\[prof\] end|=== session done|\[bench\] end|^FAIL' "$SIMLOG"; then
    grep -q '\[prof\] period' "$SIMLOG" && ! grep -q '\[prof\] end' "$SIMLOG" || break
  fi
  sleep 1
done
sleep 1; kill $VS 2>/dev/null; wait $VS 2>/dev/null
for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null; done; wait 2>/dev/null
echo "== $NAME: $(( $(date +%s) - T0 )) s wall, log $SIMLOG"
tr -d '\r' < "$SIMLOG" | grep -E '^\[bench\]|handshake (cycles|time)|\[cyc\]|^FAIL|COMPLETE' | tail -40
