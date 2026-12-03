# Setup & Reproduction Guide

Everything needed to go from a fresh clone to a running PQC-DTLS 1.3 handshake between the
bare-metal RISC-V firmware (simulated) and the Linux host server. Written for **Fedora**
(where this was built and verified); Debian/Ubuntu package names are noted alongside where
they differ.

## What you'll end up with

- A LiteX simulated SoC (VexRiscv `standard`, rv32im) built with `litex_sim` (Verilator).
- Firmware (`boot/boot.bin`) linking wolfSSL/wolfCrypt. It is a DTLS 1.3 client that runs an
  **ML-KEM-512** key exchange with **mutual ML-DSA-44 (Dilithium2)** authentication: it checks the
  server's certificate and sends its own. Records use ChaCha20-Poly1305. After the first
  handshake, the client resumes with a DTLS 1.3 ticket. RX is interrupt-driven: an ethmac ISR
  drains the MAC while crypto runs.
- A Linux-side DTLS 1.3 server (`host/server_dtls`) built against a locally-compiled wolfSSL.
- A `tap0` bridge carrying UDP/DTLS between the two over real Linux networking.

## 1. System prerequisites

```
# Fedora
sudo dnf install python3 python3-pip python3-virtualenv \
    verilator libevent-devel json-c-devel \
    gcc-riscv64-linux-gnu binutils-riscv64-linux-gnu \
    autoconf automake libtool pkgconf-pkg-config \
    openssl tcpdump iproute2 git

# Debian / Ubuntu equivalent
sudo apt install python3 python3-pip python3-venv \
    verilator libevent-dev libjson-c-dev \
    gcc-riscv64-linux-gnu libc6-dev-riscv64-cross \
    autoconf automake libtool pkg-config \
    openssl tcpdump iproute2 git
```

**Toolchain note:** this project links wolfSSL against a **Linux-targeted** RISC-V cross-gcc
(`riscv64-linux-gnu-gcc`, freestanding mode: `-ffreestanding` etc. supplied by LiteX's
`common.mak`) — **not** the `riscv64-unknown-elf-gcc` toolchain that `litex_setup.py --gcc=riscv`
installs. Skip that flag (step 3 below) and install the distro package instead; a bare-metal
`unknown-elf` toolchain won't have the headers wolfSSL/wolfCrypt's build expects here.

Verified against: GCC 15.2.1 (riscv64-linux-gnu), Verilator 5.046, Python 3.13.

## 2. Clone the repository

```
git clone https://github.com/rirzoo/PQC-enabled-DTLS1.3-on-bare-metal-RISCV-IoT.git
cd PQC-enabled-DTLS1.3-on-bare-metal-RISCV-IoT
```

**Path warning:** LiteX bakes the **absolute path** of this directory into `build/sim`'s
generated Makefiles and into the Python venv's editable-install finders + `bin/*` shebangs,
the moment you run setup below. Clone somewhere **without spaces in the path**, and don't
move/rename the directory afterward — doing so breaks the venv (`ModuleNotFoundError: litex`)
and the firmware Makefile (`SOC_DIRECTORY` gone).

## 3. Python venv + LiteX ecosystem

```
python3 -m venv litex-env
source litex-env/bin/activate
chmod +x litex_setup.py
./litex_setup.py --init --install     # clones litex/liteeth/litedram/... and pip-installs them editable
pip3 install meson ninja
```

Do **not** pass `--gcc=riscv` (see the toolchain note above).

## 4. Generate the simulated SoC (with Ethernet)

`scripts/build_gateware.sh` uses the exact `litex_sim` flags for the production SoC: the stock
LiteX SoC with 2 MAC RX slots. It builds the Verilator model and the generated headers under
`build/sim/`. Migen fails on Python 3.14, so the script creates a Python 3.12 venv in
`build/py312` with `uv` (install `uv` first).

```
scripts/build_gateware.sh
```

It prints `gateware ok` when the model and headers are in place. `RX_SLOTS=8
scripts/build_gateware.sh` builds an 8-slot model, which is only a sensitivity check.

The script passes `--ram-init=boot/boot.bin`, so a firmware image has to exist first. On a fresh
clone there is none yet, and that bootstrap is not scripted.

Every `litex_sim` run must use the same flags. If the run that generates the headers and the
model that runs the firmware differ, the firmware gets a CSR map that doesn't match the
hardware.

Sanity check: `grep -c ethmac build/sim/software/include/generated/csr.h` should print a
number > 0.

## 5. Build the firmware

```
cd boot && make clean && make && cd ..
```

Produces `boot/boot.elf` and `boot/boot.bin`. This links the vendored `boot/wolfssl` +
`boot/wolfcrypt` sources (tracked in this repo — no separate clone needed for the firmware
side) with `-DWOLFSSL_USER_SETTINGS -mstrict-align` (see `boot/wolfssl/wolfcrypt/
user_settings.h`, `boot/Makefile`). The `-mstrict-align` flag is **required**: VexRiscv
`standard` has no hardware unaligned load/store, and an unaligned access hangs the CPU in an
infinite trap loop instead of faulting cleanly.

## 6. Build wolfSSL on the host

The host server links against a **separately built** wolfSSL clone (not vendored — this is a
full upstream checkout with its own `.git`, kept out of this repo).

```
git clone https://github.com/wolfSSL/wolfssl.git host/wolfssl
cd host/wolfssl
git checkout v5.8.4-stable   # or the current release; verified against 5.8.4
./autogen.sh
./configure --enable-tls13 --enable-dtls --enable-dtls13 --enable-dtls-frag-ch \
    --enable-mlkem --enable-dilithium --enable-certgen --enable-keygen \
    --enable-certext --enable-rpk \
    --enable-experimental --enable-curve25519 --enable-ed25519 \
    --enable-session-ticket \
    CPPFLAGS="-DWOLFSSL_DTLS13_NO_HRR_ON_RESUME -DWOLFSSL_ALWAYS_VERIFY_CB"
make -j"$(nproc)"
cd ../..
```

`--enable-dtls-frag-ch` is **required** for DTLS 1.3 + PQC — the ClientHello carrying the
ML-KEM key share is too large for one datagram and must fragment. `--enable-dtls13` alone is
rejected by `configure`; it needs `--enable-dtls --enable-tls13` alongside it.
`--enable-dilithium --enable-certgen --enable-keygen` are needed for the **ML-DSA-44** server
authentication: the host mints and serves an ML-DSA-signed cert, and `scripts/gen_certs.sh`
(step 7) links this build to generate it (the system OpenSSL cannot mint ML-DSA certs).
`--enable-session-ticket` lets the server issue resumption tickets. `WOLFSSL_DTLS13_NO_HRR_ON_RESUME`
lets it skip the cookie round trip when a client resumes with a valid ticket.
`--enable-certext` lets the certificate tool mark the intermediate CA as allowed to sign
certificates (keyUsage keyCertSign). wolfSSL requires this of every CA below the root.
`--enable-rpk` and `WOLFSSL_ALWAYS_VERIFY_CB` support the raw public key comparison
(`make RPK=1`). The server pins the client's key in its verify callback.

## 7. Generate the certificates (ML-DSA)

Auth is mutual, so there are two ML-DSA-44 identities. The repo tracks the public server cert
(`host/certs/server-cert.{pem,der}`) and the firmware's copy of it (`boot/certs.h`), but no
private keys. You have to regenerate both key pairs. The system OpenSSL 3.2 can't mint ML-DSA
certs, so a helper script compiles and runs `scripts/gen_mldsa_cert.c` against the host wolfSSL
you built in step 6:

```
scripts/gen_certs.sh
```

It writes:
- the server identity: `host/certs/server-key.pem` (private, gitignored),
  `host/certs/server-cert.{pem,der}`, and the firmware's trust anchor `boot/certs.h`;
- the client identity: `host/certs/client-{key,cert}.*` and `boot/client_certs.h`, which embeds
  the client's certificate and private key into the firmware. That header is gitignored.
  Embedding a private key in the firmware image is a demo posture, not secure key storage;
- ML-DSA-65 and ML-DSA-87 server and client identities in `host/certs/mldsa65/` and
  `host/certs/mldsa87/`, with the trust anchors `boot/certs_mldsa65.h`, `boot/certs_mldsa87.h` and
  the client headers `boot/client_certs_mldsa65.h`, `boot/client_certs_mldsa87.h`, which hold the
  client cert and private key and are gitignored. These are used at the higher security levels;
- for each level (44, 65, 87), a CA-signed chain in `host/certs/pki<level>/` (root CA,
  intermediate CA, server and client leaves). `boot/certs_pki<level>.h` holds the root, the
  device's only trust anchor. The gitignored `boot/client_certs_pki<level>.h` holds the client
  leaf, intermediate and private key. `make PKI=1` uses them;
- for each level, raw public keys in `host/certs/rpk<level>/`, with `boot/certs_rpk<level>.h` (the
  pinned server key) and the gitignored `boot/client_certs_rpk<level>.h`. `make RPK=1` uses them.

Then rebuild the firmware so it embeds the new certs:

```
cd boot && make clean && make && cd ..
```

(Skipping this step and reusing the tracked cert won't work — its private key isn't in the
repo, so the server can never prove possession of it during the handshake. `gen_certs.sh`
requires the host wolfSSL from step 6, built with `--enable-dilithium --enable-certgen
--enable-keygen`.)

## 8. Build the host DTLS server

```
cd host
gcc server_dtls.c -I wolfssl -L wolfssl/src/.libs -lwolfssl \
    -Wl,-rpath,"$PWD/wolfssl/src/.libs" -o server_dtls
cd ..
```

## 9. Run it

### Option A — full handshake + resumption, no sudo (recommended)

```
scripts/hs_run.sh <name> [make args]
```

It does a clean firmware build with the given `make` arguments, then runs `scripts/sim_run.sh`.
That script re-runs itself inside an unprivileged user and network namespace (`unshare -rn`),
creates `tap0` there, starts `host/server_dtls` and `tcpdump`, and runs the Verilator model. No
`sudo` needed, and the real network is never touched. Output goes to `evidence/<name>_sim.log`,
`evidence/<name>_server.log` and `evidence/<name>.pcap`.

The server settings default to the production simulation setup. Override them from the
environment:
- `DTLS_MUTUAL=1`: request and verify the client's ML-DSA certificate.
- `DTLS_PACE_US=5000`: 5 ms between server datagrams. The sim runs about 50× slower than a
  100 MHz part, but its PHY still delivers about a byte per cycle, so an unpaced server flight
  arrives faster than 2 RX slots can drain. 5 ms of wall time is about 0.1 ms of device time,
  one frame time at 100 Mbps.
- `DTLS_TIMEOUT_INIT=50`: the server's retransmit timer, scaled the same way (about 1 s of
  device time).
- `DTLS_NO_HRR_ON_RESUME=1`: no cookie round trip when resuming with a valid ticket.

On the sim UART, look for `handshake cycles:` and `resumed cycles:`, cipher
`TLS13-CHACHA20-POLY1305-SHA256`, group `ML_KEM_512` and `session reused: yes`. The server log
shows `resumed: yes` and `client auth: verified ML-DSA-44 client cert (mutual auth)` for both
sessions.

### Option B — rerun the current image

```
scripts/sim_run.sh <name> [timeout_s] --server --pcap
```

Runs the current `boot/boot.bin` without rebuilding. Read the script for the individual steps
(tap setup, server, tcpdump, model).

### Option C — headless bench (no sudo, no tap, no ethernet)

For iterating on crypto/DTLS code without networking:

```
bash scripts/run_bench.sh [timeout_seconds]
```

Runs a dummy-IO build of the firmware in `litex_sim` to exercise `wolfSSL_connect()` up to
(but not past) the point it needs real IO — useful for catching CPU traps or build issues fast.

## 10. Reproduce the benchmark numbers

```
scripts/footprint.sh          # prints a Markdown row: .text/.rodata/.data/.bss, boot.bin size, handshake latency
scripts/footprint.sh -a       # also appends a machine-readable row to evidence/footprint.csv
```

Reads `boot/boot.elf` via `riscv64-linux-gnu-size -A` and scrapes handshake latency from the
newest `evidence/phaseB_sim.log`. See `BENCHMARKS.md` for the current numbers and how to read
them.

```
scripts/hs_run.sh prod                                       # production config
python3 scripts/perf_check.py prod evidence/prod_sim.log     # against evidence/perf_budget.csv
tshark -r evidence/prod.pcap -q -z expert                    # dissector errors
scripts/hs_run.sh kat KAT=1                                  # wolfCrypt known-answer tests on the target
python3 scripts/perf_check.py kat evidence/kat_sim.log
```

`perf_check.py` fails when a budget is exceeded beyond its tolerance, on any dropped datagram, on
any failed KAT, or when the negotiated key exchange group is not ML-KEM. Given several logs, it checks the worst value. Firmware knobs (`make`
arguments): `MUTUAL_AUTH=0` for server-auth only, `RESUME=0` for no resumption, `CYCLE_BENCH=1`
for per-operation cycle counts, `PROFILE=1` for PC sampling (read with `scripts/prof_report.py`).
`KEM=768|1024` and `DSA=65|87` select higher NIST levels. Given `DSA=65` or `DSA=87`, `hs_run.sh`
points the server at the matching identity (`DTLS_CERT_DIR=certs/mldsa65` or `certs/mldsa87`).
With ML-KEM-768 or ML-KEM-1024 the ClientHello can need two datagrams; the server accepts that
once the cookie checks out. Results are in `BENCHMARKS.md` § Security-level matrix.
`PKI=1` selects the CA-signed chain, and `RPK=1` selects the raw public keys. `hs_run.sh` points
the server at the matching directory (`certs/pki<level>` or `certs/rpk<level>`). At ML-DSA-87, a
chain needs `XDEFS=-DDTLS_RX_SLOTS=24`, because the server's flight no longer fits the default
16-slot receive ring. Results are in `BENCHMARKS.md` § Certificate chain cost.

The earlier ML-DSA-44 transport benchmark (interrupt vs polled RX, RX-slot counts) predates the
current setup. You can still rerun it with `bash scripts/run_mldsa_bench.sh` (needs sudo and a
terminal). See `BENCHMARKS.md` § ML-DSA-44.

## Troubleshooting

- **`ModuleNotFoundError: litex`** — the venv's baked-in absolute path no longer matches; you
  moved/renamed the project directory after setup. Re-run `./litex_setup.py --init --install`
  from the new location, or move it back.
- **Firmware hangs with no UART output past a certain point** — almost always the unaligned
  access trap (see step 5); confirm `WOLFSSL_USE_ALIGN` and `-mstrict-align` are both present
  and rebuild with `make clean`.
- **`ethmac` count is 0 in generated headers, or CSRs look wrong** — the `build/sim` header
  generation run and the firmware-loading run used different flags. Regenerate (step 4) and
  rebuild firmware with the exact same `$FLAGS`.
- **CFLAGS/`user_settings.h` changes don't seem to take effect** — `boot/Makefile`'s `.o`
  files don't rebuild on a flag-only change; `make clean` first.
- **Handshake stalls with the server retransmitting a flight indefinitely**: the stock MAC has
  2 RX slots, and the simulated PHY delivers a server flight faster, relative to the core, than
  real Ethernet would. Run the server with pacing (`DTLS_PACE_US=5000`, the `sim_run.sh` default).
  With the stock 1 s server retransmit timer (`DTLS_TIMEOUT_INIT=1`), the handshake still
  completes, but the server resends its flight several times while the slow sim computes, so the
  cycle counts include those retransmits. Keep `DTLS_TIMEOUT_INIT=50` for measurements.
- **`litex_sim` fails with Migen `ClockDomain` errors or `ModuleNotFoundError`**: the system
  Python is 3.14. Build the gateware with `scripts/build_gateware.sh`, which uses a Python 3.12
  venv.
