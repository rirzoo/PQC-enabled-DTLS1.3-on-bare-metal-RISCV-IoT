# PQC-DTLS 1.3 on Bare-Metal RISC-V

**A fully post-quantum, mutually authenticated DTLS 1.3 handshake in 193 ms on a 100 MHz
RISC-V microcontroller core. Session resumption in 40 ms.**

ML-KEM key exchange, ML-DSA certificates on both sides, ChaCha20-Poly1305 records, on a
VexRiscv rv32im core with no OS, no FPU and a 2-slot Ethernet MAC.
All times below are device time at a **100 MHz** CPU clock (cycles ÷ 100,000,000), measured
cycle by cycle in a LiteX + Verilator simulation of the real SoC.

## The numbers

ML-KEM-512 + ML-DSA-44 (NIST level 1), the production build:

| Handshake | Time @ 100 MHz | CPU cycles | Reference design ¹ |
|---|---:|---:|---:|
| **Full, mutual auth** (client and server both prove identity), median of 30 | **193 ms** | **19.29 M** | not measured (server-auth only) |
| Full, server-auth only | **129 ms** | 12,913,882 | 210 ms (21,008,301) |
| **Resumed** (ticket + fresh ML-KEM exchange), median of 30 | **40 ms** | **3.95 M** | 70 ms (6,989,774) |

- **1.6× faster** than the reference on its own setup (server-auth full handshake), and
  **1.8× faster** on resumption.
- **Mutual auth still beats it:** the client also signs with ML-DSA and still finishes in fewer
  cycles than the reference's server-auth-only handshake (19.3 M vs 21.0 M).
- **4.9× faster than where this project started:** 633 ms (63.3 M cycles) with AES-128-GCM,
  down to 129 ms on the same server-auth setup.
- **Firmware:** 407 KB of `.text` for the full client: DTLS 1.3, ML-KEM, ML-DSA sign and
  verify, ChaCha20-Poly1305, SHA-256/SHA-3.

¹ purge12, *A Post-Quantum DTLS1.3 Handshake on bare-metal RISC-V*, Table 1: 100 MHz LiteX
simulation, ChaCha20-Poly1305, server-auth only.

### Every NIST security level

Mutual auth unless noted:

| ML-KEM + ML-DSA | Full handshake | Resumed |
|---|---:|---:|
| 512 + 44 (level 1, production) | 193 ms · 19.3 M cycles | 40 ms · 3.95 M cycles |
| 768 + 65 (level 3) | 385 ms · 38.5 M cycles | 68 ms · 6.80 M cycles |
| 1024 + 87 (level 5) | 564 ms · 56.4 M cycles | 88 ms · 8.75 M cycles |
| 1024 + 87, server-auth (reference's main suite) | **320 ms** · 32.0 M cycles | 88 ms · 8.76 M cycles |

At level 5 on the reference's own setup, this build is 20 % faster in full (reference: 400 ms,
40.0 M) and 7 % slower resumed (81 ms, 8.15 M). The level-1 figures are medians of 30
handshakes. ML-DSA signing uses rejection sampling, so the client's signature sometimes takes
several tries: 95 % of full handshakes finish within 249 ms, and the slowest of the 30 took 341
ms (34.1 M cycles). Decoding the signing key once at boot, instead of on every handshake, takes
about 31 ms off each full handshake (ROADMAP N11). Levels 3 and 5 are single runs from before
that change.

### Certificates, CA chains and raw keys

Production pins each side's self-signed ML-DSA certificate. The table compares the alternatives at
level 1 with mutual auth and a full handshake, at the expected 4.25 signing attempts. The
pinned-certificate row therefore sits above the 193 ms median:

| How each side proves its key | Full handshake | vs pinned certificate | Bytes per session (down / up) |
|---|---:|---:|---:|
| CA-issued chain (root → intermediate → leaf), only the root trusted | 282 ms · 28.2 M cycles | +68 ms | 13.7 / 14.1 KB |
| Pinned self-signed certificate (production) | 214 ms · 21.4 M cycles | — | 9.6 / 10.0 KB |
| **Pinned raw public key** (RFC 7250) | **151 ms** · 15.1 M cycles | **−63 ms** | 6.8 / 7.3 KB |

A real CA chain adds one more ML-DSA verify and about 4 KB in each direction. Raw public keys
replace the certificate. They give the same trust as a pinned certificate, with one verify fewer
and about 2.6 KB less per side. Resumption sends no certificates, so it stays at about 40 ms in all
three modes. Neither certificate mode checks validity dates (the device has no clock) or
revocation. Levels 3 and 5 scale the same way (ROADMAP N3).

### How the numbers are checked

- **Cycle-accurate:** the firmware's cycle counter is cross-checked against the simulator's own
  clock on every handshake and must agree within 0.1 % (`scripts/perf_check.py`).
- **Real packets:** the host side is a real Linux wolfSSL server reached over a `tap0` bridge.
  Every run leaves a pcap; the recorded runs decode as clean DTLS 1.3 in tshark (`evidence/`).
- **Real crypto:** the 11 wolfCrypt known-answer tests, including the NIST ML-KEM and ML-DSA
  vectors at all three levels, pass on the target.
- **No shortcuts on the wire:** zero dropped datagrams on the stock 2-slot MAC, and the check
  fails any run that negotiates a key exchange other than ML-KEM.

Full tables, per-run evidence and the cost breakdown are in **[BENCHMARKS.md](BENCHMARKS.md)**.

## What it does

- **Post-quantum key exchange and authentication:** ML-KEM (Kyber) for the key exchange,
  ML-DSA (Dilithium) certificates for both server and client, as the problem statement's
  "full mutual authentication" requires. `MUTUAL_AUTH=0` builds a server-auth-only client.
- **DTLS 1.3 session resumption:** tickets resume with a fresh ML-KEM exchange (psk_dhe_ke),
  so a resumed session still gets post-quantum forward secrecy.
- **Lean cipher suite:** TLS 1.3 with ChaCha20-Poly1305 and SHA-256 only. ChaCha20-Poly1305 was
  chosen by measurement: about 46× cheaper per byte than AES-128-GCM on this core. Dropping
  TLS 1.2, MD5, SHA-1, SHA-384/512, RSA and Curve25519 leaves wolfSSL one transcript hash
  instead of five.
- **Interrupt-driven networking:** an Ethernet interrupt drains the MAC while the CPU is busy
  with crypto, so the stock SoC with only 2 receive slots drops nothing.
- **Security level is a build flag:** `make KEM=512|768|1024 DSA=44|65|87`.
- **CA chains or raw keys:** `make PKI=1` authenticates both sides with a CA-issued chain (root →
  intermediate → leaf). `make RPK=1` does it with RFC 7250 raw public keys pinned on both ends.

## Architecture

- **Device:** VexRiscv `standard` (rv32im, no hardware unaligned access) in a LiteX SoC with
  liteeth, simulated by `litex_sim` (Verilator).
- **Firmware (`boot/`):** a bare-metal C client linking vendored wolfSSL/wolfCrypt directly to
  the liteeth UDP driver. No OS, no sockets layer.
- **Host (`host/`):** a Linux DTLS 1.3 server built against a locally compiled wolfSSL.
- **Transport:** UDP over `tap0`, so the captures in `evidence/*.pcap` show what would be on the
  wire.

## Where it's headed

Next up: faster Keccak, low-power idle (`wfi`), and later, hardware acceleration of the crypto
itself. The list is ranked by measured cycle share. See **[ROADMAP.md](ROADMAP.md)**.

## Getting started

Setting up LiteX/Verilator, building the firmware and host server, and running the simulated
handshake takes several steps with a few non-obvious gotchas (toolchain choice, flag consistency
between SoC generation and firmware load, an unaligned-access trap on this CPU variant). See
**[SETUP.md](SETUP.md)** for the step-by-step guide.
