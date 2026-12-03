# PQC-DTLS 1.3 on Bare-Metal RISC-V

Post-quantum-secured **DTLS 1.3** between a Linux server and a bare-metal **RISC-V** IoT
device, simulated with **LiteX + Verilator**. The goal is a constrained embedded target
(VexRiscv, simulated RAM/flash-scale footprint) speaking DTLS 1.3 with post-quantum key
exchange **and** post-quantum authentication, so the crypto and transport work is
representative of a real IoT deployment rather than a desktop-class TLS stack.

## Architecture

- **Firmware target:** VexRiscv `standard` (rv32im, no hardware unaligned access) running
  under `litex_sim`, with a LiteX-generated SoC (liteeth for the network device).
- **Firmware stack:** `boot/` — a bare-metal C client linking vendored wolfSSL/wolfCrypt
  directly against the liteeth UDP driver (no OS, no sockets layer).
- **Host stack:** `host/` — a Linux DTLS 1.3 server built against a locally-compiled wolfSSL,
  reachable from the simulated SoC over a `tap0` bridge (real Linux networking, not a mocked
  transport).
- **Transport:** UDP/DTLS over `tap0`, so packet captures (`evidence/*.pcap`) reflect what
  would actually appear on the wire.

## Current capabilities

- End-to-end **DTLS 1.3 handshake** completes between the simulated firmware and the host
  server over the real UDP transport.
- **Fully post-quantum handshake:** **ML-KEM-512** key exchange **+ ML-DSA-44 (Dilithium2)**
  server-certificate authentication (the client verifies a PQ-signed cert; verify-only, so no
  signing on the constrained target).
- **Interrupt-driven RX transport:** an ethmac ISR drains the network device during crypto, so
  the ISR copies aligned words out of the (uncached) MAC slots. Runs on the stock SoC (2 RX
  slots); in simulation the server spaces datagrams to a realistic wire rate (BENCHMARKS.md).
- **ChaCha20-Poly1305 / SHA-256** record protection, HKDF key schedule. Chosen over AES-128-GCM
  by measurement: about 46× cheaper per byte on this core, which cut the full handshake from
  63.3 M to 21.7 M CPU cycles (≈ 217 ms at 100 MHz).
- **TLS 1.3 / SHA-256 only:** no TLS 1.2, MD5, SHA-1, SHA-384/512, RSA or Curve25519, so wolfSSL
  keeps one transcript hash instead of five.
- **Mutual authentication + resumption:** both sides present ML-DSA-44 certs; DTLS 1.3 tickets
  resume with ML-KEM-512 (psk_dhe_ke). Full handshake **19.6 M cycles** typical (196 ms at
  100 MHz), resumed **3.84 M** (38 ms). The reference design reports 21.0 M / 7.0 M server-auth
  only. wolfCrypt's known-answer tests (NIST ML-KEM/ML-DSA vectors) pass on the target.
- **Higher security levels:** the same pipeline runs at ML-KEM-768 + ML-DSA-65 (NIST level 3) and
  ML-KEM-1024 + ML-DSA-87 (level 5): **38.5 M / 6.80 M** and **56.4 M / 8.75 M** cycles, full /
  resumed, with mutual auth. Server-auth at level 5, the reference design's main suite, takes
  32.0 M / 8.76 M against its 40.0 M / 8.15 M.
- Firmware footprint and handshake-latency numbers are tracked per capability set — see
  **[BENCHMARKS.md](BENCHMARKS.md)**.

Authentication is **mutual**, as the problem statement requires. ML-DSA signing uses rejection
sampling, so the client's CertificateVerify varies (≈ 5 M cycles typical, 19.5 M seen once);
`MUTUAL_AUTH=0` builds a server-auth-only client (12.9 M full handshake) for comparison.

## Where it's headed

Next: ML-DSA signing cost and variance, Keccak, low-power idle (`wfi`), and eventually
hardware acceleration. The list is ranked by measured cycle share. See
**[ROADMAP.md](ROADMAP.md)** for the full picture.

## Getting started

Setting up LiteX/Verilator, building the firmware and host server, and running the simulated
handshake is a multi-step process with a few non-obvious gotchas (toolchain choice, flag
consistency between SoC generation and firmware load, an unaligned-access trap on this CPU
variant). See **[SETUP.md](SETUP.md)** for the full step-by-step guide.
