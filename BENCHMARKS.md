# PQC-DTLS 1.3 on Bare-Metal RISC-V — Benchmarks

Firmware footprint and handshake-latency results for the **client firmware**
(`boot/boot.elf` → `boot/boot.bin`), tracked against **what the built client can actually do**
— the capability set it supports at that point, not the raw list of build flags.

Each PQC capability (**ML-KEM** key exchange ✅, **ML-DSA** authentication ✅, **record cipher**
✅, **session resumption**, next) gets its own section and table below, since each is measured differently;
they consolidate into one cross-feature table once all three land. `evidence/*.csv` keeps every
raw row.

**Selection policy (feature-building phase):** among passing configurations, pick the **lowest
handshake latency**, ties broken by **memory** (firmware image, then SoC RX SRAM). This may shift
toward memory once we enter pure optimization; the logged cells let us re-pick then without
re-running.

---

## § Baseline — ML-KEM-512 key exchange + ECC P-256 auth (Phase B / B6)

**Reproduce:** `scripts/footprint.sh` (see SETUP.md § 10 for how to run it and append CSV rows).
When reading the table, ignore the Berkeley (`size` without `-A`) `bss` total: it folds in
`._user_heap` (a fixed **16 MiB** static pool, not capability-scaled) and so overstates RAM by
~16 MB.

**Handshake latency** is **sim-time milliseconds** (firmware `dtls_uptime_millis()`, a 1 MHz tick),
deterministic regardless of host/Verilator speed. It is *transport-inclusive* (round-trips,
retransmits, and any server flight pacing), so it is only comparable across runs with the **same
pacing and loss conditions**.

| Date | Client can do | .text | .rodata | .data | .bss | Loadable `boot.bin` | Handshake |
|------|---------------|------:|--------:|------:|-----:|--------------------:|----------:|
| 2026-08-30 | UDP only (no wolfSSL linked) — Phase A | 9,800 | — | 16 | 512,360 | 9,816 B | n/a |
| 2026-08-30 | **DTLS 1.3 client · ML-KEM-512 KEM · ECC P-256 server-auth verify · AES-128-GCM/SHA-256** — Phase B (B6) | 505,196 | 82,624 | 552 | 12,848 | 588,392 B (575 KiB) | 47,456 ms |

The **47,456 ms** figure is the transport-inclusive baseline — end to end from `wolfSSL_connect()`
to `HANDSHAKE COMPLETE`, **inclusive of the 25 ms server inter-datagram pacing**
(`DTLS_PACE_US` default). It is **not** a pure-compute number. The ML-DSA work below removes that
pacing entirely (interrupt-driven RX), so the two sections' latencies are **not** directly
comparable — the point of the ML-DSA matrix is to measure the pacing→interrupt improvement.

---

## § ML-DSA-44 authentication (Dilithium2) — *server-auth, this pass*

Replaces the classical ECC P-256 server cert with a self-signed **ML-DSA-44 (Dilithium2)** cert
that the firmware client verifies (`WOLFSSL_DILITHIUM_VERIFY_ONLY` — the client never signs), so
the handshake is now **post-quantum-authenticated** (ML-KEM-512 KEM + ML-DSA-44 auth). Client
firmware config: `boot/wolfssl/wolfcrypt/user_settings.h`; the cert is minted by
`scripts/gen_certs.sh` (SETUP.md § 7). Cert size jumps from ~0.4 KB (ECC) to **3,996 B DER**.

**The transport lever.** ML-DSA's larger Certificate/CertificateVerify flight makes the liteeth
**RX-burst** problem worse (the SoC has only 2 HW RX slots; while the CPU is busy in ML-KEM/ML-DSA
crypto nothing drains the MAC, so the burst tail overruns the slots and is dropped in hardware).
Two fixes are benchmarked head-to-head, holding ML-DSA-44 constant:
- **poll + server pacing** — today's workaround: 25 ms `DTLS_PACE_US` between server datagrams.
  Reliable, but the pacing is baked into (and inflates) the latency.
- **interrupt-driven RX** (`-DDTLS_RX_IRQ`) — the ethmac RX ISR drains the MAC into the software
  ring *even while the CPU is mid-crypto*, so no pacing is needed (`DTLS_PACE_US=0`).

crossed with the SoC RX-slot depth (`nrxslots` = 2 vs 4; each slot is 2,048 B of SoC SRAM), giving
a 2×2 matrix. `.text`/`boot.bin` are firmware ROM; `RX SRAM` is the SoC-side cost that `nrxslots`
actually buys (`nrxslots × 2,048 B`) — reported separately because the firmware ROM barely moves
with slot count.

**Reproduce:** `scripts/run_mldsa_bench.sh` (see SETUP.md § 10). It drives all four cells and
writes `evidence/mldsa_bench.csv`; the firmware bakes `ETHMAC_RX_SLOTS` into udp.c's TX-buffer
offset, so the harness rebuilds the firmware for each `nrxslots`.

| Cell | RX method | nrxslots | pacing (µs) | Handshake (ms) | .text | Loadable `boot.bin` | RX SRAM | Pass | ★ |
|------|-----------|---------:|------------:|---------------:|------:|--------------------:|--------:|:----:|:-:|
| A1 | poll (server pacing) | 2 | 25,000 | 77,538 | 519,000 | 608,304 B | 4,096 B | ✅ | |
| A2 | poll (server pacing) | 4 | 25,000 | 88,210 | 519,000 | 608,304 B | 8,192 B | ✅ | |
| B1 | interrupt (`-DDTLS_RX_IRQ`) | 2 | 0 | 69,938 | 519,136 | 608,496 B | 4,096 B | ✅ | ★ |
| B2 | interrupt (`-DDTLS_RX_IRQ`) | 4 | 0 | 69,909 | 519,136 | 608,496 B | 8,192 B | ✅ | |

_`.text`/`boot.bin` are the compile-time footprints (poll vs interrupt differ by the ISR; slot
count does not change ROM). Measured 2026-09-05 from `evidence/mldsa_bench.csv` (all four cells
PASS: full DTLS 1.3 handshake, ML-KEM-512 + ML-DSA-44 verified, app-data round-trip)._

**Readout — all four cells complete an ML-DSA-44 handshake; the two RX levers behave very
differently:**

- **Interrupt RX is insensitive to slot count.** B1 (2 slots) and B2 (4 slots) are latency-
  equivalent — **69,938 ms vs 69,909 ms** (Δ = 29 ms, 0.04%) — with *identical* packet traces (52
  server→client, 8 client→server, 3 retransmitted 847-B flights each). The ethmac ISR drains the
  MAC as datagrams arrive regardless of how many HW slots exist, so 2 slots are as good as 4. The
  extra 4 KB of RX SRAM buys nothing.
- **Polling is slot-sensitive, and *more* slots is *worse*.** A2 (4 slots, 88,210 ms) is **10.7 s
  slower** than A1 (2 slots, 77,538 ms) and does more transport work (94/28 vs 89/25 packets).
  Without an ISR, deeper slots let the client buffer and chew through more (partly redundant)
  server datagrams per poll, adding rounds.
- **Interrupt RX beats poll+pacing at every slot count** — B1/B2 (~69.9 s, 52/8 packets) vs A1
  (77.5 s, 89/25) and A2 (88.2 s, 94/28). Removing the 25 ms server pacing and draining in the ISR
  saves **8–18 s** and roughly halves the packet count.

> **Correction to an earlier interim reading.** Runs on the *pre-fix* harness showed B2 (irq, 4
> slots) as much slower than B1 (90–122 s vs ~70 s), which suggested "fewer slots is faster with
> interrupt RX." That gap was a **harness artifact** (the first cell of each `nrxslots` ran a stale
> Verilator model built for the previous slot count), not a transport effect. On the
> corrected harness B1 and B2 are packet-for-packet identical. The real finding is the opposite of
> the interim one: **with interrupt RX, slot count does not affect latency at all.**

**Selected: B1 — interrupt-driven RX, `nrxslots = 2`, no server pacing (`DTLS_PACE_US = 0`).**
Under the phase-scoped policy (lowest latency, ties broken by memory): the two interrupt cells are
latency-equivalent (the 29 ms by which B2 is nominally lower is sim-time noise — the packet traces
are identical), so latency does not separate them and the **memory tiebreak** decides. B1 uses
**half the RX SRAM of B2 (4 KB vs 8 KB)** for the same handshake, and beats both poll cells
outright. So B1 is fastest-tier *and* cheapest — the interrupt ISR, not slot depth, is what
matters, which is why the pacing-free 2-slot config wins.

**Footprint vs. the ECC baseline (already measured):** adding ML-DSA-44 verify grows `.text`
505,196 → **519,000** (+13,804 B, ~13.5 KiB) and `boot.bin` 588,392 → **608,304** (+19,912 B,
~19.4 KiB). Smaller than a full ML-DSA add would cost because `WOLFSSL_DILITHIUM_VERIFY_ONLY`
drops the keygen/sign paths (the client only verifies).

---

## § Record cipher: AES-128-GCM vs ChaCha20-Poly1305 (2026-12-02)

From here on, latency is reported in **CPU cycles**, not sim-time ms. Cycles come from timer0,
which ticks at sys_clk, and are cross-checked against the simulator's own clock (the two agree
to ≈ 700 cycles). ms are quoted at 100 MHz. **compute** = handshake − transport idle. Idle is
excluded because the server's retransmit timers run on wall-clock time, so idle measured in
cycles depends on Verilator speed.

**Reproduce:** `scripts/hs_run.sh <name> [make args]` runs one full handshake with no sudo.
`CYCLE_BENCH=1` gives per-op cycles. `scripts/perf_check.py prod <logs>` checks the results
against `evidence/perf_budget.csv`.

| Record cipher | Per byte | Handshake (total) | Compute | @100 MHz | `.text` | `boot.bin` | ★ |
|---|---:|---:|---:|---:|---:|---:|:-:|
| AES-128-GCM (previous production) | 3,918 cycles | 63,315,169 | 58,158,345 | 633 ms | 519,136 | 608,496 B | |
| **ChaCha20-Poly1305** | **84 cycles** | **21,696,602** | **18,461,126** | **217 ms** | 524,900 | 614,568 B | ★ |
| ChaCha20-Poly1305 + I2 (TLS 1.3 / SHA-256 only) | 84 cycles | 25,847,336 ¹ | 13,696,798 | 137 ms compute | 356,492 | 360,624 B | |
| **+ I3** (8 MAC RX slots, word-copy RX, scaled server RTO) | 84 cycles | **13,038,934** | **13,038,934** | **130 ms** | 356,556 | 360,688 B | ★ |
| *Reference: purge12 blog Table 1 (ML-KEM-512, ML-DSA-44)* | | *21,008,301* | | *210 ms* | | | |

¹ Total includes 12.2 M cycles of waiting: the client loses about half of the server's datagrams in
the 2 hardware RX slots (it did before I2 too), and these runs lost the flight's last fragment, so
they waited out 1–4 s server retransmit timers. Fixed by I3: 0 drops, 0 retransmits, total = compute.

**Production since 2026-12-02: stock 2-slot SoC + mutual authentication + resumption.** The
problem statement provides the SoC and requires full mutual authentication, so production
runs on the stock LiteX SoC (2 MAC RX slots) with the client presenting an ML-DSA-44 cert.

| Configuration (ML-KEM-512, ML-DSA-44, ChaCha20-Poly1305) | Full handshake | Resumed | `.text` |
|---|---:|---:|---:|
| **Mutual auth, 2 RX slots (production, boot-time sign key, N11)** | **19.29 M** median of 30 (193 ms); p95 24.89 M, max 34.10 M ² | **3.95 M** median (40 ms) | 404,970 ³ |
| Mutual auth, 2 RX slots, before N11 | 19,579,990 typical (196 ms); 34,398,011 worst of 3 | 3,842,483 (38 ms) | 390,984 |
| Server-auth, 2 RX slots | 12,913,882 (129 ms) | 3,880,163 (39 ms) | 374,952 |
| Server-auth, 8 RX slots (sensitivity: +12 KB MAC SRAM) | 12,836,412 (128 ms) | 3,881,981 (39 ms) | 374,952 |
| *Blog Table 1 (512, 44), server-auth only* | *21,008,301* | *6,989,774* | |

² ML-DSA signing uses rejection sampling: in that run the client's CertificateVerify signature
took 19.5 M cycles (≈ 14 attempts) instead of ≈ 5 M. See § ML-DSA sign tail (N11).
³ `.text` estimated as 390,984 + 14,028 (the N11 `size` delta).

Simulation transport: on 2 slots the server spaces its datagrams 5 ms apart
(`DTLS_PACE_US=5000`, default in `scripts/sim_run.sh`). At the sim's ≈ 50× slowdown that is
≈ 0.1 ms of device time, about one 1.4 KB frame time on a 100 Mbps link; the sim PHY otherwise
delivers ≈ 1 byte/cycle. Without it, 2 slots time out under a realistic server RTO. With 8 slots
and no pacing the numbers are the same within 0.6 %.

Resumption variants (server-auth, rx8): psk_dhe_ke with the stock HRR cookie 4,525,832;
psk_dhe_ke without the cookie 3,883,955 (production); psk_ke 2,633,121 (no forward secrecy).

**N10 (2026-12-02), stock 1 s server RTO:** before the fix the client looped resending Finished
and never finished (`evidence/n10_rto1_*`, server-auth, 8 slots). With the `dtls13.c` ACK fix,
mutual auth on 2 slots with `DTLS_TIMEOUT_INIT=1` completes: full **39,899,837** (399 ms; 152
datagrams seen, 83 ring drops, all server retransmits while the client computes), resumed
4,157,229 (42 ms) (`evidence/n10_fix_rto1_*`). Production after the fix (`evidence/prod_n10_*`):
full 22,057,451 (221 ms, within the ML-DSA sign spread), resumed 3,835,153 (38 ms), 0 drops.

**I3 (2026-12-02):** the MAC's RX slots are uncached and the UDP payload is 2 bytes off word
alignment, so the RX interrupt copied byte by byte (≈ 11.8 k cycles per 1.4 KB frame) and the
2 hardware slots overflowed. Now it copies aligned words, the gateware has 8 RX slots
(`scripts/build_gateware.sh`), and the simulation server's retransmit timer is scaled to the sim
speed (`DTLS_TIMEOUT_INIT=50`, ≈ 1 s of device time). Server sends 12 datagrams, none repeated.

**I2 (2026-12-02):** `NO_OLD_TLS`, `WOLFSSL_NO_TLS12`, `NO_MD5`, `NO_SHA`, `NO_RSA`, no SHA-512,
Ed25519 or X25519. wolfSSL no longer keeps MD5/SHA-1/SHA-384/SHA-512 transcript hashes next to
SHA-256: −4.76 M compute, −168 KB `.text`. All 11 on-target KATs pass (`KAT=1`).

**Why AES was slow:** on `__riscv`, wolfSSL automatically defines `WOLFSSL_AES_TOUCH_LINES`, a
cache-timing countermeasure that makes every T-table lookup scan the whole table. The PC profile
puts 63 % of handshake cycles there. On top of that, GHASH fell back to the bit-serial 64-bit
routine. Slow record decryption also outlasted the server's RTO, so retransmitted duplicates were
decrypted at ≈ 6 M cycles each. ChaCha20 is constant-time ARX with no tables, so it is faster
*and* removes the side-channel trade-off. Alternatives measured and rejected: AES without cache
resistance + `GCM_TABLE_4BIT` (365 cycles/byte, gives up the countermeasure); bitsliced AES
(37,900 cycles/byte).

**Selected: ChaCha20-Poly1305** (`HAVE_CHACHA`/`HAVE_POLY1305` in `user_settings.h`; the client
offers only `TLS13-CHACHA20-POLY1305-SHA256`). It costs +5.8 KB `.text`; AES-GCM is still compiled
in and is a footprint-trim candidate.

**Mutual auth (not selected):** `MUTUAL_AUTH=1` + server `DTLS_MUTUAL=1` completes and adds
**+14.4 M cycles** of compute (ML-DSA-44 sign 4.4–10.6 M, mean 7.22 M, plus ≈ 6.4 KB more to send).
Production stays server-auth only, like the reference design (`WOLFSSL_NO_CLIENT_AUTH`).

---

## § Security-level matrix (N12, 2026-12-03)

Production pipeline (stock 2-slot SoC, mutual auth, ChaCha20-Poly1305, ticket resumption) at each
(ML-KEM, ML-DSA) pair: `scripts/hs_run.sh <name> KEM=<512|768|1024> DSA=<44|65|87>`. `hs_run.sh`
points the server at the matching identity (`DTLS_CERT_DIR=certs/mldsaNN`), and the client presents
an ML-DSA cert of the same level. One run per pair: the full handshake includes one ML-DSA sign,
whose rejection-sampling tail is not characterized yet (N11).

| (ML-KEM, ML-DSA) | Full handshake | Resumed | Datagrams seen (full / resumed) | Blog Table 1 (server-auth) | Evidence |
|---|---:|---:|---:|---:|---|
| (512, 44) production | 29,852,055 (299 ms) ¹ | 3,845,867 (38 ms) | 12 / 5 | 21,008,301 / 6,989,774 | `prod_n12_*` |
| (768, 65) NIST level 3 | 38,508,664 (385 ms) | 6,799,593 (68 ms) | 15 / 6 | not measured | `n12_768_65_*` |
| (1024, 87) NIST level 5 | 56,399,205 (564 ms) | 8,753,297 (88 ms) | 18 / 7 | 40,017,198 / 8,147,943 | `n12_1024_87_*` |
| (1024, 44) | 25,196,279 (252 ms) | 8,759,451 (88 ms) | 13 / 7 | 23,617,691 / 8,049,218 | `n12_1024_44_*` |
| (512, 87) | 43,749,006 (437 ms) | 3,847,793 (38 ms) | 17 / 5 | 39,449,096 / 8,137,365 | `n12_512_87_*` |
| **(1024, 87) server-auth** (blog's setup) | **31,957,064** (320 ms) | 8,756,196 (88 ms) | 17 / 7 | 40,017,198 / 8,147,943 | `n12_1024_87_sa_*` |

¹ One sign of 15.4 M cycles; the production row above (19.58 M typical, 34.4 M worst of 3) is
the reference for (512, 44).

All runs: 0 ring/MAC drops, firmware cycles agree with the simulator clock, both ends report the
intended ML-KEM group, in the mutual runs the server verifies the client cert at the matching
ML-DSA level on both sessions, resumption reused, tshark expert clean per session ². ML-KEM and ML-DSA KATs cover all
three levels in every build (none is compiled out; `KEM=`/`DSA=` only pick the group and certs);
all 11 pass on this code (`evidence/kat_n12_*`).

Where the cost goes. The client's CertificateVerify sign is the gap between its last Certificate
fragment and its next send: 15.4 M (512, 44), 6.4 M (1024, 44), 16.8 M (768, 65), 13.2 M (512, 87),
21.1 M (1024, 87), so single runs swing by several M. Without the sign the full handshake is
14.4 M (512, 44), 18.8 M (1024, 44), 21.7 M (768, 65), 30.6 M (512, 87), 35.3 M (1024, 87): ML-DSA
44 → 87 adds ≈ 16 M (bigger server cert to receive and verify, bigger flights), ML-KEM 512 → 1024
adds ≈ 4.5 M. Against the blog's own setup (server-auth), (1024, 87) is 20 % faster in full and 7 %
slower resumed. ML-KEM level drives resumption: at 768 and 1024 the resumed ClientHello
(ticket + key share) does not fit one datagram, so the client sends an empty key share and the
server answers with a HelloRetryRequest naming the group: one extra round trip that (512, x) skips
with `DTLS_NO_HRR_ON_RESUME=1`.

Three problems found and fixed on the way (evidence kept):
- **Fragmented second ClientHello ignored** (`n12_768_65_nofrag_*`). With the cookie added, the
  ML-KEM-768 ClientHello needs two datagrams; the server answered every one with a new cookie.
  wolfSSL needs `WOLFSSL_DTLS_CH_FRAG` (host build has it) *and* a runtime
  `wolfSSL_dtls13_allow_ch_frag()`, now called by `host/server_dtls.c`. The first ClientHello
  must still fit one datagram; the client's wolfSSL then sends an empty key share.
- **Ticket rejected on resumption** (`n12_768_65_ticketage_*`). The firmware reported ticket age
  in timer0 time at the sim's 1 MHz label, which runs ≈ 1.7× faster than wall time; the age came
  out 2.6 s above the server's wall-clock age and wolfSSL allows only −1 s / +11 s, so it ran a
  full handshake. Production (512) passed with −0.9 s. `TimeNowInMilliseconds` (ticket age is its
  only client use) now counts at the 100 MHz target clock.
- **Classical key exchange at ML-KEM-1024** (`n12_1024_87_p256_*`). With the empty key share the
  server chose from supported_groups, and the firmware offered every compiled group with secp256r1
  first: both sessions ran ECDH P-256. The client now offers only `DTLS_KEM_GROUP`
  (`wolfSSL_set_groups`), and `perf_check.py` fails any run whose `group` line is not ML-KEM.

² tshark's whole-file reassembly merges ClientHello fragments across the two connections (same
5-tuple, both `message_seq` 1) and reports 2 errors on fragmented runs; split at the resumed
ClientHello, each session is clean.

---

## § ML-DSA sign tail and boot-time sign key (N11, 2026-12-03)

Production (512, 44), mutual auth, 2 RX slots. `HS_REPEAT=30` runs 30 full + 30 resumed handshakes
in one boot; `DILITHIUM_COUNT_ATTEMPTS` logs the signing attempts per handshake. The sign time is
the longest client TX→TX gap with no RX between (last Certificate fragment → CertificateVerify).

`SIGN_CACHE=1` (now default with `MUTUAL_AUTH=1`): the client's ML-DSA key is decoded once at boot
into a persistent `dilithium_key` with `WC_DILITHIUM_CACHE_PRIV_VECTORS` (matrix A and the NTT-form
s1/s2/t0 precomputed), and wolfSSL signs through a crypto callback (`WOLF_CRYPTO_CB`,
`wolfSSL_CTX_use_PrivateKey_Id`). Without it wolfSSL decodes the key and re-expands A on every sign.

| 30 full handshakes each | `SIGN_CACHE=0` | **`SIGN_CACHE=1` (production)** |
|---|---:|---:|
| Full handshake median | 22.82 M (228 ms) | **19.29 M (193 ms)** |
| Full handshake p95 / max | 32.12 M / 32.82 M | 24.89 M / 34.10 M |
| Sign median / p95 / max | 7.86 M / 17.16 M / 17.88 M | 4.29 M / 9.89 M / 19.10 M |
| Sign attempts mean / max | 4.13 / 11 | 3.23 / 15 |
| Sign fit (least squares) | 3.95 M + 1.295 M × attempts | **1.31 M + 1.186 M × attempts** |
| Expected sign at 4.25 attempts (FIPS 204 mean, ML-DSA-44) | 9.45 M (94 ms) | **6.35 M (64 ms)** |
| Handshake without the sign (median) | 14.97 M | 15.00 M |
| Resumed median | 3.86 M | 3.95 M |
| Boot-time key precompute (once) | — | 2.77 M (28 ms) |
| `size` text / bss | 393,408 / 16,833,464 | +14,028 B / +8,144 B |
| Heap high-water (single prod run) | 100,300 B | 97,916 B (−2,384 B) |

The cache saves ≈ 3.1 M per full handshake at the expected attempt count (−2.64 M fixed, −0.11 M
per attempt); the medians differ by more (3.5 M) because the uncached run drew more attempts. The
rest of the handshake is unchanged, and RAM grows by ≈ 5.7 KB net: the 8 KB key object is static,
while the A/s1/s2/t0 buffers it holds were already allocated as scratch on every sign, so peak heap
drops. The +14 KB code is mostly wolfSSL's crypto-callback dispatch. Resumed is +0.09 M (+2 %) with
the cache and `mldsa44_cert_verify` +0.5 % (bench), consistent with that dispatch and 4 KiB I$
placement; not investigated further. The tail is still the attempt count (geometric, 15 attempts
= 19.1 M): only a cheaper attempt (Keccak, N4/H1) shrinks it. Bench, 100 samples in isolation:
3.15 M + 1.278 M/attempt uncached, 0.59 M + 1.231 M/attempt cached (`n11_sign44*`).

`WC_DILITHIUM_CACHE_PRIV_VECTORS` implies `CACHE_MATRIX_A`, which made wolfCrypt expand A on every
*public*-key import too (+4.7 M per handshake: two verifies). The vendored `dilithium.c` skips that
under `WOLFSSL_DILITHIUM_VERIFY_SMALL_MEM`, whose verify never reads the cached A.

Transport: 3 of 60 full handshakes in the two runs lost 1–6 datagrams at the 2-slot MAC and
recovered by DTLS retransmission (+0.1–0.2 M idle). Single runs have never shown this; it is the
host's wall-clock pacing jittering against the sim, and `perf_check` flags those logs (as it should).

Found by these runs: resumption failed for good once the device had been up 300 s (the server's
ticket lifetime). `NO_TIME_H` in `user_settings.h` makes `asn.h` define `NO_ASN_TIME` after
`settings.h` has kept the session cache, so `SetupSession` never stamped `bornOn` and every ticket
looked issued at boot. Fixed by dropping `NO_TIME_H` (a `gettimeofday` from timer0 serves
picolibc's `time()`); `XDEFS=-DDEBUG_UPTIME_OFFSET_S=290` starts the clock at 290 s as a regression
check. Earlier single-run evidence finished well inside 300 s and is unaffected.

Evidence: `n11_rep30_cache_*`, `n11_rep30_nocache_*`, `n11_prod_*`, `n11_prod_nocache_*`,
`kat_n11_*` (11/11 KATs pass), `n11_dbg_t290_*` (failure), `n11_fix_t290_*` (fixed).

---

## § Certificate chain cost and raw public keys (N3, 2026-12-03)

Production pins each peer's self-signed ML-DSA cert. A real deployment issues certs from a CA, so
N3 measures that, and RFC 7250 raw public keys as the constrained-device alternative. Mutual auth,
2 RX slots, boot-time sign key, ML-KEM level matched to ML-DSA level. All three ends are ML-DSA at
the same level (root, intermediate, leaf).

- **Self-signed (production):** each side presents one self-signed cert, the peer pins it.
- **PKI (`make PKI=1`):** root CA → intermediate CA → leaf, both sides. Each side sends leaf +
  intermediate and trusts only the root (`boot/certs_pkiNN.h`, `host/certs/pkiNN/`). The
  intermediate carries basicConstraints CA and keyUsage keyCertSign/cRLSign.
- **RPK (`make RPK=1`):** each side sends its SubjectPublicKeyInfo (1,334 B at ML-DSA-44) instead
  of a cert, negotiated with the client/server_certificate_type extensions. wolfSSL does not
  authenticate a raw key (it leaves that to DANE), so both ends pin the peer's key in a verify
  callback (`WOLFSSL_ALWAYS_VERIFY_CB`, `memcmp` of `store->certs[0]`).

The sign attempt count varies per handshake, so each level is fitted jointly
(`hs = rest[config] + k × attempts`, `DILITHIUM_COUNT_ATTEMPTS`); "rest" includes the fixed part
of the sign. Expected = rest + k × the FIPS 204 mean attempts (4.25 / 5.1 / 3.85).

| Full handshake | Self-signed | PKI chain | RPK |
|---|---:|---:|---:|
| **(512, 44)** rest / expected | 16.32 M / 21.35 M (214 ms) | 23.15 M / 28.18 M (282 ms) | 10.06 M / **15.09 M (151 ms)** |
| (512, 44) vs self-signed | — | **+6.83 M** | **−6.26 M** |
| (768, 65) rest / expected | 23.86 M / 31.84 M | 34.18 M / 42.16 M | 14.72 M / 22.70 M |
| (768, 65) vs self-signed | — | +10.32 M | −9.14 M |
| (1024, 87) rest / expected | 38.00 M / 47.71 M | 55.14 M / 64.85 M | 23.75 M / 33.46 M |
| (1024, 87) vs self-signed | — | +17.14 M | −14.25 M |
| Client RX datagrams, full (44 / 65 / 87) | 12 / 15 / 18 | 15 / 19 / 23 | 10 / 12 / 14 |
| Bytes per session down / up, (512, 44) ¹ | 9,628 / 9,969 | 13,674 / 14,087 | 6,758 / 7,268 |
| Resumed median (44 / 65 / 87) | 3.95 / 6.85 / 8.84 M | 3.97 / 6.89 / 8.86 M | 3.85 / 6.80 / 8.75 M |
| Heap high-water (44 / 65 / 87) | 97,916 / 127,444 / 176,972 | 105,276 / 144,364 / 196,604 | 88,252 / 119,068 / 164,932 |
| `size` text / data, (512, 44) | 407,436 / 10,720 | +112 / +4,048 | +2,700 / −5,320 |

¹ Full + resumed handshake and the two application records, from the pcap. Fit residuals ≤ 0.28 M
(44), 0.37 M (65), 0.71 M (87). Samples: self-signed 30 / 5 / 5, PKI 10 / 5 / 5, RPK 10 / 5 / 5.

**Where the chain's +6.83 M goes (512, 44).** One more ML-DSA verify (the intermediate's
signature on the leaf, ≈ 3.7 M) plus ≈ 4 KB more each way (the server's intermediate in, the
client's out). The PC profiles (`n3_prof_base44`, `n3_prof_pki44`, one handshake each) put the
per-byte part in SHA-256 transcript hashing (+0.9 M), memcpy/memset/ForceZero (+1.5 M),
ChaCha20-Poly1305 (+0.4 M) and malloc/ASN.1/byte-reverse (+0.4 M). A deeper chain costs one
verify and one cert of bytes per extra CA. Resumption sends no certificates and is unchanged.

**RPK saves more than one verify (−6.26 M).** The pinned self-signed cert's own signature is still
verified in production (≈ 3.7 M); RPK drops it and ≈ 2.6 KB per side (4.0 KB cert → 1.3 KB SPKI).
Security is the same as pinning a self-signed cert: the CertificateVerify still proves possession
of the pinned key. What both lose against PKI is issuance: a new device key means updating every
pin.

**Level 5 with a chain overflows the 16-slot RX ring.** At (1024, 87) the server's flight is ≈ 23
datagrams (two 7.5 KB certs); with the default `DTLS_RX_SLOTS=16` every full handshake lost 3–4
datagrams to the ring while the client decapsulated, recovered by DTLS retransmission (+0.1 M idle;
`n3_k1024_d87_pki1_rep5`). `XDEFS=-DDTLS_RX_SLOTS=24` (+12 KB static RAM) removes the drops; the
table uses that run. Levels 1 and 3 fit the default ring.

**wolfSSL bug found (RPK + `WOLFSSL_SMALL_CERT_VERIFY`):** `ProcessPeerCertParse` runs
`wc_CheckCertSignature`, an X.509 parse, on every peer entry and fails the handshake with its
result after `ParseCertRelative` has accepted the RPK (`ASN_PARSE_E`, -140). The vendored
`internal.c` ignores that result when `isRPK` is set (guarded by `HAVE_RPK`; the type was already
matched to the negotiated certificate type). The host build does not set small-cert-verify.

Checks: host-side (`server_dtls` + a host client), a server that omits the intermediate fails
with ASN_NO_SIGNER_E (-188), and a wrong pin fails with -329 on either side. On the target, the
device rejects an unpinned server key with -329 (`n3_rpk_neg_*`). tshark decodes the RPK
handshakes with certificate type Raw Public Key (0x02), no expert errors.

Limitations (unchanged by N3, both cert modes): no validity-date check (`NO_ASN_TIME_CHECK`, the
device has no RTC) and no revocation (no CRL/OCSP); the root and pins are compiled in.

Evidence: `n3_pki44_rep10_*`, `n3_rpk44_rep10_*`, `n3_k768_d65_{pki0,pki1,rpk}_rep5_*`,
`n3_k1024_d87_{pki0,pki1,pki1_rx24,rpk}_rep5_*`, `n3_prof_{base44,pki44}_*`, `n3_rpk_neg_*`,
`n3_prod_*` (production after the change: 17.17 M full, 3.92 M resumed, 0 drops; `perf_check prod`
passes). Self-signed (512, 44) is `n11_rep30_cache`.

---

## § Session resumption — *next feature (placeholder)*

DTLS 1.3 tickets (`HAVE_SESSION_TICKET`, both ends). Expected to dramatically lower the *resumed*
handshake latency (no ML-KEM keygen/decap, no ML-DSA verify on the resumed path). Its own table
will be added here when implemented; the cross-feature consolidation happens only after this lands.
