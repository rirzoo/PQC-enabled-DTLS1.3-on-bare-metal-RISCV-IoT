# Roadmap: PQC-DTLS 1.3 on Bare-Metal RISC-V (latency-first)

**Priority: handshake latency.** Every number here is in **CPU cycles**, measured by the SoC's
own timer0 (which ticks at sys_clk) and cross-checked against the simulator's clock. Each
figure also appears as **ms at 100 MHz**. The labelled sim clock is 1 MHz, so the old "69,938 ms"
was really ≈ 70 M cycles, i.e. 0.70 s at 100 MHz.

Outside reference: purge12, *A Post-Quantum DTLS1.3 Handshake on bare-metal RISC-V*, Table 1,
row (ML-KEM-512, ML-DSA-44): **21,008,301 cycles full / 6,989,774 resumed** (100 MHz LiteX sim,
ChaCha20-Poly1305, PSK-ticket resumption).

## Targets

| | Target | Production now (ChaCha20-Poly1305, server-auth) | Before (AES-128-GCM) |
|---|---:|---:|---:|
| **Full handshake** | ≤ 21.0 M (210 ms; blog is server-auth only) | **mutual auth: 19.29 M median of 30** (193 ms), p95 24.9 M, worst seen 34.4 M (ML-DSA sign tail); server-auth: 12.91 M | 63.3 M total / 58.2 M compute (633 ms) |
| **Resumed handshake** | ≤ 7.0 M (70 ms) | **3.95 M** median (40 ms; 3.84 M before the N11 sign key), psk_dhe_ke with ML-KEM-512 (N1) | not implemented |

Platform and compliance (decided 2026-12-02, after re-reading the problem statement and the blog):
production runs on the **stock SoC the PS provides (2 MAC RX slots)** and uses **mutual
authentication**, which the PS requires ("full mutual authentication"). The blog kept 2 slots too and
was server-auth only. All numbers are on the stock 2-slot SoC unless marked `rx8`.

Decisions (2026-12-02): **ChaCha20-Poly1305** is the production record cipher (I1 done).
Authentication is **server-only**, as in the reference design (`WOLFSSL_NO_CLIENT_AUTH`); mutual
auth is parked behind `MUTUAL_AUTH=1` / `DTLS_MUTUAL=1` (I5 decided). I0 (on-target KATs) and I2
(TLS 1.3 + SHA-256 only: 18.46 M → 13.70 M compute, `.text` 524.9 → 356.5 KB) done the same day.

**compute** = handshake − transport idle. Idle is the time the client spends blocked waiting
for a datagram. It depends on the server's *wall-clock* retransmit timers and on how fast
Verilator happens to run (14.0 M idle in a profiled run vs 2.9 M in a clean run of the same
firmware). Budgets therefore track compute. Idle is reduced by removing retransmits, not by
speeding anything up. On a real 100 MHz part, one 1 s server RTO would cost 100 M cycles.

## Measured baseline (2026-12-02)

Method: `scripts/hs_run.sh` builds the firmware, then `scripts/sim_run.sh` runs one handshake
against the unmodified host server. It runs in an unprivileged user namespace, so no sudo.
`PROFILE=1` samples the PC from a timer0 IRQ every 5,000 cycles, and `scripts/prof_report.py`
symbolizes the samples by source file. `CYCLE_BENCH=1` times each wolfCrypt op (`boot/bench.c`).
The firmware's handshake cycles match the simulator's clock to within ≈ 700 cycles (the printf
between the two stamps).

### Waterfall, production config (AES-128-GCM), `evidence/prof_aes_*`

| Bucket (source) | M cycles | Share |
|---|---:|---:|
| **AES T-table lookups, cache-line-touching** (`aes.c` GetTable/XorTable_Multi) | 51.6 | 63.2 % |
| Keccak-f1600 (`sha3.c` BlockSha3) | 6.8 | 8.4 % |
| Legacy transcript hashes: SHA-384/512 + MD5 + SHA-1 | 5.1 | 6.2 % |
| Transport idle (wall-clock dependent) | 4.7 | 5.8 % |
| memcpy/memset/ForceZero | 4.2 | 5.1 % |
| GHASH, bit-serial 64-bit-on-rv32 (`GMULT`) | 3.9 | 4.8 % |
| SHA-256 / HMAC / HKDF | 1.7 | 2.1 % |
| ML-DSA-44 arithmetic (NTT, verify_mu) | 1.4 | 1.7 % |
| ML-KEM-512 arithmetic | 0.4 | 0.5 % |
| wolfSSL protocol + other | 1.5 | 1.9 % |
| UART logging | 0.17 | 0.2 % |

That run totals 81.6 M against 63.3 M clean. It fully decrypted 4 retransmitted *duplicate*
records at about 6 M each, plus about 1.6 M of profiler overhead. Duplicates are expensive
only because each AES-GCM record takes longer than the server's RTO.

### Waterfall after ChaCha20-Poly1305 (compute only), `evidence/prof_chacha_*`

| Bucket | M cycles (incl. ≈ 2.4 M profiler overhead) |
|---|---:|
| Keccak-f1600 | 6.6 |
| Legacy transcript (SHA-384/512 4.0, MD5 0.9, SHA-1) | 5.1 |
| mem* | 3.4 |
| SHA-256 / HMAC / HKDF | 1.7 |
| ChaCha20/Poly1305 + misc | 1.6 |
| ML-DSA-44 arithmetic | 1.5 |
| wolfSSL protocol | 0.6 |
| ML-KEM-512 arithmetic | 0.4 |
| UART | 0.13 |

### Per-operation cycles (`evidence/bench_ops_*`, budget in `evidence/perf_budget.csv`)

| Op | Cycles | Per handshake (client) |
|---|---:|---|
| ML-KEM-512 keygen / encap / decap | 0.76 M / 0.98 M / 1.07 M | keygen ×1, decap ×1 |
| ML-DSA-44 cert verify (DER parse + verify) | 3.80 M | ×2 (cert self-signature + CertificateVerify) |
| ML-DSA-44 sign (mutual auth only) | 4.4–10.6 M, mean 7.22 M (n = 5) | ×1 if mutual |
| Keccak-f1600, one permutation | 26.3 k | ≈ 253 per handshake |
| AES-128-GCM, today | 3,918 cycles/byte | ≈ 12 KB of records |
| AES-128-GCM, no cache resistance + `GCM_TABLE_4BIT` | 365 cycles/byte | (security trade-off) |
| AES-128-GCM, `WC_AES_BITSLICED` | 37,900 cycles/byte | rejected |
| **ChaCha20-Poly1305** | **84 cycles/byte** | |
| SHA-256 / SHA-512 | 146 / 457 cycles/byte | |
| One `[io]` UART line | ≈ 4–5 k | ≈ 25 lines |

**Theoretical floor.** FIPS 203/204 permutation counts for this client are ≈ 28 (KEM keygen)
+ ≈ 27 (decap) + ≈ 110 (verify of the cert, TBS ≈ 1.6 KB) + ≈ 100 (CertificateVerify verify),
≈ 265 Keccak-f1600 in total. The profile shows ≈ 253, so wolfSSL already does about the
minimum number of permutations. The remaining Keccak levers are a faster permutation or fewer
verifies.

**Measured and rejected:** global `-O2` makes every PQC op ≈ 2× *slower* (Keccak 26 k → 53 k
cycles) on this 4 KiB-I$ core. `WOLFSSL_SHA3_SMALL` is 1.6× slower. Bitsliced AES is 10×
slower. Logging is only 0.6 % of compute, so it stays on.

### Config diff vs. the blog (Annexure 1.3), latency-relevant lines

| Item | Ours | Blog | Measured / predicted effect for us |
|---|---|---|---|
| Record cipher | AES-128-GCM (+ RISC-V auto `WOLFSSL_AES_TOUCH_LINES`, default WORD64 GHASH) | `HAVE_CHACHA`, `HAVE_POLY1305`, `WOLFSSL_AEAD_ONLY` | **−39.6 M measured** |
| Old/extra hashes | `NO_OLD_TLS` commented out; `WOLFSSL_SHA512`, Ed25519, ECC, RSA, X25519 on | `NO_OLD_TLS`, `WOLFSSL_NO_TLS12`, `NO_MD5`, `NO_SHA`, `NO_RSA`, no SHA-512 | ≈ −5.1 M (profile) |
| ML-KEM | `MAKEKEY_SMALL_MEM`, `ENCAPSULATE_SMALL_MEM` | `WOLFSSL_MLKEM_CACHE_A`, `WOLFSSL_MLKEM_INVNTT_UNROLL` | ≤ −0.6 M (ML-KEM is ≈ 2.3 M total) |
| ML-DSA | `VERIFY_ONLY`, `VERIFY_SMALL_MEM` | defaults | measure; see N5 |
| Client auth | mutual in progress | `WOLFSSL_NO_CLIENT_AUTH` | mutual = **+14.4 M** measured |
| Resumption | none | `HAVE_SESSION_TICKET`, PSK suite, server `WOLFSSL_DTLS13_NO_HRR_ON_RESUME`, 0-RTT | resumed target |
| Build | `-Os`, gc-sections | `-Os -flto -ffunction-sections -fdata-sections`, gc-sections | footprint; latency TBD (N8) |
| Math / memory | `WOLFSSL_SP_MATH`, `SMALL_STACK` | `SP_MATH_ALL`, `WOLFSSL_STATIC_MEMORY`, `SMALL_STACK` | no PK bignum in our path |
| Alignment | `WOLFSSL_USE_ALIGN` + `-mstrict-align` | `WOLFSSL_USE_ALIGN` | both mandatory |
| Clock | 1 MHz label, timer0 cycles | 100 MHz, `mcycle` | cycles comparable; timers are not (I4) |

## Plan

Each item lists: **predicted saving** (tied to a waterfall bar), effort, risk, the **measurement
tool**, and the **acceptance oracle**. Savings are relative to ChaCha compute (18.6 M) unless
noted.

Standard oracle set for every change, all four must hold:
1. the ACVP/KAT subset passes on target (I0);
2. the unmodified host wolfSSL server completes the handshake, logs the negotiated
   cipher/group, and tshark dissects every DTLS 1.3 record without errors;
3. the firmware's cycle count agrees with `[simclk]` to within 0.1 % (enforced by `perf_check.py`);
4. `scripts/perf_check.py <config> <logs>` passes (no budget regression), with the new
   number shown next to the blog's 21.0 M / 7.0 M.

### Immediate (days)

| # | Item | Predicted saving | Effort | Risk | Tool | Oracle |
|---|---|---|---|---|---|---|
| I0 ✅ PR #1 | **KAT oracle on target** (done 2026-12-02). `KAT=1` links wolfCrypt's `test.c` (`NO_MAIN_DRIVER`) and runs sha256, hmac_sha256, hkdf, sha3, shake128/256, chacha, poly1305, chacha20_poly1305_aead, mlkem (incl. the NIST FIPS 203 `mlkem512_kat`), mldsa (FIPS 204 ML-DSA-44 verify vectors) on the production config; `[kat] name,ret,cycles`; perf_check fails on any non-zero. All 11 pass (`evidence/kat_prod_*`, `kat_i2_*`). Raw ACVP JSON import skipped: test.c already carries the NIST vectors. | 0 (prerequisite) | done | low | sim_run | all tests return 0 |
| I1 ✅ PR #1 | **ChaCha20-Poly1305 record cipher** (done 2026-12-02: 18.46 M compute measured). Enable `HAVE_CHACHA`/`HAVE_POLY1305` in user_settings (the cipher list is already in `main.c`). | **−39.6 M compute** (58.2 → 18.6 M, measured) | hours | low; constant-time ARX also beats touch-lines AES on side channels | perf_check, profile | standard set; server logs `TLS_CHACHA20_POLY1305_SHA256` |
| I2 ✅ PR #1 | **Drop legacy transcript hashes** (done 2026-12-02). `NO_OLD_TLS`, `WOLFSSL_NO_TLS12`, `NO_MD5`, `NO_SHA`, `NO_RSA`, `NO_DSA`; removed SHA-512/384, Ed25519, X25519, RSA. ECC P-256 stays: wolfSSL 5.8.4 will not build TLS 1.3 without ECC/EdDSA (`pkCurveOID`), but it is off the hot path. | **−4.76 M measured** (18.46 → 13.70 M compute; predicted −5.1 M); `.text` −168 KB | done | low | profile: `legacy_transcript` bucket gone | all KATs pass, server `TLS_CHACHA20_POLY1305_SHA256`/`ML_KEM_512`, tshark 0 errors |
| I3 ✅ PR #1 | **No dropped datagrams** (done 2026-12-02). The loss was in the MAC: `litex_sim` maps the RX slots uncached and the UDP payload sits at 2 mod 4, so `memcpy` went byte-wise, one uncached bus read per byte (≈ 11.8 k cycles per 1.4 KB frame), while the sim PHY delivers ≈ 1 byte/cycle; 2 slots overflowed mid-flight (MAC counter: 19 drops). Fixes: (1) `dtls_rx_cb` copies aligned words (ISR 142 k → 39 k cycles per handshake); (2) gateware `--eth-rx-slots 8` (+12 KB SRAM; new `litex_sim` option, `scripts/build_gateware.sh`); (3) software ring 16. With no losses the server's wall-clock 1 s RTO fired while the client was still computing (→ client livelock, see N10), so `sim_run.sh` sets server `DTLS_TIMEOUT_INIT=50` (≈ 1 s of device time; part of I4). | total 25.8 M → **13.04 M** (idle 12 M → 0); compute 13.70 → 13.04 M | done | low | `rx datagrams: N seen, 0 ring drops, 0 MAC drops`; perf_check fails on any drop | server sent 12 datagrams, no retransmits; tshark 0 errors |
| I4 (partly done) | **Realistic clock and timers.** Repair `litex-env` (system Python is now 3.14, venv is 3.13), rebuild the sim at 100 MHz, and scale the server's initial RTO by the sim slowdown (≈ 55×) so wall-clock timers stop inventing retransmits. | compute unchanged; idle becomes representative | 1 d | medium (gateware rebuild) | simclk, tshark | compute within 1 % of the 1 MHz run; ms@100 MHz now native |
| I5 ✅ PR #1 | **Mutual auth is production** (2026-12-02, PS requirement; earlier parked to match the blog). `MUTUAL_AUTH=1` default, server `DTLS_MUTUAL=1` default in sim_run.sh. Full handshake 19.58 M typical (2 of 3 runs), 34.4 M worst (one 19.5 M sign); resumed 3.84 M (no re-sign: the PSK carries the authenticated session). All 11 KATs pass incl. ML-DSA keygen/sign. | +6.7 M typical, +21.5 M worst vs server-auth | done | medium (sign variance) | perf_check prod | server logs "verified ML-DSA-44 client cert" on both sessions |

### Near-term (weeks)

| # | Item | Predicted saving | Effort | Risk | Tool | Oracle |
|---|---|---|---|---|---|---|
| N1 ✅ PR #1 | **Resumption** (done 2026-12-02). DTLS 1.3 tickets; client `get1_session`/`set_session`; `NO_ASN_TIME` → `NO_ASN_TIME_CHECK` + `USER_TICKS` (NO_ASN_TIME forces NO_SESSION_CACHE); host wolfSSL `--enable-session-ticket` + `-DWOLFSSL_DTLS13_NO_HRR_ON_RESUME`, server `DTLS_NO_HRR_ON_RESUME=1`. Resumed (server-auth, rx8): psk_dhe_ke + HRR cookie 4.53 M, **psk_dhe_ke no cookie 3.88 M (production)**, psk_ke 2.63 M (no forward secrecy, `XDEFS=-DRESUME_PSK_KE`). Mutual, 2 slots: **3.84 M**. Resumed waterfall: SHA-256/HKDF 1.32 M, mem* 1.30 M, Keccak 0.73 M, ML-KEM 0.41 M. | **3.84 M** vs 7.0 M blog | done | low | perf_check `resumed_*` rows | both ends report resumed; tshark: `pre_shared_key` in CH + SH, no cert flight |
| N2 | **No HRR on full handshakes.** Server `wolfSSL_disable_hrr_cookie` (trades away stateless DoS protection). | 1 RTT + 1.07 M (≈ 0.3 M after I2) | hours | medium (server DoS posture) | [io] timeline | tshark: no HelloRetryRequest |
| N3 ✅ | **Realistic PKI cost, and raw public keys as the constrained profile** (done 2026-12-03, BENCHMARKS § Certificate chain cost; reframed from "remove the redundant verify": a deployment gets CA-issued certs, not self-signed ones). Root → intermediate → leaf for both sides (`make PKI=1`, `scripts/gen_certs.sh`, keyUsage keyCertSign needs host `--enable-certext`): **+6.83 M** per full handshake at (512,44) (one more ML-DSA verify ≈ 3.7 M + ≈ 4 KB more each way), +10.3 M at (768,65), +17.1 M at (1024,87); 15 / 19 / 23 datagrams vs 12 / 15 / 18; resumed unchanged. (1024,87) with a chain overflows the 16-slot RX ring (3–4 drops, recovered); `DTLS_RX_SLOTS=24` fixes it. RFC 7250 raw public keys, both sides pinned (`make RPK=1`, host `--enable-rpk` + `WOLFSSL_ALWAYS_VERIFY_CB`): **−6.26 M** at (512,44) (expected 15.09 M = 151 ms vs 21.35 M), −9.1 M / −14.3 M at levels 3 / 5, −9.7 KB heap. Patched vendored `internal.c`: `WOLFSSL_SMALL_CERT_VERIFY` failed every RPK (-140). Production stays self-signed pinned certs. Limits: no validity dates (`NO_ASN_TIME_CHECK`), no revocation. | PKI +6.8 M; RPK −6.3 M | done | medium | perf_check, profile, pcap sizes | chain without intermediate fails (-188); wrong pin fails (-329) both ends; tshark shows RPK cert type |
| N4 | **Faster Keccak-f1600** (26.3 k cycles now). Bit-interleaved 32-bit Keccak (XKCP inplace32BI style) as a `BlockSha3` replacement. Per-file flags for `sha3.c` only, since global `-O2` was 2× slower. | ≈ −3.3 M if 2× | 1 wk | medium | `objdump -d` of BlockSha3, bench `keccak_f1600_x1` | SHA3/SHAKE + ML-KEM/ML-DSA KATs |
| N5 | **Reuse ExpandA across both verifies.** Same pinned server pk; `WC_DILITHIUM_CACHE_MATRIX_A`/`PUB_VECTORS` only help within one key object, so this needs a wolfSSL patch or a boot-time precompute for the pinned key (+16 KB RAM). Also measure dropping `VERIFY_SMALL_MEM`. | ≈ −2.1 M (one ExpandA, ≈ 80 permutations) | 1 wk | medium-high | profile `mldsa`/`keccak` | ML-DSA KATs + standard set |
| N6 | **mem\* 3.4 M.** Find the callers (ForceZero, SMALL_STACK zeroing); use word-wise memcpy/memset; measure dropping `WOLFSSL_SMALL_STACK` (RAM is 100 MB). | ≈ −1.5–2 M | 2 d | low | profile | standard set |
| N7 | **Re-check the `*_SMALL_MEM` choices under latency-first.** Drop `MLKEM_MAKEKEY/ENCAPSULATE_SMALL_MEM`; try `MLKEM_CACHE_A`, `NTT/INVNTT_UNROLL` (I$-bound, so measure). | ≤ −0.6 M | hours | low | bench | ML-KEM KATs |
| N8 | **`-flto`, `-ffunction/data-sections`.** Footprint win; latency must be measured, because the 4 KiB I$ punishes inlining. | ±? | hours | low | perf_check, `footprint.sh` | standard set |
| N10 ✅ PR #2 | **Client livelock on a late server-flight retransmit** (done 2026-12-02). Cause, in wolfSSL 5.8.4 `dtls13.c` (unchanged on upstream master): each stale server-flight record makes the client ACK and resend its Finished, each copy gets a new record number, but an rtx record tracks only the last `DTLS13_RETRANS_RN_SIZE` (3); with more copies in flight the server's ACKs name untracked numbers, and `DoDtls13Ack` resent the flight on *any* ACK while records remained, so every stale ACK produced one more Finished and one more ACK, forever (`WAIT_FINISHED_ACK`). Fix (vendored `boot/src/dtls13.c`): retransmit on an ACK only if it removed a record; lost records are still covered by the RTO. Repro `DTLS_TIMEOUT_INIT=1` (stock 1 s server RTO, mutual, 2 slots) now completes: full 39.9 M (152 datagrams seen, 83 ring drops from server retransmits while the client computes), resumed 4.16 M. Production unchanged: 22.06 M full (within ML-DSA sign variance), 3.84 M resumed, 0 drops. Upstream report still to file. | robustness, not latency | done | low | sim + server log | handshake completes with `DTLS_TIMEOUT_INIT=1`; server verifies the client cert on both sessions |
| N11 ✅ | **ML-DSA sign cost and tail (mutual auth).** Done 2026-12-03 (BENCHMARKS § N11): boot-time sign key (`SIGN_CACHE=1`, crypto callback) = 1.31 M + 1.19 M/attempt vs 3.95 M + 1.30 M; ≈ −3.1 M per full handshake, median of 30 19.29 M; +14 KB code, +5.7 KB net RAM. Tail is still the attempt count → N4/H1. Also fixed: tickets expired 300 s after boot (`NO_TIME_H` → `NO_ASN_TIME`). Original plan: FIPS 204 rejection sampling: ≈ 1.2 M cycles per attempt, 4.4–9.7 M in the bench, 19.5 M in one handshake. Options: profile one attempt (ExpandMask / NTT / Keccak split); cache A and the private-key vectors across handshakes (`WC_DILITHIUM_CACHE_MATRIX_A`, `WC_DILITHIUM_CACHE_PRIV_VECTORS` need a persistent key object, so load the key once instead of per handshake); faster Keccak (N4) helps every attempt. Report median and p95 over ≥ 20 handshakes. | median −2…−4 M; p95 bigger | 1 wk | medium | bench `mldsa44_sign` ×50, profile | ML-DSA KATs; server verifies client cert |
| N12 ✅ | **Security-level matrix** (done 2026-12-03, BENCHMARKS § Security-level matrix). Mutual auth, 2 slots, one run per pair, full / resumed: (512,44) 29.85 M / 3.85 M (one 15.4 M sign; production reference stays 19.58 M typical); (768,65) **38.51 M / 6.80 M**; (1024,87) **56.40 M / 8.75 M**; (1024,44) 25.20 M / 8.76 M; (512,87) 43.75 M / 3.85 M. Blog's setup (1024,87) server-auth: **31.96 M / 8.76 M** vs 40.02 M / 8.15 M. Without the client sign, ML-DSA 44→87 adds ≈ 16 M, ML-KEM 512→1024 ≈ 4.5 M. Per-level client identities (`scripts/gen_certs.sh`, `boot/client_certs_mldsaNN.h` gitignored), server trust anchor from `DTLS_CERT_DIR`, `hs_run.sh` sets it from `DSA=`. Fixed on the way: (1) server `wolfSSL_dtls13_allow_ch_frag()` (fragmented cookie ClientHello was answered with a new HRR forever); (2) ticket age counted at the 100 MHz target clock (sim label runs ≈ 1.7× wall time → age −2.6 s off → PSK refused; production passed at −0.9 s); (3) client offers only `DTLS_KEM_GROUP` (with an empty key share the server picked secp256r1: ML-KEM-1024 runs were classical ECDH); `perf_check` fails any non-ML-KEM group. | (1024,87) server-auth −20 % vs blog full, +7 % resumed (HRR round trip: ticket + share > 1 datagram) | done | medium | perf_check `l3`, `l5`, `l5_server_auth`, `x1024_44`, `x512_87` | KATs; both ends report the group; tshark clean per session |
| N13 | **Low power** (PS report section; the blog measured no power either). Cycles ∝ active energy at fixed V/f, so every cycle item is also an energy item. Add: `wfi` in the idle wait (RX is interrupt-driven; needs a wake timer for the DTLS RTO); report active vs idle cycles; energy estimate E ≈ P_active·cycles/f + P_idle·t_idle with P from the target FPGA's power report (Vivado/nextpnr), labelled as an estimate; real measurement on a board (H3, shunt or INA219). Lower clock (e.g. 50 MHz) no longer risks the RTO livelock (N10 fixed), but server retransmits then add cycles. | energy proportional to cycles; idle power → wfi | 2–3 d | low | timer0 + sim, board later | handshake unchanged with wfi |
| N14 | **Realistic path MTU (archived 2026-12-03, user: test later).** Today the client caps datagrams at 1400 B (`wolfSSL_dtls_set_mtu`). Hard ceiling on the stock SoC: the liteeth MAC drops frames ≥ 1530 B (`eth_mtu`, 2048 B slots) and libliteeth neither reassembles IP fragments nor sends without DF, so > 1500 is out (also needs jumbo frames end to end; RFC 9147 says avoid IP fragmentation). Real IoT links go lower (1280 = IPv6 minimum, cellular IoT, tunnels). Run production and (1024,87) at 1280: cost of extra fragments/records per flight, and whether 2 RX slots still see 0 drops. Not a fix for the (768/1024) resumed HRR round trip: that ClientHello is ≈ 1.6 KB, the round trip is the price of the stateless cookie (alternative psk_ke loses forward secrecy). | robustness on real links; expect + a few % cycles | 1 h (two sim runs) | low | perf_check + drop counters | 0 drops, tshark clean per session |
| N9 | **0-RTT early data** after N1. Saves an RTT for the first app message, not cycles. Replay risk must be stated. | RTT | 2 d | medium | tshark | early-data accepted |

Projected full handshake (compute): 18.6 M → I2 13.5 M (measured 13.7 M; 13.04 M after I3) → N4/N5/N6 ≈ 5–6 M (N3 measured: RPK would save ≈ 6.3 M, a CA chain costs ≈ 6.8 M; production keeps pinned certs).
Mutual auth adds 7–14 M on top unless resumption amortizes the sign.

### Long-term (hardware)

| # | Item | Predicted saving | Tool | Oracle |
|---|---|---|---|---|
| H1 | **Keccak-f1600 accelerator** as a LiteX CSR/Wishbone peripheral, with wolfSSL `BlockSha3` hooked to it. | Keccak bucket 6.6 M → ≈ 0.1 M (≈ 253 permutations × a few hundred bus cycles) | simclk, profile | SHA3/SHAKE/ML-KEM/ML-DSA KATs |
| H2 | **Faster core.** VexRiscv with a larger I$ (makes `-O2`/unrolled code pay off), dynamic branch prediction; VexiiRiscv with Zbb/Zbkb (64-bit rotates and `andn` for Keccak χ). | Keccak 1.5–2×; general 10–30 % | bench | KATs + standard set |
| H3 | **Real FPGA board** (e.g. Arty A7 + LiteEth), the same firmware timed by board timer **and** host wall clock (pcap timestamps). | validates the sim | pcap wall clock, timer0 | sim and board cycles agree; handshake passes over real Ethernet |
| H4 | **TRNG** (ring oscillator on FPGA). Security, not latency: the current RNG is timer-seeded and not secure. | — | — | NIST SP 800-90B health tests |

### After latency
Footprint trim (most of it falls out of I2). Higher NIST levels moved into the plan as N12.
