#ifndef USER_SETTINGS_H
#define USER_SETTINGS_H

/* Provide ssize_t before any wolfSSL header: with WOLFSSL_DTLS enabled, wolfio.h
 * declares recv/send-from typedefs in terms of ssize_t, which the freestanding
 * (picolibc) toolchain does not define implicitly. */
#include <sys/types.h>

// #define WOLFCRYPT_ONLY // only use the crypto backend

#define WOLFSSL_SP_MATH // maths backend for crypto

// No NO_TIME_H: asn.h turns it into NO_ASN_TIME *after* settings.h has kept the session
// cache, so SetupSession never stamped bornOn and every ticket "expired" at boot +
// lifetime (300 s): resumption failed for good 5 min after boot (N11 HS_REPEAT runs).
#define WOLFSSL_NO_CLOCK
// No RTC on the device. NO_ASN_TIME would also force NO_SESSION_CACHE (settings.h:
// "client session cache requires time"), which compiles out wolfSSL_get1_session /
// set_session and so ticket resumption (N1). Instead: keep time, skip all cert
// date checks (NO_ASN_TIME_CHECK, same behaviour as before), and take the clock
// from timer0 via USER_TICKS: LowResTimer() and TimeNowInMilliseconds() in dtls_io.c.
#define NO_ASN_TIME_CHECK
#define USER_TICKS

/* user_settings.h */
#define WOLFSSL_NO_SOCK
#define NO_WRITEV
#define WOLFSSL_USER_IO
#define WOLFSSL_USE_ALIGN           // rv32 VexRiscv 'standard' has no HW unaligned
                                    // access; force byte-wise c32toa/ato32 etc.
                                    // (paired with -mstrict-align in the Makefile)
#define WOLFSSL_SMALL_STACK         // Optimize for small stack usage
#define WOLFSSL_SMALL_CERT_VERIFY   // Lower memory certificate verification
#define NO_FILESYSTEM               // Don't use file system
#define NO_WOLFSSL_DIR              // Don't use directory access
// #define NO_WOLFSSL_SERVER           // Client only, no server support
#define SINGLE_THREADED             // No threading support needed
#define NO_ERROR_STRINGS            // Save space by removing error strings
#define WOLFSSL_SMALL_SESSION_CACHE // Smaller session cache
// TLS 1.3 / DTLS 1.3 only, SHA-256 suites only (ROADMAP I2, as in the reference blog):
// without these wolfSSL keeps MD5 + SHA-1 + SHA-384 + SHA-512 running transcript hashes
// next to SHA-256 on every handshake message (5.1M cycles in the profile).
#define NO_OLD_TLS
#define WOLFSSL_NO_TLS12
#define NO_MD5
#define NO_SHA
#define NO_RSA
#define NO_DSA
#define WOLFSSL_TLS13
#define HAVE_TLS_EXTENSIONS

// ---- DTLS 1.3 (RFC 9147) ----
#define WOLFSSL_DTLS                // DTLS base support
#define WOLFSSL_DTLS13              // DTLS 1.3
#define WOLFSSL_SEND_HRR_COOKIE    // required by wolfSSL's dtls.c when DTLS 1.3 is
                                   // compiled (server HRR-cookie code lives in the
                                   // same file); harmless for our client role
#define HAVE_SUPPORTED_CURVES      // TLS "supported groups" extension (required to
                                   // negotiate the ML-KEM key-share group)
#define WOLFSSL_DTLS_MTU           // enable wolfSSL_dtls_set_mtu() to bound record
                                   // size to one Ethernet frame
#define WOLFSSL_DTLS_CH_FRAG       // fragment the (large, PQC) ClientHello across
                                   // datagrams — REQUIRED for DTLS 1.3 + ML-KEM, else
                                   // the ClientHello exceeds one datagram and the
                                   // handshake fails (must match server's
                                   // --enable-dtls-frag-ch)
// Firmware is the DTLS client; it must supply LowResTimer() (seconds) because
// NO_ASN_TIME disables wolfSSL's built-in timer. Provided in boot/dtls_io.c.

#define NO_DH                       // Disable DH to save space

#define WOLFSSL_SHA256
#define HAVE_AESGCM          // Enable AES-GCM
// Record cipher = ChaCha20-Poly1305 (main.c offers only TLS13-CHACHA20-POLY1305-SHA256
// when these are defined). Measured on this core: 84 cycles/byte vs 3,918 for AES-GCM,
// whose T-tables wolfSSL makes cache-line-touching on RISC-V (WOLFSSL_AES_TOUCH_LINES);
// full handshake 63.3M -> 21.4M cycles. Constant-time ARX, no tables. ROADMAP.md I1.
#define HAVE_CHACHA
#define HAVE_POLY1305

#define WOLFSSL_WC_MLKEM
#define WOLFSSL_HAVE_MLKEM
#define WOLFSSL_HAVE_KYBER // enable ML-KEM in wolfSSL
#define WOLFSSL_SHA3       // ML-KEM uses SHA3/SHAKE
#define WOLFSSL_SHAKE256
#define WOLFSSL_SHAKE128
#define WOLFSSL_MLKEM_ENCAPSULATE_SMALL_MEM
#define WOLFSSL_MLKEM_MAKEKEY_SMALL_MEM

/* ML-DSA (Dilithium): PQ MUTUAL auth (production, DTLS_MUTUAL_AUTH via make MUTUAL_AUTH=1). Pairs with ML-KEM-512.
 * The client both VERIFIES the server's ML-DSA-44 cert and SIGNS its own
 * CertificateVerify with an embedded ML-DSA-44 client key, so the full sign path
 * must be compiled in (WOLFSSL_DILITHIUM_VERIFY_ONLY is deliberately NOT set).
 * SHA3/SHAKE is already enabled above for ML-KEM (ML-DSA's hash dependency).
 * Note: WOLFSSL_DILITHIUM_SIGN_SMALL_MEM would shrink sign RAM but is
 * "considerably slower" — main_ram is 100 MiB (2 MiB stack / 16 MiB heap), so we
 * keep the fast full-mem sign; enable SIGN_SMALL_MEM only if sign overflows stack. */
#define HAVE_DILITHIUM
#define WOLFSSL_WC_DILITHIUM
#ifndef DTLS_MUTUAL_AUTH                   // server-auth only build (MUTUAL_AUTH=0, as in the
#define WOLFSSL_DILITHIUM_VERIFY_ONLY      // reference blog's WOLFSSL_NO_CLIENT_AUTH): client never
#define WOLFSSL_NO_CLIENT_AUTH             // signs -> drop ML-DSA keygen/sign + client-cert code.
#endif                                     // Production is MUTUAL_AUTH=1 (problem statement).
#define WOLFSSL_DILITHIUM_VERIFY_SMALL_MEM // verify uses less memory (WOLFSSL_SMALL_STACK on)
#if defined(DTLS_MUTUAL_AUTH) && defined(DTLS_SIGN_CACHE)
/* N11: boot/main.c decodes the client key once into a long-lived key object; with these
 * caches the decode expands matrix A and NTTs s1/s2/t0 up front (2.7 M cycles at boot) and
 * every sign skips that work. wolfSSL reaches the key by ID through a crypto callback. */
#define WOLF_CRYPTO_CB                     // also enables WOLF_PRIVATE_KEY_ID (settings.h)
#define WC_DILITHIUM_CACHE_PRIV_VECTORS    // implies WC_DILITHIUM_CACHE_MATRIX_A
#endif

// ECC P-256 stays compiled in only because wolfSSL 5.8.4 will not build TLS 1.3 without
// ECC/EdDSA (ssl.c "No cipher suites" #error; WOLFSSL::pkCurveOID is ECC-gated but the
// ML-DSA sig-algo match uses it). Not on the hot path: the only key share is ML-KEM-512.
#define HAVE_ECC
#define WOLFSSL_HAVE_SP_ECC
#define HAVE_ECC256
#define ECC_TIMING_RESISTANT

#define HAVE_HKDF
#define HAVE_SESSION_TICKET   // TLS 1.3 tickets -> resumed handshake skips cert + 2 ML-DSA verifies (N1)
#define WOLFSSL_KEY_GEN

// debug support - OFF by default: on the 1 MHz sim every log line is a slow UART
// write, which dominates handshake time. Re-enable a single line to debug.
// #define DEBUG_WOLFSSL
// #define SHOW_GEN
// #define DEBUG_WOLFSSL_VERBOSE

extern int CustomRngGenerateBlock(unsigned char *, unsigned int);
#define CUSTOM_RAND_GENERATE_SEED CustomRngGenerateBlock

#endif // USER_SETTINGS_H