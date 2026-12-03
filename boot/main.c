/*
 * PQC-DTLS 1.3 client firmware for a bare-metal LiteX/VexRiscv RISC-V SoC.
 *
 * Transport: liteeth UDP (see dtls_io.c for the wolfSSL<->liteeth glue).
 * Security:  DTLS 1.3, ML-KEM-512 key exchange (PQC KEM), server authenticated
 *            with an embedded ECC (P-256) CA certificate.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>          /* sbrk: heap high-water mark */
#include <generated/csr.h>
#include <generated/soc.h>   /* CONFIG_CLOCK_FREQUENCY */
#include <irq.h>
#include <libliteeth/udp.h>
#include <libliteeth/inet.h>
#include <libbase/console.h>
#include <libbase/uart.h>

#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/ssl.h>
word32 LowResTimer(void);       /* dtls_io.c (USER_TICKS): session-expiry clock */

#include "dtls_io.h"
#include CERTS_HEADER        /* server_cert_der[] - trusted CA (server's self-signed cert); make DSA= */
#ifdef DTLS_MUTUAL_AUTH
#include CLIENT_CERTS_HEADER /* client_cert_der[] + client_key_der[] - client identity (mutual auth); make DSA= */
#endif
#ifdef DTLS_SIGN_CACHE
#include <wolfssl/wolfcrypt/cryptocb.h>
#include <wolfssl/wolfcrypt/dilithium.h>
#endif
#ifdef CYCLE_BENCH
#include "bench.c"          /* per-op wolfCrypt cycle counts, no network (same TU: shares certs.h) */
#endif

#ifdef min
#undef min
#endif
#ifdef max
#undef max
#endif

/* -------- network identity (matches litex_sim --local-ip/--remote-ip) -------- */
#define MY_IP        IPTOINT(192, 168, 1, 50)
#define SERVER_IP    IPTOINT(192, 168, 1, 100)
#define MY_MAC       {0x02, 0x00, 0x00, 0x00, 0x00, 0x01}
#define CLIENT_PORT  5555
#define SERVER_PORT  11111

/* Give up on the handshake after this many simulated seconds (safety net). Raised to
 * 120 s for ML-DSA: the larger Certificate/CertificateVerify flight plus ML-DSA verify
 * needs headroom so a slow-but-working config is not false-FAILed by the timer. A run
 * that still cannot complete within 120 s is a genuine failure. */
#define HANDSHAKE_TIMEOUT_S  120

/*
 * Entropy source (CUSTOM_RAND_GENERATE_SEED). Mixes the free-running timer with
 * a small LCG. NOTE: this is NOT a cryptographically secure TRNG - it is a
 * placeholder for a real hardware entropy source (a later deliverable).
 */
int CustomRngGenerateBlock(unsigned char *output, unsigned int sz)
{
    static uint32_t s = 0x2545F491u;
    for (unsigned int i = 0; i < sz; i++) {
        timer0_update_value_write(1);
        s ^= timer0_value_read();
        s = s * 1664525u + 1013904223u;   /* LCG mix */
        output[i] = (unsigned char)(s >> 24);
    }
    return 0;
}

#ifndef DTLS_RESUME
#define DTLS_RESUME 1
#endif
#ifndef HS_REPEAT
#define HS_REPEAT 1
#endif

#ifdef DTLS_SIGN_CACHE
/* N11: the client's ML-DSA key, decoded once at boot. With WC_DILITHIUM_CACHE_PRIV_VECTORS
 * the decode precomputes matrix A and the NTT-form private vectors, so each CertificateVerify
 * sign costs only its rejection-sampling attempts. wolfSSL holds the key as an ID
 * (wolfSSL_CTX_use_PrivateKey_Id) and its sign call lands in sign_cb. */
#define SIGN_DEVID 1
static dilithium_key g_sign_key;

static int sign_cb(int devId, wc_CryptoInfo *info, void *cbCtx)
{
    (void)devId; (void)cbCtx;
    if (info->algo_type != WC_ALGO_TYPE_PK || info->pk.type != WC_PK_TYPE_PQC_SIG_SIGN ||
        info->pk.pqc_sign.type != WC_PQC_SIG_TYPE_DILITHIUM ||
        info->pk.pqc_sign.preHashType != WC_HASH_TYPE_NONE)
        return CRYPTOCB_UNAVAILABLE;
    return wc_dilithium_sign_ctx_msg(info->pk.pqc_sign.context, info->pk.pqc_sign.contextLen,
                                     info->pk.pqc_sign.in, info->pk.pqc_sign.inlen,
                                     info->pk.pqc_sign.out, info->pk.pqc_sign.outlen,
                                     &g_sign_key, info->pk.pqc_sign.rng);
}

static int load_sign_key(WOLFSSL_CTX *ctx)
{
    static const unsigned char key_id[] = "client";
    word32 idx = 0;
    uint64_t t = dtls_cycles();
    if (wc_dilithium_init(&g_sign_key) != 0 ||
        wc_dilithium_set_level(&g_sign_key, DTLS_DSA == 87 ? WC_ML_DSA_87 :
                               DTLS_DSA == 65 ? WC_ML_DSA_65 : WC_ML_DSA_44) != 0 ||
        wc_Dilithium_PrivateKeyDecode(client_key_der, &idx, &g_sign_key,
                                      client_key_der_len) != 0)
        return -1;
    printf("[cyc] sign key precompute (boot, once): %lu\n", (unsigned long)(dtls_cycles() - t));
    if (wc_CryptoCb_RegisterDevice(SIGN_DEVID, sign_cb, NULL) != 0)
        return -1;
    /* After the client cert: the cert sets the key type wolfSSL signs with. */
    return wolfSSL_CTX_use_PrivateKey_Id(ctx, key_id, sizeof(key_id) - 1, SIGN_DEVID)
           == WOLFSSL_SUCCESS ? 0 : -1;
}
#endif

#ifdef DTLS_RPK
/* wolfSSL does not authenticate a raw public key (it leaves that to DANE), so pin it:
 * with WOLFSSL_ALWAYS_VERIFY_CB this runs on the server's leaf entry, and certs[0]
 * is that entry's DER, the server's SubjectPublicKeyInfo. */
static int rpk_pin_cb(int preverify, WOLFSSL_X509_STORE_CTX *st)
{
    (void)preverify;
    return st->totalCerts > 0 && st->certs[0].length == server_cert_der_len &&
           memcmp(st->certs[0].buffer, server_cert_der, server_cert_der_len) == 0;
}
#endif

/* New DTLS 1.3 client session; resumes `sess` when non-NULL. */
static WOLFSSL *new_session(WOLFSSL_CTX *ctx, WOLFSSL_SESSION *sess)
{
    WOLFSSL *ssl = wolfSSL_new(ctx);
    if (ssl == NULL) {
        printf("FATAL: wolfSSL_new failed\n");
        return NULL;
    }
    wolfSSL_dtls_set_using_nonblock(ssl, 1);
    wolfSSL_dtls_set_mtu(ssl, 1400);
#if defined(HAVE_CHACHA) && defined(HAVE_POLY1305)
    /* ~46x cheaper per byte than AES-GCM on this core (no T-table cache-line
     * touching, no bit-serial GHASH) -- see evidence/bench_ops_*.log. */
    if (wolfSSL_set_cipher_list(ssl, "TLS13-CHACHA20-POLY1305-SHA256") != WOLFSSL_SUCCESS) {
        printf("FATAL: set_cipher_list(ChaCha20-Poly1305) failed\n");
        goto fail;
    }
#endif
    /* Post-quantum key exchange: ML-KEM-512 (also on resumption: psk_dhe_ke keeps
     * forward secrecy). RESUME_PSK_KE resumes with psk_ke only: no key share,
     * no ML-KEM, no forward secrecy for the resumed session. */
    /* Offer ONLY the ML-KEM group. When the ClientHello would not fit one datagram
     * (ML-KEM-1024, or 768 with a ticket), wolfSSL sends an empty key share and the
     * server picks from supported_groups; the default list starts with secp256r1,
     * so the server picked classical ECDH (N12). */
    int groups[1] = { DTLS_KEM_GROUP };
    if (wolfSSL_set_groups(ssl, groups, 1) != WOLFSSL_SUCCESS) {
        printf("FATAL: set_groups(ML-KEM-%d) failed\n", DTLS_KEM);
        goto fail;
    }
    if (wolfSSL_UseKeyShare(ssl, DTLS_KEM_GROUP) != WOLFSSL_SUCCESS) {
        printf("FATAL: UseKeyShare(ML-KEM-%d) failed\n", DTLS_KEM);
        goto fail;
    }
    if (sess != NULL) {
        if (wolfSSL_set_session(ssl, sess) != WOLFSSL_SUCCESS) {
            printf("FATAL: set_session failed (wolfSSL clock %lu s)\n", (unsigned long)LowResTimer());
            goto fail;
        }
#ifdef RESUME_PSK_KE
        wolfSSL_no_dhe_psk(ssl);
#endif
    }
    return ssl;
fail:
    wolfSSL_free(ssl);
    return NULL;
}

/* Drive wolfSSL_connect to completion; prints "[cyc] <tag>_start/_end" (BEL ->
 * simulator clock stamp) and "<label> cycles: N (rx-isr X, transport-idle Y)",
 * which scripts/perf_check.py parses. Returns 0 on success. */
static int handshake(WOLFSSL *ssl, const char *tag, const char *label)
{
    printf("Starting DTLS 1.3 %s (ML-KEM-%d, ML-DSA-%d)...\n", label, DTLS_KEM, DTLS_DSA);
    uint32_t t_start = dtls_uptime_seconds();
    uint32_t t_start_ms = dtls_uptime_millis();
    uint64_t c_start = dtls_cycles();
    uint64_t isr_start = dtls_isr_cycles();
    uint32_t seen0, drops0, hw0;
    dtls_rx_stats(&seen0, &drops0, &hw0);   /* report this handshake's datagrams only */
    printf("[cyc] %s_start @%lu \a\n", tag, (unsigned long)c_start);
    uint32_t rtx_mark = t_start;
    int last_err = 0;
    unsigned long pumps = 0;
    uint64_t idle_cycles = 0;
    for (;;) {
        int ret = wolfSSL_connect(ssl);
        if (ret == WOLFSSL_SUCCESS)
            break;

        int err = wolfSSL_get_error(ssl, ret);
        if (err != last_err) {
            printf("[hs] connect err %d (t=%us)\n", err,
                   (unsigned)(dtls_uptime_seconds() - t_start));
            last_err = err;
        }
        if (err != WOLFSSL_ERROR_WANT_READ && err != WOLFSSL_ERROR_WANT_WRITE) {
            printf("FAIL: wolfSSL_connect error %d\n", err);
            return -1;
        }
        /* Transport idle: block (up to 0.1 s of cycles) until a datagram is
         * queued instead of re-entering wolfSSL_connect on every spin, and
         * account the wait so idle is an exact bar in the cycle waterfall. */
        uint64_t w0 = dtls_cycles();
        do {
            dtls_io_pump();
        } while (!dtls_io_rx_pending() &&
                 dtls_cycles() - w0 < CONFIG_CLOCK_FREQUENCY / 10);
        idle_cycles += dtls_cycles() - w0;
        if ((++pumps % 200UL) == 0)
            printf("[hs] alive, pumps=%lu t=%us\n", pumps,
                   (unsigned)(dtls_uptime_seconds() - t_start));
        uint32_t now = dtls_uptime_seconds();
        int to = wolfSSL_dtls_get_current_timeout(ssl);
        if (to > 0 && (int)(now - rtx_mark) >= to) {
            wolfSSL_dtls_got_timeout(ssl);   /* retransmit last flight */
            rtx_mark = now;
        }
        if ((now - t_start) >= HANDSHAKE_TIMEOUT_S) {
            printf("FAIL: %s timed out after %u s\n", label, (unsigned)(now - t_start));
            return -1;
        }
    }

    uint64_t c_end = dtls_cycles();
    printf("[cyc] %s_end @%lu \a\n", tag, (unsigned long)c_end);
    printf("\n*** DTLS 1.3 %s COMPLETE ***\n", label);
    printf("  %s cycles: %lu (rx-isr %lu, transport-idle %lu)\n", label,
           (unsigned long)(c_end - c_start),
           (unsigned long)(dtls_isr_cycles() - isr_start), (unsigned long)idle_cycles);
    {
        uint32_t seen, drops, hw_drops;
        dtls_rx_stats(&seen, &drops, &hw_drops);
        printf("  rx datagrams: %lu seen, %lu ring drops, %lu MAC drops\n",
               (unsigned long)(seen - seen0), (unsigned long)(drops - drops0),
               (unsigned long)(hw_drops - hw0));
    }
    printf("  %s time: %u ms (sim-time; incl. transport + server pacing)\n", label,
           (unsigned)(dtls_uptime_millis() - t_start_ms));
    printf("  version : %s\n", wolfSSL_get_version(ssl));
    printf("  cipher  : %s\n", wolfSSL_get_cipher(ssl));
    const char *grp = wolfSSL_get_curve_name(ssl);
    printf("  group   : %s\n", grp ? grp : "(none: psk_ke)");
    return 0;
}

/* Exchange one application-data message over the secure channel. The read also
 * processes the server's NewSessionTicket. */
static void exchange(WOLFSSL *ssl)
{
    const char *msg = "Hello from RISC-V DTLS 1.3 client!";
    int n = wolfSSL_write(ssl, msg, (int)strlen(msg));
    printf("  wrote %d app bytes\n", n);

    char in[128];
    uint32_t rd_start = dtls_uptime_seconds();
    do {
        int got = wolfSSL_read(ssl, in, (int)sizeof(in) - 1);
        if (got > 0) {
            in[got] = '\0';
            printf("  server says: %s\n", in);
            return;
        }
        int err = wolfSSL_get_error(ssl, got);
        if (err != WOLFSSL_ERROR_WANT_READ) {
            printf("  read error %d\n", err);
            return;
        }
        dtls_io_pump();
    } while ((dtls_uptime_seconds() - rd_start) < 10);
}

int main(void)
{
    uint8_t mac[] = MY_MAC;

#ifdef CONFIG_CPU_HAS_INTERRUPT
    irq_setmask(0);
    irq_setie(1);
#endif
    uart_init();
    printf("\n=== PQC-DTLS 1.3 RISC-V client ===\n");

    /* Bring up the UDP stack and resolve the server's MAC via ARP. */
    udp_start(mac, MY_IP);
    printf("Resolving server (192.168.1.100) via ARP...\n");
    while (udp_arp_resolve(SERVER_IP) == 0)
        udp_service();
    printf("Server MAC resolved.\n");

    /* Wire wolfSSL to the liteeth transport. */
    dtls_io_init(CLIENT_PORT, SERVER_PORT);

#ifdef DTLS_RX_IRQ
    /* Switch RX from polling to interrupt-driven now that the RX callback is
     * installed and ARP is resolved. The ethmac ISR drains the MAC into the ring
     * even while the CPU is mid-crypto, so the server's handshake-flight burst is
     * not dropped at the 2 HW RX slots (removes the need for server-side pacing). */
    dtls_io_enable_irq();
    printf("Interrupt-driven RX enabled (ethmac irq %d).\n", ETHMAC_INTERRUPT);
#endif

    wolfSSL_Init();
#ifdef CYCLE_BENCH
    cycle_bench();
    while (1)
        ;
#endif
#ifdef DEBUG_WOLFSSL
    wolfSSL_Debugging_ON();
#endif

    WOLFSSL_CTX *ctx = wolfSSL_CTX_new(wolfDTLSv1_3_client_method());
    if (ctx == NULL) {
        printf("FATAL: wolfSSL_CTX_new failed\n");
        return -1;
    }
    dtls_io_register(ctx);

#ifdef DTLS_RPK
    /* RFC 7250 raw public keys both ways; server_cert_der is the pinned server key. */
    {
        char ctype[] = { WOLFSSL_CERT_TYPE_RPK };
        if (wolfSSL_CTX_set_server_cert_type(ctx, ctype, 1) != WOLFSSL_SUCCESS ||
            wolfSSL_CTX_set_client_cert_type(ctx, ctype, 1) != WOLFSSL_SUCCESS) {
            printf("FATAL: RPK cert type setup failed\n");
            return -1;
        }
        wolfSSL_CTX_set_verify(ctx, WOLFSSL_VERIFY_PEER, rpk_pin_cb);
    }
#else
    /* Trust anchor (embedded DER): the server's self-signed cert, or the root CA with PKI=1. */
    if (wolfSSL_CTX_load_verify_buffer(ctx, server_cert_der, server_cert_der_len,
                                       WOLFSSL_FILETYPE_ASN1) != WOLFSSL_SUCCESS) {
        printf("FATAL: load_verify_buffer failed\n");
        return -1;
    }
#endif

#ifdef DTLS_MUTUAL_AUTH
    /* Mutual auth: present our own ML-DSA client cert + key so we can answer the
     * server's CertificateRequest and sign a CertificateVerify. client_cert_der is
     * concatenated DER: the leaf alone, or leaf + intermediate CA with make PKI=1. */
    if (wolfSSL_CTX_use_certificate_chain_buffer_format(ctx, client_cert_der,
            client_cert_der_len, WOLFSSL_FILETYPE_ASN1) != WOLFSSL_SUCCESS) {
        printf("FATAL: use_certificate_buffer (client) failed\n");
        return -1;
    }
#ifdef DTLS_SIGN_CACHE
    if (load_sign_key(ctx) != 0) {
        printf("FATAL: client sign key (crypto callback) setup failed\n");
        return -1;
    }
#else
    if (wolfSSL_CTX_use_PrivateKey_buffer(ctx, client_key_der, client_key_der_len,
                                          WOLFSSL_FILETYPE_ASN1) != WOLFSSL_SUCCESS) {
        printf("FATAL: use_PrivateKey_buffer (client) failed\n");
        return -1;
    }
#endif
#endif

    /* Device lifecycle: one full handshake, then resume with the ticket the server
     * sent (NewSessionTicket, processed inside wolfSSL_read). RESUME=0 at build time
     * (boot/Makefile) runs the full handshake only. HS_REPEAT=N repeats that cycle N
     * times in one boot (N11: sign-time distribution over many handshakes). */
    for (int rep = 0; rep < HS_REPEAT; rep++) {
    WOLFSSL_SESSION *sess = NULL;
    for (int round = 0; round < 1 + DTLS_RESUME; round++) {
        WOLFSSL *ssl = new_session(ctx, sess);
        if (ssl == NULL)
            goto cleanup;
        int ok = handshake(ssl, round ? "rs" : "hs", round ? "resumed" : "handshake") == 0;
#ifdef DILITHIUM_COUNT_ATTEMPTS
        {   /* N11 stats: ML-DSA sign attempts so far (cumulative; diff per handshake) */
            extern word32 wc_dilithium_sign_attempts;
            printf("  sign attempts (cumulative): %lu\n", (unsigned long)wc_dilithium_sign_attempts);
        }
#endif
        if (ok) {
            exchange(ssl);
            if (round == 0)
                sess = wolfSSL_get1_session(ssl);   /* holds the ticket */
            else
                printf("  session reused: %s\n", wolfSSL_session_reused(ssl) ? "yes" : "NO");
        }
        wolfSSL_free(ssl);
        dtls_io_flush();                 /* drop stray records (server close_notify) */
        if (!ok)
            goto cleanup;
        if (round == 0 && DTLS_RESUME && sess == NULL) {
            printf("FAIL: no session ticket to resume with\n");
            goto cleanup;
        }
    }
    wolfSSL_SESSION_free(sess);
    }

    printf("=== session done ===\n");
    {   /* picolibc's sbrk only grows, so the break is the heap high-water mark */
        extern char __heap_start[];
        printf("  heap high-water: %lu bytes\n", (unsigned long)((char *)sbrk(0) - __heap_start));
    }
    dtls_prof_dump();

cleanup:
    wolfSSL_CTX_free(ctx);
    wolfSSL_Cleanup();

    while (1)
        udp_service();
    return 0;
}
