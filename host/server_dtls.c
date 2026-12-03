/*
 * Minimal PQC-DTLS 1.3 server (host side) for the RISC-V firmware demo.
 *
 *   - DTLS 1.3 over UDP, bound to 192.168.1.100:11111
 *   - ML-KEM-512 post-quantum key exchange (client selects the group)
 *   - PQ MUTUAL auth: server presents a self-signed ML-DSA-44 (Dilithium2) cert
 *     AND requires + verifies the client's own self-signed ML-DSA-44 cert
 *   - Echoes one application-data message back to the client
 *
 * Build (against the in-tree wolfSSL built with --enable-dtls13
 * --enable-dtls-frag-ch --enable-mlkem --enable-experimental):
 *   gcc server_dtls.c -I wolfssl -L wolfssl/src/.libs -lwolfssl -o server_dtls
 *   LD_LIBRARY_PATH=wolfssl/src/.libs ./server_dtls
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <time.h>
#include <sys/socket.h>
#include <arpa/inet.h>

#include <wolfssl/options.h>
#include <wolfssl/ssl.h>
#include <wolfssl/wolfio.h>          /* WOLFSSL_CBIO_ERR_*, wolfSSL_CTX_SetIOSend */

#define LISTEN_IP    "192.168.1.100"
#define LISTEN_PORT  11111
#define CERT_FILE       "certs/server-cert.pem"
#define KEY_FILE        "certs/server-key.pem"
#define CLIENT_CA_FILE  "certs/client-cert.pem"  /* trust anchor for the client's self-signed cert */

#ifdef HAVE_RPK
/* N3 RPK comparison (RFC 7250): wolfSSL accepts any raw public key, so the app pins
 * it. Needs WOLFSSL_ALWAYS_VERIFY_CB so the callback runs on the peer's leaf entry;
 * store->certs[0] is that entry's DER (the client's SubjectPublicKeyInfo). */
static unsigned char g_pin[8192];
static long g_pin_len;
static int rpk_pin_cb(int preverify, WOLFSSL_X509_STORE_CTX *st)
{
    (void)preverify;
    return st->totalCerts > 0 && (long)st->certs[0].length == g_pin_len &&
           memcmp(st->certs[0].buffer, g_pin, (size_t)g_pin_len) == 0;
}
#endif

/*
 * Paced DTLS send. The RISC-V client runs in a ~1 MHz Verilator sim and its
 * liteeth MAC has only a couple of hardware RX slots. wolfSSL flushes an entire
 * handshake flight (ServerHello, EncryptedExtensions, Certificate, CertVerify,
 * Finished) as a burst of datagrams within a fraction of a millisecond; the slow
 * client, busy in ML-KEM/cert crypto, cannot drain the MAC in time, so the tail
 * of each burst (notably the 66-byte Finished record) is dropped in hardware and
 * the handshake never completes. Spacing the datagrams gave the client time to
 * drain each one. Delay is tunable via DTLS_PACE_US (microseconds) so it can be
 * adjusted without recompiling. See PROGRESS.md B6.
 *
 * DEFAULT = 0 (no pacing): the production client now uses interrupt-driven RX
 * (boot/Makefile DTLS_RX_IRQ=1, benchmark cell B1), whose ISR drains the MAC even
 * mid-crypto, so pacing is no longer needed and only inflates latency. Set
 * DTLS_PACE_US=25000 to reproduce the polled comparison cells (A1/A2), which still
 * depend on it. See BENCHMARKS.md § ML-DSA-44.
 */
static long g_pace_us = 0;   /* default: no pacing (interrupt-RX client drains in the ISR) */

static int PacedSend(WOLFSSL *ssl, char *buf, int sz, void *ctx)
{
    /* Delegate to wolfSSL's own DTLS sender: for DTLS the write context is a
     * WOLFSSL_DTLS_CTX struct (peer sockaddr + rfd/wfd), NOT a bare int fd, so
     * we must not touch it ourselves. EmbedSendTo does the sendto() correctly;
     * we only add the inter-datagram delay afterwards. */
    int sent = EmbedSendTo(ssl, buf, sz, ctx);
    if (sent > 0 && g_pace_us > 0) {
        struct timespec ts = { g_pace_us / 1000000L,
                               (g_pace_us % 1000000L) * 1000L };
        nanosleep(&ts, NULL);
    }
    return sent;
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);   /* unbuffered: logs survive kill */

    const char *pace_env = getenv("DTLS_PACE_US");
    if (pace_env)
        g_pace_us = strtol(pace_env, NULL, 10);

    /* DTLS_TIMEOUT_INIT (seconds): initial retransmit timeout, wolfSSL default 1 s.
     * The server's timers run on wall-clock time, but the Verilator client runs
     * ~50x slower than a 100 MHz part, so 1 s of wall clock is only ~20 ms of
     * device time and the server resends whole flights the client is still
     * processing. scripts/sim_run.sh sets this to scale the RTO back to ~1 s of
     * device time. Unset = stock wolfSSL behaviour. */
    const char *rto_env = getenv("DTLS_TIMEOUT_INIT");
    int rto_init = rto_env ? atoi(rto_env) : 0;
    if (rto_init > 0)
        printf("(initial retransmit timeout: %d s)\n", rto_init);

    /* DTLS_NO_HRR_ON_RESUME=1: skip the HelloRetryRequest cookie round trip when the
     * ClientHello carries a valid resumption PSK (wolfSSL built with
     * WOLFSSL_DTLS13_NO_HRR_ON_RESUME). Full handshakes keep the cookie. */
    const char *nohrr_env = getenv("DTLS_NO_HRR_ON_RESUME");
    int no_hrr_on_resume = nohrr_env && atoi(nohrr_env);
    if (no_hrr_on_resume)
        printf("(no HRR cookie on resumption)\n");

    const char *listen_ip = (argc > 1) ? argv[1] : LISTEN_IP;

    int sockfd = socket(AF_INET, SOCK_DGRAM, 0);
    if (sockfd < 0) { perror("socket"); return 1; }

    int on = 1;
    setsockopt(sockfd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family      = AF_INET;
    addr.sin_addr.s_addr = inet_addr(listen_ip);
    addr.sin_port        = htons(LISTEN_PORT);
    if (bind(sockfd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        perror("bind"); return 1;
    }
    printf("PQC-DTLS 1.3 server listening on %s:%d\n", listen_ip, LISTEN_PORT);

    wolfSSL_Init();
    /* wolfSSL_Debugging_ON(); */

    WOLFSSL_CTX *ctx = wolfSSL_CTX_new(wolfDTLSv1_3_server_method());
    if (!ctx) { fprintf(stderr, "CTX_new failed\n"); return 1; }

    /* Pace handshake-flight datagrams so the slow sim client can keep up. */
    wolfSSL_CTX_SetIOSend(ctx, PacedSend);
    printf("(flight pacing: %ld us between datagrams)\n", g_pace_us);

    /* DTLS_CERT_DIR selects the server identity, e.g. certs/mldsa65 or certs/mldsa87
     * (scripts/gen_certs.sh); default certs/ = ML-DSA-44. The client trust anchor
     * comes from the same directory, so both identities are at one level. */
    char cert_file[256] = CERT_FILE, key_file[256] = KEY_FILE, ca_file[256] = CLIENT_CA_FILE;
    const char *cert_dir = getenv("DTLS_CERT_DIR");
    if (cert_dir) {
        snprintf(cert_file, sizeof(cert_file), "%s/server-cert.pem", cert_dir);
        snprintf(key_file, sizeof(key_file), "%s/server-key.pem", cert_dir);
        snprintf(ca_file, sizeof(ca_file), "%s/client-cert.pem", cert_dir);
        /* N3 PKI layout (scripts/gen_certs.sh pki): send leaf + intermediate, trust the root. */
        char p[256];
        snprintf(p, sizeof(p), "%s/server-chain.pem", cert_dir);
        if (access(p, R_OK) == 0) memcpy(cert_file, p, sizeof(p));
        snprintf(p, sizeof(p), "%s/ca-cert.pem", cert_dir);
        if (access(p, R_OK) == 0) memcpy(ca_file, p, sizeof(p));
    }
    const char *dsa = !cert_dir ? "44" : strstr(cert_dir, "87") ? "87" : strstr(cert_dir, "65") ? "65" : "44";
    int rpk = 0;
#ifdef HAVE_RPK
    /* N3 RPK layout (certs/rpkNN): present server-rpk.der, pin client-rpk.der. */
    char rpk_file[256];
    snprintf(rpk_file, sizeof(rpk_file), "%s/server-rpk.der", cert_dir ? cert_dir : "certs");
    if (access(rpk_file, R_OK) == 0) {
        char ctype[] = { WOLFSSL_CERT_TYPE_RPK };
        char pin_file[256];
        snprintf(pin_file, sizeof(pin_file), "%s/client-rpk.der", cert_dir);
        FILE *f = fopen(pin_file, "rb");
        g_pin_len = f ? (long)fread(g_pin, 1, sizeof(g_pin), f) : 0;
        if (f) fclose(f);
        if (g_pin_len <= 0 ||
            wolfSSL_CTX_set_server_cert_type(ctx, ctype, 1) != WOLFSSL_SUCCESS ||
            wolfSSL_CTX_set_client_cert_type(ctx, ctype, 1) != WOLFSSL_SUCCESS ||
            wolfSSL_CTX_use_certificate_file(ctx, rpk_file, WOLFSSL_FILETYPE_ASN1)
                != WOLFSSL_SUCCESS) {
            fprintf(stderr, "RPK setup (%s, %s) failed\n", rpk_file, pin_file); return 1;
        }
        rpk = 1;
        printf("(server identity: raw public key %s; pinned client key %s)\n", rpk_file, pin_file);
    }
#endif
    if (!rpk) printf("(server identity: %s)\n", cert_file);
    if (!rpk && wolfSSL_CTX_use_certificate_chain_file(ctx, cert_file)
            != WOLFSSL_SUCCESS) {
        fprintf(stderr, "load cert %s failed\n", cert_file); return 1;
    }
    if (wolfSSL_CTX_use_PrivateKey_file(ctx, key_file, WOLFSSL_FILETYPE_PEM)
            != WOLFSSL_SUCCESS) {
        fprintf(stderr, "load key %s failed\n", key_file); return 1;
    }

    /* Mutual auth (opt-in, DTLS_MUTUAL=1; pair with firmware MUTUAL_AUTH=1): trust
     * the client's self-signed ML-DSA cert and REQUIRE the client to present a
     * cert (send a CertificateRequest, fail if none arrives). Default = server-auth
     * only, the production configuration. */
    const char *mutual_env = getenv("DTLS_MUTUAL");
    int mutual = (mutual_env && atoi(mutual_env) != 0);
#ifdef HAVE_RPK
    if (mutual && rpk) {
        wolfSSL_CTX_set_verify(ctx,
            WOLFSSL_VERIFY_PEER | WOLFSSL_VERIFY_FAIL_IF_NO_PEER_CERT, rpk_pin_cb);
        printf("(mutual auth: requiring the pinned client raw public key)\n");
    } else
#endif
    if (mutual) {
        if (wolfSSL_CTX_load_verify_locations(ctx, ca_file, NULL)
                != WOLFSSL_SUCCESS) {
            fprintf(stderr, "load client CA %s failed\n", ca_file); return 1;
        }
        wolfSSL_CTX_set_verify(ctx,
            WOLFSSL_VERIFY_PEER | WOLFSSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
        printf("(mutual auth: requiring client ML-DSA cert, trust anchor %s)\n",
               ca_file);
    } else {
        wolfSSL_CTX_set_verify(ctx, WOLFSSL_VERIFY_NONE, NULL);
        printf("(server-auth only; set DTLS_MUTUAL=1 for mutual auth)\n");
    }

    for (;;) {
        /* Peek the first datagram to learn the client, then connect the socket
         * to it so wolfSSL's default IO talks only to this peer. */
        struct sockaddr_in peer;
        socklen_t peerlen = sizeof(peer);
        unsigned char b[1];
        if (recvfrom(sockfd, b, sizeof(b), MSG_PEEK,
                     (struct sockaddr *)&peer, &peerlen) < 0) {
            perror("recvfrom(peek)"); continue;
        }
        printf("Client hello from %s:%d\n",
               inet_ntoa(peer.sin_addr), ntohs(peer.sin_port));

        if (connect(sockfd, (struct sockaddr *)&peer, peerlen) != 0) {
            perror("connect"); continue;
        }

        WOLFSSL *ssl = wolfSSL_new(ctx);
        if (!ssl) { fprintf(stderr, "SSL_new failed\n"); break; }
        wolfSSL_set_fd(ssl, sockfd);
        if (rto_init > 0 && wolfSSL_dtls_set_timeout_init(ssl, rto_init) != WOLFSSL_SUCCESS)
            fprintf(stderr, "dtls_set_timeout_init(%d) failed (max is 64 s)\n", rto_init);
        if (no_hrr_on_resume)
            wolfSSL_dtls13_no_hrr_on_resume(ssl, 1);
        /* N12: with the cookie added, the second ClientHello of ML-KEM-768/1024 needs
         * two datagrams. Accept a fragmented ClientHello once it carries a valid cookie
         * (WOLFSSL_DTLS_CH_FRAG); the first one must still fit one datagram. */
        wolfSSL_dtls13_allow_ch_frag(ssl, 1);

        if (wolfSSL_accept(ssl) != WOLFSSL_SUCCESS) {
            int err = wolfSSL_get_error(ssl, 0);
            char es[80];
            fprintf(stderr, "accept failed: err %d (%s)\n",
                    err, wolfSSL_ERR_error_string(err, es));
        } else {
            printf("*** DTLS 1.3 handshake complete ***\n");
            printf("  version: %s\n", wolfSSL_get_version(ssl));
            printf("  cipher : %s\n", wolfSSL_get_cipher(ssl));
            printf("  group  : %s\n", wolfSSL_get_curve_name(ssl));
            printf("  resumed: %s\n", wolfSSL_session_reused(ssl) ? "yes" : "no");

            /* Mutual auth confirmation: the CTX is configured with
             * WOLFSSL_VERIFY_PEER | WOLFSSL_VERIFY_FAIL_IF_NO_PEER_CERT, so
             * wolfSSL_accept() can only succeed if the client presented a cert
             * that verified against ca_file. Reaching here is the proof. */
            if (mutual)
                printf("  client auth: verified ML-DSA-%s client %s (mutual auth)\n", dsa,
                       rpk ? "raw public key (pinned)" : "cert");

            char buf[256];
            int n = wolfSSL_read(ssl, buf, sizeof(buf) - 1);
            if (n > 0) {
                buf[n] = '\0';
                printf("  client says: %s\n", buf);
            }
            const char *reply = "Hello from PQC-DTLS 1.3 Linux server!";
            wolfSSL_write(ssl, reply, (int)strlen(reply));
            printf("  replied; session done\n");
        }

        wolfSSL_shutdown(ssl);
        wolfSSL_free(ssl);

        /* Un-connect the socket so we can serve the next client. */
        struct sockaddr_in unspec;
        memset(&unspec, 0, sizeof(unspec));
        unspec.sin_family = AF_UNSPEC;
        connect(sockfd, (struct sockaddr *)&unspec, sizeof(unspec));
    }

    wolfSSL_CTX_free(ctx);
    wolfSSL_Cleanup();
    close(sockfd);
    return 0;
}
