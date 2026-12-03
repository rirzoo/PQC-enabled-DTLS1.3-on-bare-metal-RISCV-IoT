/*
 * bench.c - per-operation wolfCrypt cycle counts on the target (CYCLE_BENCH=1).
 * Every number is a timer0 delta (timer0 ticks at sys_clk => exact CPU cycles).
 * #included by main.c when CYCLE_BENCH=1 (shares its embedded cert arrays).
 * Output lines "[bench] <op>,<cycles>" are parsed by scripts/perf_check.py.
 */
#include <stdio.h>
#include <string.h>
#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/ssl.h>
#include <wolfssl/wolfcrypt/random.h>
#include <wolfssl/wolfcrypt/sha256.h>
#include <wolfssl/wolfcrypt/sha3.h>
#include <wolfssl/wolfcrypt/aes.h>
#include <wolfssl/wolfcrypt/mlkem.h>
#include <wolfssl/wolfcrypt/wc_mlkem.h>
#include <wolfssl/wolfcrypt/dilithium.h>
#include <wolfssl/wolfcrypt/chacha20_poly1305.h>
#include <wolfssl/wolfcrypt/sha512.h>
#include "dtls_io.h"
#include CERTS_HEADER
#ifdef RUN_KAT
#define WC_TEST_EXPORT_SUBTESTS     /* declare test.c's (non-static) subtests */
#define WOLFSSL_TEST_SUBROUTINE
#include "wolfcrypt/test/test.h"
#endif
#ifdef DTLS_MUTUAL_AUTH
#include CLIENT_CERTS_HEADER
#endif

int cycle_bench(void);

static uint64_t t0;
#define START()      (t0 = dtls_cycles())
#define STOP(name)   printf("[bench] %s,%lu\n", name, (unsigned long)(dtls_cycles() - t0))

#ifdef RUN_KAT
/* Known-answer tests from wolfCrypt's test.c, on the production crypto config.
 * "[kat] name,ret,cycles"; ret != 0 is a failure (perf_check.py fails on it). */
static void run_kats(void)
{
    static const struct { const char *name; wc_test_ret_t (*fn)(void); } kats[] = {
        { "sha256", sha256_test },   { "hmac_sha256", hmac_sha256_test },
        { "hkdf", hkdf_test },       { "sha3", sha3_test },
        { "shake128", shake128_test }, { "shake256", shake256_test },
        { "chacha", chacha_test },   { "poly1305", poly1305_test },
        { "chacha20_poly1305_aead", chacha20_poly1305_aead_test },
        { "mlkem", mlkem_test },     { "mldsa", dilithium_test },
    };
    for (unsigned i = 0; i < sizeof(kats) / sizeof(kats[0]); i++) {
        START();
        wc_test_ret_t r = kats[i].fn();
        printf("[kat] %s,%ld,%lu\n", kats[i].name, (long)r, (unsigned long)(dtls_cycles() - t0));
    }
}
#endif

static byte buf[4096];

int cycle_bench(void)
{
    WC_RNG rng;
    int ret, i;
    printf("[bench] begin\n");
#ifdef RUN_KAT
    run_kats();
#endif
    if (wc_InitRng(&rng) != 0) { printf("[bench] rng fail\n"); return -1; }
    memset(buf, 0xA5, sizeof(buf));

    /* UART logging cost: one typical [io]-sized line. */
    START(); printf("[io] TX 1400 bytes ... @12345678\n"); STOP("printf_io_line");

    {   /* SHA-256, 1 KiB (transcript hash / HKDF building block) */
        wc_Sha256 sha; byte d[32];
        START(); wc_InitSha256(&sha); wc_Sha256Update(&sha, buf, 1024);
        wc_Sha256Final(&sha, d); STOP("sha256_1KiB");
    }
    {   /* SHA3-256 of empty input = exactly one Keccak-f[1600] permutation */
        wc_Sha3 s3; byte d[32];
        START(); wc_InitSha3_256(&s3, NULL, INVALID_DEVID); wc_Sha3_256_Update(&s3, buf, 0);
        wc_Sha3_256_Final(&s3, d); STOP("keccak_f1600_x1");
        START(); wc_InitSha3_256(&s3, NULL, INVALID_DEVID);
        wc_Sha3_256_Update(&s3, buf, 136 * 10 - 1);      /* 10 blocks */
        wc_Sha3_256_Final(&s3, d); STOP("keccak_f1600_x10");
    }
    {   /* AES-128-GCM encrypt, 1 KiB (record protection) */
        Aes aes; byte key[16] = {0}, iv[12] = {0}, tag[16];
        wc_AesInit(&aes, NULL, INVALID_DEVID);
        START(); wc_AesGcmSetKey(&aes, key, 16); STOP("aesgcm128_setkey");
        START(); wc_AesGcmEncrypt(&aes, buf, buf, 1024, iv, 12, tag, 16, NULL, 0);
        STOP("aesgcm128_enc_1KiB");
        wc_AesFree(&aes);
    }
#if defined(HAVE_CHACHA) && defined(HAVE_POLY1305)
    {   /* ChaCha20-Poly1305 encrypt, 1 KiB (the blog's record cipher) */
        byte key[32] = {0}, iv[12] = {0}, tag[16];
        START(); wc_ChaCha20Poly1305_Encrypt(key, iv, NULL, 0, buf, 1024, buf, tag);
        STOP("chacha20poly1305_enc_1KiB");
    }
#endif
#ifdef WOLFSSL_SHA512
    {   /* SHA-512 1 KiB: cost of the SHA-384/512 transcript hashes */
        wc_Sha512 s5; byte d[64];
        START(); wc_InitSha512(&s5); wc_Sha512Update(&s5, buf, 1024);
        wc_Sha512Final(&s5, d); STOP("sha512_1KiB");
    }
#endif
    {   /* ML-KEM-512: client does keygen (ClientHello) + decap (ServerHello) */
        static MlKemKey k;
        static byte ct[768], ss[32];
        for (i = 0; i < 2; i++) {
            wc_MlKemKey_Init(&k, WC_ML_KEM_512, NULL, INVALID_DEVID);
            START(); ret = wc_MlKemKey_MakeKey(&k, &rng); STOP("mlkem512_keygen");
            START(); ret |= wc_MlKemKey_Encapsulate(&k, ct, ss, &rng); STOP("mlkem512_encap");
            START(); ret |= wc_MlKemKey_Decapsulate(&k, ss, ct, sizeof(ct)); STOP("mlkem512_decap");
            wc_MlKemKey_Free(&k);
            if (ret) printf("[bench] mlkem ret=%d\n", ret);
        }
    }
    {   /* ML-DSA-44 server-cert check = DER parse + 1 ML-DSA verify (the client
         * does this once per handshake; CertificateVerify is a 2nd verify). */
        WOLFSSL_CERT_MANAGER *cm = wolfSSL_CertManagerNew();
        wolfSSL_CertManagerLoadCABuffer(cm, server_cert_der, server_cert_der_len,
                                        WOLFSSL_FILETYPE_ASN1);
        for (i = 0; i < 2; i++) {
            START();
            ret = wolfSSL_CertManagerVerifyBuffer(cm, server_cert_der, server_cert_der_len,
                                                  WOLFSSL_FILETYPE_ASN1);
            STOP("mldsa44_cert_verify");
            if (ret != WOLFSSL_SUCCESS) printf("[bench] cert verify ret=%d\n", ret);
        }
        wolfSSL_CertManagerFree(cm);
    }
#ifdef DTLS_MUTUAL_AUTH
    {   /* Mutual-auth cost: client signs CertificateVerify (rejection sampling ->
         * variable time, so several samples). Then raw verify of the same sig. */
        static dilithium_key dk;
        static byte sig[4627];                   /* ML-DSA-87 signature size */
        word32 idx = 0, sigLen;
        int res = 0;
        wc_dilithium_init(&dk);
        wc_dilithium_set_level(&dk, DTLS_DSA == 87 ? WC_ML_DSA_87 :
                                    DTLS_DSA == 65 ? WC_ML_DSA_65 : WC_ML_DSA_44);
        START();
        ret = wc_Dilithium_PrivateKeyDecode(client_key_der, &idx, &dk, client_key_der_len);
        STOP("mldsa44_privkey_decode");
        if (ret) printf("[bench] key decode ret=%d\n", ret);
#ifndef SIGN_SAMPLES
#define SIGN_SAMPLES 5
#endif
#ifdef DILITHIUM_COUNT_ATTEMPTS
        extern word32 wc_dilithium_sign_attempts;
#endif
        for (i = 0; i < SIGN_SAMPLES; i++) {
            sigLen = sizeof(sig);
            buf[0] = (byte)i;                    /* different msg -> different #rejections */
            buf[1] = (byte)(i >> 8);
#ifdef DILITHIUM_COUNT_ATTEMPTS
            word32 a0 = wc_dilithium_sign_attempts;
#endif
            START(); ret = wc_dilithium_sign_msg(buf, 130, sig, &sigLen, &dk, &rng);
            unsigned long c = (unsigned long)(dtls_cycles() - t0);
            if (DTLS_DSA == 44) printf("[bench] mldsa44_sign,%lu\n", c);
#ifdef DILITHIUM_COUNT_ATTEMPTS
            /* "[sign] ML-DSA level,sample,cycles,attempts" (N11 distribution) */
            printf("[sign] %d,%d,%lu,%lu\n", DTLS_DSA, i, c,
                   (unsigned long)(wc_dilithium_sign_attempts - a0));
#endif
            if (ret) printf("[bench] sign ret=%d\n", ret);
        }
        START(); ret = wc_dilithium_verify_msg(sig, sigLen, buf, 130, &res, &dk);
        STOP("mldsa44_verify_raw");
        if (ret || res != 1) printf("[bench] verify ret=%d res=%d\n", ret, res);
        wc_dilithium_free(&dk);
    }
#endif
    wc_FreeRng(&rng);
    printf("[bench] end\n");
    return 0;
}
