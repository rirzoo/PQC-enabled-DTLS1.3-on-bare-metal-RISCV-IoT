/*
 * gen_mldsa_cert.c - generate a self-signed ML-DSA-44 (Dilithium2) identity
 * (certificate + private key) for the DTLS 1.3 mutual-auth demo. One tool mints
 * either the server or the client identity, selected by the <role> argument.
 *
 * OpenSSL 3.2 cannot mint ML-DSA certs (needs 3.5+/an OQS provider), so cert
 * generation uses wolfCrypt from host/wolfssl, which must be built with
 * --enable-dilithium --enable-certgen --enable-keygen. Driven by
 * scripts/gen_certs.sh (which also regenerates boot/certs.h + boot/client_certs.h).
 *
 * Usage: gen_mldsa_cert <certs_dir> [role] [cn] [44|65|87] [issuer]
 *   role defaults to "server"; cn defaults to a per-role value.
 *   issuer (N3, PKI chain): path prefix of the signing CA, i.e. <issuer>-cert.der and
 *   <issuer>-key.der (same ML-DSA level). Without it the cert is self-signed. Roles "ca"
 *   and "int" get a CA cert (basicConstraints CA + keyUsage keyCertSign,cRLSign; wolfSSL
 *   rejects a non-root CA without keyCertSign, so host wolfSSL needs --enable-certext);
 *   server/client a leaf.
 *   writes <certs_dir>/<role>-key.pem   (PKCS#8 ML-DSA-44 private key)
 *          <certs_dir>/<role>-key.der   (same key, DER; embedded in firmware for client)
 *          <certs_dir>/<role>-cert.pem  (self-signed cert)
 *          <certs_dir>/<role>-cert.der  (same cert, DER; embedded in firmware)
 *          <certs_dir>/<role>-rpk.der   (SubjectPublicKeyInfo, RFC 7250 raw public key)
 */
#include <wolfssl/options.h>
#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/wolfcrypt/dilithium.h>
#include <wolfssl/wolfcrypt/asn_public.h>
#include <wolfssl/wolfcrypt/random.h>
#include <wolfssl/wolfcrypt/error-crypt.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define ORG         "PQC-DTLS-Demo"
#define VALID_DAYS  3650

/* ML-DSA-87 cert: 2.6 KB pubkey + 4.6 KB sig; private key DER up to ~7.5 KB. */
#define DER_BUF_SZ  16384
#define PEM_BUF_SZ  32768

static int read_bytes(const char *path, unsigned char *buf, int max)
{
    FILE *f = fopen(path, "rb");
    if (!f) { fprintf(stderr, "open %s failed\n", path); return -1; }
    int n = (int)fread(buf, 1, (size_t)max, f);
    fclose(f);
    return n;
}

static int write_bytes(const char *path, const unsigned char *buf, int len)
{
    FILE *f = fopen(path, "wb");
    if (!f) { fprintf(stderr, "open %s failed\n", path); return -1; }
    if (fwrite(buf, 1, (size_t)len, f) != (size_t)len) {
        fprintf(stderr, "write %s failed\n", path); fclose(f); return -1;
    }
    fclose(f);
    printf("  wrote %s (%d bytes)\n", path, len);
    return 0;
}

int main(int argc, char **argv)
{
    const char *dir  = (argc > 1) ? argv[1] : "host/certs";
    const char *role = (argc > 2) ? argv[2] : "server";
    /* Default CN per role: server identity = its IP, client identity = a name. */
    const char *cn   = (argc > 3) ? argv[3]
                     : (strcmp(role, "client") == 0 ? "riscv-client" : "192.168.1.100");
    /* argv[4] = ML-DSA parameter set: 44 (default), 65 or 87. */
    int ps = (argc > 4) ? atoi(argv[4]) : 44;
    int level   = ps == 87 ? 5 : ps == 65 ? 3 : 2;
    int sigType = ps == 87 ? CTC_ML_DSA_LEVEL5 : ps == 65 ? CTC_ML_DSA_LEVEL3 : CTC_ML_DSA_LEVEL2;
    int keyType = ps == 87 ? ML_DSA_LEVEL5_TYPE : ps == 65 ? ML_DSA_LEVEL3_TYPE : ML_DSA_LEVEL2_TYPE;
    if (ps != 44 && ps != 65 && ps != 87) {
        fprintf(stderr, "ML-DSA parameter set must be 44, 65 or 87\n"); return 1;
    }
    char path[512];
    dilithium_key key;
    WC_RNG rng;
    Cert cert;
    unsigned char der[DER_BUF_SZ];
    unsigned char pem[PEM_BUF_SZ];
    int ret, derSz, pemSz;
    int rc = 1;

    if ((ret = wc_InitRng(&rng)) != 0) {
        fprintf(stderr, "wc_InitRng: %d\n", ret); return 1;
    }
    if ((ret = wc_dilithium_init(&key)) != 0) {
        fprintf(stderr, "wc_dilithium_init: %d\n", ret); goto out_rng;
    }
    if ((ret = wc_dilithium_set_level(&key, level)) != 0) {
        fprintf(stderr, "wc_dilithium_set_level: %d\n", ret); goto out_key;
    }
    printf("Generating ML-DSA-%d key pair...\n", ps);
    if ((ret = wc_dilithium_make_key(&key, &rng)) != 0) {
        fprintf(stderr, "wc_dilithium_make_key: %d\n", ret); goto out_key;
    }

    /* ---- private key -> PKCS#8 DER -> PEM (BEGIN PRIVATE KEY) ---- */
    derSz = wc_Dilithium_PrivateKeyToDer(&key, der, sizeof(der));
    if (derSz < 0) {
        fprintf(stderr, "wc_Dilithium_PrivateKeyToDer: %d\n", derSz); goto out_key;
    }
    /* DER form too: the firmware embeds the client key via use_PrivateKey_buffer
     * (WOLFSSL_FILETYPE_ASN1), so it needs the raw DER, not PEM. */
    snprintf(path, sizeof(path), "%s/%s-key.der", dir, role);
    if (write_bytes(path, der, derSz) != 0) goto out_key;
    pemSz = wc_DerToPem(der, (word32)derSz, pem, sizeof(pem), PKCS8_PRIVATEKEY_TYPE);
    if (pemSz < 0) {
        fprintf(stderr, "wc_DerToPem(key): %d\n", pemSz); goto out_key;
    }
    snprintf(path, sizeof(path), "%s/%s-key.pem", dir, role);
    if (write_bytes(path, pem, pemSz) != 0) goto out_key;

    /* ---- raw public key (RFC 7250 RPK): SubjectPublicKeyInfo DER, N3 comparison ---- */
    derSz = wc_Dilithium_PublicKeyToDer(&key, der, sizeof(der), 1);
    if (derSz < 0) {
        fprintf(stderr, "wc_Dilithium_PublicKeyToDer: %d\n", derSz); goto out_key;
    }
    snprintf(path, sizeof(path), "%s/%s-rpk.der", dir, role);
    if (write_bytes(path, der, derSz) != 0) goto out_key;

    /* ---- cert: self-signed, or signed by <issuer> (PKI chain, N3) ---- */
    const char *issuer = (argc > 5) ? argv[5] : NULL;
    int isCaRole = strcmp(role, "ca") == 0 || strcmp(role, "int") == 0;
    dilithium_key issuerKey;
    dilithium_key *signKey = &key;
    if ((ret = wc_InitCert(&cert)) != 0) {
        fprintf(stderr, "wc_InitCert: %d\n", ret); goto out_key;
    }
    strncpy(cert.subject.country,  "US",  CTC_NAME_SIZE - 1);
    strncpy(cert.subject.org,      ORG,   CTC_NAME_SIZE - 1);
    strncpy(cert.subject.commonName, cn,  CTC_NAME_SIZE - 1);
    cert.sigType    = sigType;
    cert.daysValid  = VALID_DAYS;
    if (isCaRole && (ret = wc_SetKeyUsage(&cert, "keyCertSign,cRLSign")) != 0) {
        fprintf(stderr, "wc_SetKeyUsage: %d\n", ret); goto out_key;
    }
    if (issuer == NULL) {
        cert.selfSigned = 1;
        cert.isCA       = 1;                /* self-signed -> loaded directly as peer trust anchor */
    }
    else {
        unsigned char idr[DER_BUF_SZ];
        word32 idx = 0;
        int n;
        cert.isCA = isCaRole;
        snprintf(path, sizeof(path), "%s-cert.der", issuer);
        if ((n = read_bytes(path, idr, sizeof(idr))) <= 0) goto out_key;
        if ((ret = wc_SetIssuerBuffer(&cert, idr, n)) != 0) {
            fprintf(stderr, "wc_SetIssuerBuffer: %d\n", ret); goto out_key;
        }
        snprintf(path, sizeof(path), "%s-key.der", issuer);
        if ((n = read_bytes(path, idr, sizeof(idr))) <= 0) goto out_key;
        if (wc_dilithium_init(&issuerKey) != 0 || wc_dilithium_set_level(&issuerKey, level) != 0 ||
            (ret = wc_Dilithium_PrivateKeyDecode(idr, &idx, &issuerKey, (word32)n)) != 0) {
            fprintf(stderr, "issuer key %s: %d\n", path, ret); goto out_key;
        }
        signKey = &issuerKey;
    }

    printf("Building ML-DSA-%d %s cert (CN=%s, %s)...\n", ps, role, cn,
           issuer ? issuer : "self-signed");
    derSz = wc_MakeCert_ex(&cert, der, sizeof(der), keyType, &key, &rng);
    if (derSz < 0) {
        fprintf(stderr, "wc_MakeCert_ex: %d\n", derSz); goto out_key;
    }
    derSz = wc_SignCert_ex(cert.bodySz, cert.sigType, der, sizeof(der),
                           keyType, signKey, &rng);
    if (signKey != &key)
        wc_dilithium_free(&issuerKey);
    if (derSz < 0) {
        fprintf(stderr, "wc_SignCert_ex: %d\n", derSz); goto out_key;
    }

    snprintf(path, sizeof(path), "%s/%s-cert.der", dir, role);
    if (write_bytes(path, der, derSz) != 0) goto out_key;

    pemSz = wc_DerToPem(der, (word32)derSz, pem, sizeof(pem), CERT_TYPE);
    if (pemSz < 0) {
        fprintf(stderr, "wc_DerToPem(cert): %d\n", pemSz); goto out_key;
    }
    snprintf(path, sizeof(path), "%s/%s-cert.pem", dir, role);
    if (write_bytes(path, pem, pemSz) != 0) goto out_key;

    printf("ML-DSA-%d %s cert/key generation complete.\n", ps, role);
    rc = 0;

out_key:
    wc_dilithium_free(&key);
out_rng:
    wc_FreeRng(&rng);
    return rc;
}
