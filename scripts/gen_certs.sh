#!/usr/bin/env bash
# Regenerate the self-signed ML-DSA-44 (Dilithium2) identities and the firmware's
# embedded DER material for PQ MUTUAL authentication:
#   - server identity  -> host/certs/server-* + boot/certs.h (trust anchor the client verifies)
#   - client identity  -> host/certs/client-* + boot/client_certs.h (cert + key the firmware
#                         presents and signs its CertificateVerify with)
#
# OpenSSL cannot mint ML-DSA certs here (3.2, no OQS provider), so this compiles
# and runs scripts/gen_mldsa_cert.c against host/wolfssl (which must be built with
# --enable-dilithium --enable-certgen --enable-keygen).
#
# Private keys are gitignored (host/certs/*-key.pem, *-key.der) and never touched
# by git. boot/client_certs.h embeds the client PRIVATE key (demo posture only,
# not secure key storage) so it is gitignored too; the public certs/DER and
# boot/certs.h are tracked and must be regenerated together whenever a key changes.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
certs_dir="$repo_root/host/certs"
wolfssl_dir="$repo_root/host/wolfssl"
libdir="$wolfssl_dir/src/.libs"
tool_src="$repo_root/scripts/gen_mldsa_cert.c"
tool_bin="$repo_root/scripts/gen_mldsa_cert"

mkdir -p "$certs_dir"

if [ ! -f "$libdir/libwolfssl.so" ]; then
  echo "ERROR: $libdir/libwolfssl.so not found." >&2
  echo "Build host wolfSSL first (--enable-dilithium --enable-certgen --enable-keygen)." >&2
  exit 1
fi

echo "Compiling ML-DSA cert tool..."
gcc -O2 -Wall -o "$tool_bin" "$tool_src" \
  -I"$wolfssl_dir" -L"$libdir" -lwolfssl -Wl,-rpath,"$libdir"

echo "Generating ML-DSA-44 server identity..."
( cd "$repo_root" && "$tool_bin" "$certs_dir" server "192.168.1.100" )
echo "Generating ML-DSA-44 client identity..."
( cd "$repo_root" && "$tool_bin" "$certs_dir" client "riscv-client" )

# --- boot/certs.h : server cert DER (trust anchor the firmware verifies) ---
{
  echo "/* Auto-generated from host/certs/server-cert.der (self-signed ML-DSA-44"
  echo " * / Dilithium2, CN=192.168.1.100). Embedded into the firmware as the trusted"
  echo " * CA so the DTLS client can post-quantum-authenticate the server."
  echo " * Regenerate: scripts/gen_certs.sh */"
  echo "#ifndef CERTS_H"
  echo "#define CERTS_H"
  echo
  xxd -i -n server_cert_der "$certs_dir/server-cert.der"
  echo
  echo "#endif /* CERTS_H */"
} > "$repo_root/boot/certs.h"

# --- boot/client_certs.h : client cert DER + client PRIVATE key DER ---
# The firmware presents this cert and signs its CertificateVerify with this key
# (mutual auth). Contains a private key -> gitignored, demo posture only.
{
  echo "/* Auto-generated from host/certs/client-cert.der + client-key.der"
  echo " * (self-signed ML-DSA-44 / Dilithium2, CN=riscv-client). Embedded into the"
  echo " * firmware as the CLIENT identity for PQ mutual auth: the client presents"
  echo " * client_cert_der and signs its CertificateVerify with client_key_der."
  echo " * SECURITY: embedding a private key in the firmware image is a demo posture,"
  echo " * NOT secure key storage. This header is gitignored."
  echo " * Regenerate: scripts/gen_certs.sh */"
  echo "#ifndef CLIENT_CERTS_H"
  echo "#define CLIENT_CERTS_H"
  echo
  xxd -i -n client_cert_der "$certs_dir/client-cert.der"
  echo
  xxd -i -n client_key_der "$certs_dir/client-key.der"
  echo
  echo "#endif /* CLIENT_CERTS_H */"
} > "$repo_root/boot/client_certs.h"

echo "Regenerated:"
echo "  $certs_dir/server-{key.pem,key.der,cert.pem,cert.der}  (key: private, gitignored)"
echo "  $certs_dir/client-{key.pem,key.der,cert.pem,cert.der}  (key: private, gitignored)"
echo "  $repo_root/boot/certs.h          (server trust anchor, tracked)"
echo "  $repo_root/boot/client_certs.h   (client cert + PRIVATE key, gitignored)"

# --- Higher NIST levels (ROADMAP N12 security-level matrix) ---
# host/certs/mldsa65|87/{server,client}-* (server: DTLS_CERT_DIR=certs/mldsa65),
# boot/certs_mldsa65|87.h and boot/client_certs_mldsa65|87.h (gitignored: private key)
# (firmware: make DSA=65|87). The ML-DSA-44 files above stay
# the production default. Private keys under host/certs/ stay gitignored.
for ps in 65 87; do
  mkdir -p "$certs_dir/mldsa$ps"
  echo "Generating ML-DSA-$ps server identity..."
  ( cd "$repo_root" && "$tool_bin" "$certs_dir/mldsa$ps" server "192.168.1.100" "$ps" )
  {
    echo "/* Auto-generated from host/certs/mldsa$ps/server-cert.der (self-signed ML-DSA-$ps,"
    echo " * CN=192.168.1.100): trust anchor for make DSA=$ps. Regenerate: scripts/gen_certs.sh */"
    echo "#ifndef CERTS_H"
    echo "#define CERTS_H"
    xxd -i -n server_cert_der "$certs_dir/mldsa$ps/server-cert.der"
    echo "#endif /* CERTS_H */"
  } > "$repo_root/boot/certs_mldsa$ps.h"
  echo "Generating ML-DSA-$ps client identity..."
  ( cd "$repo_root" && "$tool_bin" "$certs_dir/mldsa$ps" client "riscv-client" "$ps" )
  {
    echo "/* Auto-generated from host/certs/mldsa$ps/client-{cert,key}.der (ML-DSA-$ps client"
    echo " * identity for make DSA=$ps). Contains a PRIVATE key: gitignored, demo posture only."
    echo " * Regenerate: scripts/gen_certs.sh */"
    echo "#ifndef CLIENT_CERTS_H"
    echo "#define CLIENT_CERTS_H"
    xxd -i -n client_cert_der "$certs_dir/mldsa$ps/client-cert.der"
    xxd -i -n client_key_der "$certs_dir/mldsa$ps/client-key.der"
    echo "#endif /* CLIENT_CERTS_H */"
  } > "$repo_root/boot/client_certs_mldsa$ps.h"
done
chmod 600 "$certs_dir"/*-key.* "$certs_dir"/mldsa*/*-key.* 2>/dev/null || true

# --- PKI chain (ROADMAP N3: realistic CA cost) ---
# Per level: root CA (self-signed) -> intermediate CA -> server and client leaves, all
# ML-DSA-<level>, in host/certs/pki<level>/. The server sends leaf + intermediate
# (server-chain.pem) and trusts only the root for client certs (ca-cert.pem); the
# firmware (make PKI=1 DSA=<level>) trusts only the root (boot/certs_pki<level>.h) and
# presents leaf + intermediate (boot/client_certs_pki<level>.h, gitignored: private key).
# Intermediate CAs need keyUsage keyCertSign, so host wolfSSL needs --enable-certext.
for ps in 44 65 87; do
  d="$certs_dir/pki$ps"; mkdir -p "$d"
  echo "Generating ML-DSA-$ps PKI chain in $d..."
  ( cd "$repo_root" && "$tool_bin" "$d" ca  "PQC-DTLS-Root-CA" "$ps" \
    && "$tool_bin" "$d" int "PQC-DTLS-Intermediate-CA" "$ps" "$d/ca" \
    && "$tool_bin" "$d" server "192.168.1.100" "$ps" "$d/int" \
    && "$tool_bin" "$d" client "riscv-client" "$ps" "$d/int" ) > /dev/null
  cat "$d/server-cert.pem" "$d/int-cert.pem" > "$d/server-chain.pem"
  cat "$d/client-cert.pem" "$d/int-cert.pem" > "$d/client-chain.pem"
  cat "$d/client-cert.der" "$d/int-cert.der" > "$d/client-chain.der"
  {
    echo "/* Auto-generated: ML-DSA-$ps root CA (host/certs/pki$ps/ca-cert.der), the only trust"
    echo " * anchor for make PKI=1 DSA=$ps. Regenerate: scripts/gen_certs.sh */"
    echo "#ifndef CERTS_H"
    echo "#define CERTS_H"
    xxd -i -n server_cert_der "$d/ca-cert.der"
    echo "#endif /* CERTS_H */"
  } > "$repo_root/boot/certs_pki$ps.h"
  {
    echo "/* Auto-generated: ML-DSA-$ps client leaf + intermediate CA (DER chain) and the leaf's"
    echo " * PRIVATE key, for make PKI=1 DSA=$ps. Gitignored, demo posture only."
    echo " * Regenerate: scripts/gen_certs.sh */"
    echo "#ifndef CLIENT_CERTS_H"
    echo "#define CLIENT_CERTS_H"
    xxd -i -n client_cert_der "$d/client-chain.der"
    xxd -i -n client_key_der "$d/client-key.der"
    echo "#endif /* CLIENT_CERTS_H */"
  } > "$repo_root/boot/client_certs_pki$ps.h"
done
chmod 600 "$certs_dir"/pki*/*-key.* 2>/dev/null || true

# --- Raw public keys (RFC 7250; ROADMAP N3 constrained-profile comparison) ---
# Per level: server and client ML-DSA keys with no certificate, in host/certs/rpk<level>/.
# Each side presents its SubjectPublicKeyInfo (<role>-rpk.der) and pins the other's.
# boot/certs_rpk<level>.h holds the pinned server key, boot/client_certs_rpk<level>.h
# the client's own key pair (gitignored). Host wolfSSL needs --enable-rpk.
for ps in 44 65 87; do
  d="$certs_dir/rpk$ps"; mkdir -p "$d"
  echo "Generating ML-DSA-$ps raw public keys in $d..."
  ( cd "$repo_root" && "$tool_bin" "$d" server "192.168.1.100" "$ps" \
    && "$tool_bin" "$d" client "riscv-client" "$ps" ) > /dev/null
  {
    echo "/* Auto-generated: pinned ML-DSA-$ps server raw public key (host/certs/rpk$ps/server-rpk.der)"
    echo " * for make RPK=1 DSA=$ps. Regenerate: scripts/gen_certs.sh */"
    echo "#ifndef CERTS_H"
    echo "#define CERTS_H"
    xxd -i -n server_cert_der "$d/server-rpk.der"
    echo "#endif /* CERTS_H */"
  } > "$repo_root/boot/certs_rpk$ps.h"
  {
    echo "/* Auto-generated: ML-DSA-$ps client raw public key and PRIVATE key, for make RPK=1"
    echo " * DSA=$ps. Gitignored, demo posture only. Regenerate: scripts/gen_certs.sh */"
    echo "#ifndef CLIENT_CERTS_H"
    echo "#define CLIENT_CERTS_H"
    xxd -i -n client_cert_der "$d/client-rpk.der"
    xxd -i -n client_key_der "$d/client-key.der"
    echo "#endif /* CLIENT_CERTS_H */"
  } > "$repo_root/boot/client_certs_rpk$ps.h"
done
chmod 600 "$certs_dir"/rpk*/*-key.* 2>/dev/null || true
