BUILD_DIR?=../build/sim

include $(BUILD_DIR)/software/include/generated/variables.mak
include $(SOC_DIRECTORY)/software/common.mak

#Wolf includes

SRCS += $(wildcard wolfcrypt/src/*.c)
SRCS += $(wildcard src/*.c)
OBJECTS  = crt0.o main.o
OBJECTS += dtls_io.o
OBJECTS += $(SRCS:.c=.o)
INC  = -I./wolfssl -I./wolfssl/wolfcrypt -I.

all: boot.bin

%.bin: %.elf
	$(OBJCOPY) -O binary $< $@
ifneq ($(OS),Windows_NT)
	chmod -x $@
endif

vpath %.a $(PACKAGES:%=../%)

# CFLAGS += $(INC) -DWOLFSSL_USER_SETTINGS

CFLAGS += $(INC)
CFLAGS += -DWOLFSSL_USER_SETTINGS
# VexRiscv 'standard' (rv32im) has NO hardware unaligned load/store support and
# the generic LiteX isr() does not emulate the resulting exception, so an
# unaligned access hangs (infinite trap loop). GCC otherwise merges wolfSSL's
# byte-wise c16toa/c32toa writes into a single unaligned sw. -mstrict-align
# forces GCC to only emit naturally-aligned accesses. See PROGRESS.md (B5).
CFLAGS += -mstrict-align

# RX transport strategy (see dtls_io.c). DTLS_RX_IRQ=1 builds the interrupt-driven
# RX path (ethmac ISR drains the MAC during crypto, no server pacing needed);
# 0 keeps the polled path (udp_service in the pump loop + server-side DTLS_PACE_US).
# Requires `make clean` to switch (a CFLAGS change does not rebuild existing .o files).
# DEFAULT = 1 (interrupt RX): the ML-DSA-44 2x2 benchmark selected cell B1 (interrupt
# RX, nrxslots=2, no pacing) as production -- interrupt RX beat poll+pacing at every
# slot count and its latency is independent of slot depth, so the 2-slot config is
# fastest-tier AND cheapest (BENCHMARKS.md, § ML-DSA-44). Build DTLS_RX_IRQ=0 only to
# reproduce the polled comparison cells.
DTLS_RX_IRQ ?= 1
ifeq ($(DTLS_RX_IRQ),1)
CFLAGS += -DDTLS_RX_IRQ
endif

# Measurement / feature knobs (all need `make clean` to switch):
#   MUTUAL_AUTH=1  (default) client presents an ML-DSA-44 cert + signs CertificateVerify,
#                  as the problem statement requires ("full mutual authentication").
#                  Needs boot/client_certs.h (scripts/gen_certs.sh). 0 = server-auth only.
#   PROFILE=1      timer0-IRQ PC sampler, dumped after the session (scripts/prof_report.py)
#   CYCLE_BENCH=1  per-op wolfCrypt cycle bench instead of the handshake (bench.c)
#   OPT=-O2        override the LiteX default -Os
#   XDEFS="-D..."  extra wolfSSL macros for A/B experiments
MUTUAL_AUTH ?= 1
#   SIGN_CACHE=1   (default, with MUTUAL_AUTH) decode the client ML-DSA key once at boot,
#                  which caches matrix A + NTT-form private vectors (≈ 32 KB at ML-DSA-44,
#                  kept for the device's life), and sign CertificateVerify through a crypto
#                  callback: -2.6 M cycles per sign. 0 = wolfSSL decodes the key per handshake.
SIGN_CACHE ?= 1
ifeq ($(MUTUAL_AUTH),1)
ifeq ($(SIGN_CACHE),1)
CFLAGS += -DDTLS_SIGN_CACHE
endif
CFLAGS += -DDTLS_MUTUAL_AUTH
endif
PROFILE ?= 0
ifeq ($(PROFILE),1)
CFLAGS += -DPC_PROFILE
endif
#   KAT=1          wolfCrypt known-answer tests (test.c: NIST ML-KEM/ML-DSA vectors,
#                  SHA-2/3, SHAKE, HKDF, ChaCha20-Poly1305) before the bench; implies CYCLE_BENCH
KAT ?= 0
ifeq ($(KAT),1)
CYCLE_BENCH = 1
CFLAGS += -DRUN_KAT -DNO_MAIN_DRIVER
OBJECTS += wolfcrypt/test/test.o
endif
#   RESUME=0       full handshake only (default 1: full, then resume with the ticket)
#   XDEFS=-DRESUME_PSK_KE  resume with psk_ke (no ML-KEM, no forward secrecy)
RESUME ?= 1
CFLAGS += -DDTLS_RESUME=$(RESUME)
#   HS_REPEAT=N    run the full (+ resumed) handshake N times in one boot (sign-time stats)
HS_REPEAT ?= 1
CFLAGS += -DHS_REPEAT=$(HS_REPEAT)
# Security level (production: KEM=512 DSA=44, as the reference blog's best case).
#   KEM=512|768|1024  ML-KEM key-share group the client offers
#   DSA=44|65|87      ML-DSA server identity the client trusts (boot/certs[_mldsaNN].h) and
#                     client identity it presents (boot/client_certs[_mldsaNN].h;
#                     run the server with DTLS_CERT_DIR=certs/mldsaNN to match)
KEM ?= 512
DSA ?= 44
CFLAGS += -DDTLS_KEM=$(KEM) -DDTLS_KEM_GROUP=WOLFSSL_ML_KEM_$(KEM) -DDTLS_DSA=$(DSA)
#   PKI=1             N3: trust only an ML-DSA root CA (boot/certs_pkiNN.h) and present
#                     client leaf + intermediate (boot/client_certs_pkiNN.h); server
#                     DTLS_CERT_DIR=certs/pkiNN. Default 0: self-signed peer certs pinned.
#   RPK=1             N3 comparison: RFC 7250 raw public keys, no certificates. Presents the
#                     client's SubjectPublicKeyInfo and pins the server's (boot/certs_rpkNN.h);
#                     server DTLS_CERT_DIR=certs/rpkNN (host wolfSSL --enable-rpk).
PKI ?= 0
RPK ?= 0
ifeq ($(PKI),1)
CFLAGS += -DCERTS_HEADER='"certs_pki$(DSA).h"' -DCLIENT_CERTS_HEADER='"client_certs_pki$(DSA).h"'
else ifeq ($(RPK),1)
CFLAGS += -DDTLS_RPK -DHAVE_RPK -DWOLFSSL_ALWAYS_VERIFY_CB
CFLAGS += -DCERTS_HEADER='"certs_rpk$(DSA).h"' -DCLIENT_CERTS_HEADER='"client_certs_rpk$(DSA).h"'
else ifeq ($(DSA),44)
CFLAGS += -DCERTS_HEADER='"certs.h"' -DCLIENT_CERTS_HEADER='"client_certs.h"'
else
CFLAGS += -DCERTS_HEADER='"certs_mldsa$(DSA).h"' -DCLIENT_CERTS_HEADER='"client_certs_mldsa$(DSA).h"'
endif
CYCLE_BENCH ?= 0
ifeq ($(CYCLE_BENCH),1)
CFLAGS += -DCYCLE_BENCH
endif
ifneq ($(OPT),)
CFLAGS += $(OPT)
endif
# Extra -D flags for experiments, e.g. XDEFS="-DGCM_TABLE_4BIT -DWC_NO_CACHE_RESISTANT"
CFLAGS += $(XDEFS)

boot.elf: $(OBJECTS)
	$(CC) $(LDFLAGS) -T linker.ld -N -o $@ \
		$(OBJECTS) \
		$(PACKAGES:%=-L$(BUILD_DIR)/software/%) \
		-Wl,--whole-archive \
		-Wl,--gc-sections \
		-Wl,-Map,$@.map \
		$(LIBS:lib%=-l%)

ifneq ($(OS),Windows_NT)
	chmod -x $@
endif

# pull in dependency info for *existing* .o files
-include $(OBJECTS:.o=.d)

donut.o: CFLAGS   += -w

VPATH = $(BIOS_DIRECTORY):$(BIOS_DIRECTORY)/cmds:$(CPU_DIRECTORY)


%.o: %.cpp
	$(compilexx)

%.o: %.c
	$(compile)

%.o: %.S
	$(assemble)

clean:
	$(RM) $(OBJECTS) boot.elf boot.bin .*~ *~

.PHONY: all clean
