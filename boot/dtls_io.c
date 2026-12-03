/*
 * dtls_io.c - wolfSSL <-> liteeth UDP transport glue. See dtls_io.h.
 */
#include <sys/time.h>
#include <stdio.h>
#include <string.h>
#include <sys/types.h>              /* ssize_t, used by wolfio.h's DTLS typedefs */
#include <generated/csr.h>
#include <generated/soc.h>          /* CONFIG_CLOCK_FREQUENCY, ETHMAC_INTERRUPT */
#include <libliteeth/udp.h>
#include <irq.h>                     /* irq_attach/irq_getmask/irq_setmask */
#include <system.h>                  /* csrr() */

#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/ssl.h>
#include <wolfssl/wolfio.h>          /* WOLFSSL_CBIO_ERR_*, CallbackIO* */

#include "dtls_io.h"

/* ------------------------------------------------------------------ RX ring */
/* Whole-datagram ring. The liteeth callback hands us a pointer into the HW RX
 * slot that is only valid for the duration of the callback, so we copy each
 * datagram out immediately. Single producer (udp_service, in the main loop) and
 * single consumer (recv callback, also main loop) => no locking needed. */
#ifndef DTLS_RX_SLOTS
#define DTLS_RX_SLOTS   16          /* > one server flight (8 datagrams) + retransmits */
#endif
#define DTLS_MAX_DGRAM  1536

/* Word-aligned so dtls_rx_cb can copy whole words; +2 words for the leading offset. */
static uint32_t rx_buf[DTLS_RX_SLOTS][DTLS_MAX_DGRAM / 4 + 2];
static uint16_t rx_len[DTLS_RX_SLOTS];
static uint8_t  rx_off[DTLS_RX_SLOTS];  /* datagram starts this many bytes into rx_buf[i] */
/* With DTLS_RX_IRQ, the producer (dtls_rx_cb, driven from the ethmac ISR) and the
 * consumer (dtls_recv_cb, main loop) run in different contexts. The ring stays
 * SPSC (rx_head only written by the producer, rx_tail only by the consumer), so
 * no lock is needed; the indices are volatile so each side sees the other's
 * updates. In the polled build both run in the main loop and volatile is a no-op. */
static volatile int rx_head;   /* next write slot */
static volatile int rx_tail;   /* next read slot  */

static volatile uint32_t rx_seen, rx_drops;   /* datagrams handed to us / lost to a full ring */

static uint16_t g_local_port;
static uint16_t g_peer_port;

/* liteeth RX callback: copy the datagram into the ring (drop if full). */
static void dtls_rx_cb(uint32_t src_ip, uint16_t src_port, uint16_t dst_port,
                       void *data, uint32_t length)
{
    (void)src_ip; (void)src_port; (void)dst_port;
    int next = (rx_head + 1) % DTLS_RX_SLOTS;
    rx_seen++;
    if (next == rx_tail) {
        rx_drops++;
        return;                      /* ring full: drop (DTLS will retransmit) */
    }
    uint32_t n = length;
    if (n > DTLS_MAX_DGRAM)
        n = DTLS_MAX_DGRAM;
    /* `data` points into the MAC's RX slot, which is UNCACHED and puts the UDP payload
     * at 2 mod 4 (8 preamble + 14 eth + 20 ip + 8 udp). memcpy to an aligned buffer
     * then goes byte-wise: one uncached bus read per byte, ~11.8k cycles per 1.4 KB
     * frame, long enough for the MAC's 2 slots to overflow mid-burst. Copy aligned
     * words instead (4x fewer bus reads) and keep the leading offset. Reading up to
     * 3 bytes past the frame stays inside the 2 KiB slot. */
    uintptr_t a = (uintptr_t)data;
    uint32_t off = a & 3;
    const uint32_t *s = (const uint32_t *)(a - off);
    uint32_t *d = rx_buf[rx_head];
    for (uint32_t i = 0, w = (off + n + 3) / 4; i < w; i++)
        d[i] = s[i];
    rx_off[rx_head] = (uint8_t)off;
    rx_len[rx_head] = (uint16_t)n;
    rx_head = next;
}

/* wolfSSL recv: return exactly one datagram, or WANT_READ if none pending. */
static int dtls_recv_cb(WOLFSSL *ssl, char *buf, int sz, void *ctx)
{
    (void)ssl; (void)ctx;
    if (rx_head == rx_tail)
        return WOLFSSL_CBIO_ERR_WANT_READ;
    uint32_t n = rx_len[rx_tail];
    if ((int)n > sz)
        n = (uint32_t)sz;            /* should not happen with a sane MTU */
    memcpy(buf, (const uint8_t *)rx_buf[rx_tail] + rx_off[rx_tail], n);
    rx_tail = (rx_tail + 1) % DTLS_RX_SLOTS;
    printf("[io] RX %d bytes -> wolfSSL @%lu\n", (int)n, (unsigned long)dtls_cycles());
    return (int)n;
}

void dtls_rx_stats(uint32_t *seen, uint32_t *drops, uint32_t *hw_drops)
{
    *seen = rx_seen; *drops = rx_drops;
    *hw_drops = ethmac_sram_writer_errors_read();   /* frames the MAC had no free slot for */
}

void dtls_io_flush(void)
{
    rx_tail = rx_head;               /* consumer side only: safe against the ISR */
}

int dtls_io_rx_pending(void)
{
    return rx_head != rx_tail;
}

/* wolfSSL send: one record -> one UDP datagram to the peer. */
static int dtls_send_cb(WOLFSSL *ssl, char *buf, int sz, void *ctx)
{
    (void)ssl; (void)ctx;
    if (sz <= 0)
        return WOLFSSL_CBIO_ERR_GENERAL;
    if (sz > DTLS_MAX_DGRAM)
        return WOLFSSL_CBIO_ERR_GENERAL;   /* keep MTU small enough to avoid */
    printf("[io] TX %d bytes ... @%lu\n", sz, (unsigned long)dtls_cycles());
    void *tx = udp_get_tx_buffer();
    memcpy(tx, buf, sz);
    if (!udp_send(g_local_port, g_peer_port, (uint32_t)sz)) {
        printf("[io] TX blocked (ARP not ready)\n");
        return WOLFSSL_CBIO_ERR_WANT_WRITE; /* ARP not ready yet */
    }
    printf("[io] TX %d bytes done\n", sz);
    return sz;
}

/* -------------------------------------------------------------- free timer */
/* LiteX timer0 runs at sys_clk, so its ticks ARE CPU cycles. It counts down and
 * reloads; we accumulate wraps into a 64-bit cycle count. Normally reload is
 * 0xFFFFFFFF (free-running, polled wrap detection). With PC_PROFILE the reload is
 * short and the zero event raises an IRQ: the ISR adds one period to the count
 * and records the interrupted PC (mepc) -> time-ordered PC samples. Nothing else
 * in this firmware uses timer0 (CustomRngGenerateBlock only reads its value). */
#ifdef PC_PROFILE
#ifndef PROF_PERIOD
#define PROF_PERIOD 4999u           /* reload value; one sample per PROF_PERIOD+1 cycles */
#endif
#define PROF_MAX    65536
static uint32_t prof_pc[PROF_MAX];
static volatile uint32_t prof_n;
#define TIMER_RELOAD PROF_PERIOD
#else
#define TIMER_RELOAD 0xFFFFFFFFu
#endif
static uint32_t timer_last_val;
static volatile uint64_t timer_wrap_acc;
static volatile uint64_t isr_cycles;  /* cycles spent in the ethmac RX ISR */

#ifdef PC_PROFILE
static void prof_timer_isr(void)
{
    timer0_ev_pending_write(timer0_ev_pending_read());
    timer_wrap_acc += (uint64_t)TIMER_RELOAD + 1;
    if (prof_n < PROF_MAX)
        prof_pc[prof_n++] = csrr(mepc);
}
#endif

static void dtls_timer_init(void)
{
    timer0_en_write(0);
    timer0_reload_write(TIMER_RELOAD);
    timer0_load_write(TIMER_RELOAD);
    timer_wrap_acc = 0;
#ifdef PC_PROFILE
    prof_n = 0;
    timer0_ev_pending_write(timer0_ev_pending_read());
    irq_attach(TIMER0_INTERRUPT, prof_timer_isr);
    timer0_ev_enable_write(1);
    irq_setmask(irq_getmask() | (1u << TIMER0_INTERRUPT));
#endif
    timer0_en_write(1);
    timer0_update_value_write(1);
    timer_last_val = timer0_value_read();
}

static uint64_t dtls_timer_ticks(void)
{
#ifdef PC_PROFILE
    /* Wraps are counted by the ISR. Read with IRQs off; if a wrap is pending but
     * not yet serviced (value just reloaded => high), account for it here. */
    unsigned int ie = irq_getie();
    irq_setie(0);
    timer0_update_value_write(1);
    uint32_t v = timer0_value_read();
    uint64_t acc = timer_wrap_acc;
    if ((timer0_ev_pending_read() & 1) && v > TIMER_RELOAD / 2)
        acc += (uint64_t)TIMER_RELOAD + 1;
    irq_setie(ie);
    return acc + (uint64_t)(TIMER_RELOAD - v);
#else
    /* IRQs off: the ethmac ISR also reads the clock, and an interleaved read
     * would make this one see a spurious "wrap" (+2^32 cycles). */
    unsigned int ie = irq_getie();
    irq_setie(0);
    timer0_update_value_write(1);
    uint32_t v = timer0_value_read();
    if (v > timer_last_val)                 /* counter reloaded => wrapped */
        timer_wrap_acc += 0x100000000ULL;
    timer_last_val = v;
    uint64_t t = timer_wrap_acc + (uint64_t)(0xFFFFFFFFu - v);
    irq_setie(ie);
    return t;
#endif
}

/* CPU cycles since dtls_io_init() (timer0 ticks at sys_clk). */
uint64_t dtls_cycles(void)
{
    return dtls_timer_ticks();
}

uint64_t dtls_isr_cycles(void)
{
    return isr_cycles;
}

/* Dump the PC samples over the UART (after measurement, so it costs nothing that
 * was measured). Format parsed by scripts/prof_report.py. */
void dtls_prof_dump(void)
{
#ifdef PC_PROFILE
    timer0_ev_enable_write(0);
    uint32_t n = prof_n;
    printf("[prof] period=%u n=%u\n", (unsigned)(TIMER_RELOAD + 1), (unsigned)n);
    for (uint32_t i = 0; i < n; i++)
        printf("%08x%c", (unsigned)prof_pc[i], (i % 8 == 7) ? '\n' : ' ');
    printf("\n[prof] end\n");
#endif
}

uint32_t dtls_uptime_seconds(void)
{
    return (uint32_t)(dtls_timer_ticks() / (uint64_t)CONFIG_CLOCK_FREQUENCY);
}

/* Millisecond-resolution monotonic sim-time (from the same 1 MHz tick source).
 * Deterministic in the Verilator sim regardless of host speed, so it is a stable
 * basis for comparing handshake latency across builds/optimizations. */
uint32_t dtls_uptime_millis(void)
{
    return (uint32_t)(dtls_timer_ticks() / (uint64_t)(CONFIG_CLOCK_FREQUENCY / 1000u));
}

/* USER_TICKS (user_settings.h): wolfSSL's clock comes from timer0, not time().
 * Seconds: DTLS retransmit timers and session/ticket lifetime. */
word32 LowResTimer(void)
{
#ifdef DEBUG_UPTIME_OFFSET_S    /* test knob: start at e.g. 290 s; resumption must still work past 300 s */
    return (word32)dtls_uptime_seconds() + DEBUG_UPTIME_OFFSET_S;
#else
    return (word32)dtls_uptime_seconds();
#endif
}

/* picolibc time() calls this. No RTC, so time since boot. Only asn.c uses time(), for
 * cert dates, which NO_ASN_TIME_CHECK never checks. */
int gettimeofday(struct timeval *tv, void *tz)
{
    uint64_t us = dtls_timer_ticks() / (uint64_t)(CONFIG_CLOCK_FREQUENCY / 1000000u);
    (void)tz;
    tv->tv_sec  = (time_t)(us / 1000000u);
    tv->tv_usec = (suseconds_t)(us % 1000000u);
    return 0;
}

/* Milliseconds: TLS 1.3 ticket age (obfuscated_ticket_age), its only client use.
 * Counted at the 100 MHz target clock, the device time all reports use (exact on a
 * 100 MHz part). The sim's 1 MHz label runs ~1.7x faster than wall time, so ages at
 * the label came out >1 s above the server's wall-clock age and wolfSSL refused the
 * ticket (it allows -1 s / +11 s; N12, ML-KEM-768 resumption). At 100 MHz the client
 * age is below the server's, inside the +11 s side. */
#define TICKET_CLOCK_HZ 100000000ull
sword64 TimeNowInMilliseconds(void)
{
    return (sword64)(dtls_timer_ticks() / (TICKET_CLOCK_HZ / 1000u));
}

/* ------------------------------------------------------------------- setup */
void dtls_io_init(uint16_t local_port, uint16_t peer_port)
{
    g_local_port = local_port;
    g_peer_port  = peer_port;
    rx_head = rx_tail = 0;
    dtls_timer_init();
    udp_set_callback(dtls_rx_cb);
}

void dtls_io_register(WOLFSSL_CTX *ctx)
{
    wolfSSL_SetIORecv(ctx, dtls_recv_cb);
    wolfSSL_SetIOSend(ctx, dtls_send_cb);
}

#ifdef DTLS_RX_IRQ
/* ethmac RX interrupt handler. The event manager is level-sensitive, so drain
 * every pending frame before returning (udp_service reads one HW slot, runs
 * process_frame -> dtls_rx_cb -> ring, and acks ev_pending). Draining fully in
 * the ISR is what lets the MAC be emptied while the main loop is busy in
 * ML-KEM/ML-DSA crypto -- exactly the window the burst tail was dropped in. */
static void ethmac_rx_isr(void)
{
    uint64_t t0 = dtls_timer_ticks();
    while (ethmac_sram_writer_ev_pending_read() & ETHMAC_EV_SRAM_WRITER)
        udp_service();
    isr_cycles += dtls_timer_ticks() - t0;
}

/* Register + enable interrupt-driven RX. Call after ARP is resolved (the ARP
 * loop still polls udp_service before this) and before the handshake. Once
 * enabled the ISR owns the RX event, so the main loop must not also poll it. */
void dtls_io_enable_irq(void)
{
    irq_attach(ETHMAC_INTERRUPT, ethmac_rx_isr);
    ethmac_sram_writer_ev_enable_write(ETHMAC_EV_SRAM_WRITER);
    irq_setmask(irq_getmask() | (1u << ETHMAC_INTERRUPT));
}
#endif /* DTLS_RX_IRQ */

void dtls_io_pump(void)
{
#ifdef DTLS_RX_IRQ
    /* RX is serviced by ethmac_rx_isr; nothing to poll here. TX goes out
     * directly via udp_send in dtls_send_cb, so it is unaffected. */
#else
    udp_service();
#endif
}
