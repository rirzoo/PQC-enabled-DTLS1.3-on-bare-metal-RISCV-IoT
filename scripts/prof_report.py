#!/usr/bin/env python3
"""Symbolize a PC_PROFILE run: time-ordered PC samples -> top functions + a
category waterfall over the handshake window [hs_start, hs_end].

Usage: prof_report.py <sim.log> <boot.elf> [top_n] [hs|rs]   (rs = resumed handshake window)
Sample i is taken at cycle (i+1)*period after dtls_io_init (timer0 IRQ), so the
samples are also a timeline. Uses `nm -n` (no addr2line per sample needed).
"""
import bisect, collections, re, subprocess, sys

# Category = f(source file, function name); first match wins. File comes from
# `nm -l` (DWARF), so static helpers like GetTable_Multi land in aes.c's bucket.
CATS = [
    ("gcm_ghash",        r"aes\.c:",            r"GMULT|GHASH|Gcm"),
    ("aes_core",         r"aes\.c:",            r""),
    ("keccak",           r"sha3\.c:",           r""),
    ("mlkem",            r"mlkem",              r""),
    ("mldsa",            r"dilithium",          r""),
    ("sha256_hmac_hkdf", r"(sha256|hmac|kdf)\.c:", r""),
    ("legacy_transcript",r"(sha512|md5|sha)\.c:", r""),   # SHA-384/512, MD5, SHA-1
    ("drbg",             r"random\.c:",         r""),
    ("asn_parse",        r"asn\.c:",            r""),
    ("uart_printf",      r"",                   r"printf|putchar|uart_|vsnprintf|_vfprintf|console"),
    ("net_isr",          r"liteeth|libliteeth", r"udp_|ethmac|dtls_rx_cb|^isr$|process_frame|_trap"),
    ("idle_poll",        r"(main|dtls_io)\.c:", r""),
    ("mem",              r"",                   r"^mem(cpy|set|move|cmp)$|ForceZero|xorbuf"),
    ("wolfssl_protocol", r"/src/(internal|tls13|dtls13|dtls|tls|ssl|keys)", r""),
]

def load_syms(elf):
    out = subprocess.run(["riscv64-linux-gnu-nm", "-n", "-l", elf], capture_output=True, text=True).stdout
    addrs, names = [], []
    for line in out.splitlines():
        p = line.split(None, 3)
        if len(p) >= 3 and p[1] in "tTwW":
            addrs.append(int(p[0], 16)); names.append((p[2], p[3] if len(p) > 3 else ""))
    return addrs, names

def cat_of(sym):
    fn, src = sym
    for c, frx, nrx in CATS:
        if (not frx or re.search(frx, src)) and (not nrx or re.search(nrx, fn)) and (frx or nrx):
            return c
    return "other"

def main():
    log, elf = sys.argv[1], sys.argv[2]
    top_n = int(sys.argv[3]) if len(sys.argv) > 3 else 15
    text = open(log, errors="replace").read()
    period = int(re.search(r"\[prof\] period=(\d+)", text).group(1))
    tag = sys.argv[4] if len(sys.argv) > 4 else "hs"
    hs0 = int(re.search(r"\[cyc\] " + tag + r"_start @(\d+)", text).group(1))
    hs1 = int(re.search(r"\[cyc\] " + tag + r"_end @(\d+)", text).group(1))
    body = text.split("[prof] period")[1].split("[prof] end")[0].split("\n", 1)[1]
    pcs = [int(w, 16) for w in body.split()]
    addrs, names = load_syms(elf)
    fn_at = lambda pc: names[bisect.bisect_right(addrs, pc) - 1]
    win = [(i + 1) * period for i in range(len(pcs))]
    sel = [fn_at(pc) for t, pc in zip(win, pcs) if hs0 <= t < hs1]
    n = len(sel)
    print(f"handshake window {hs1-hs0:,} cycles, {n} samples @ {period} cycles\n")
    print(f"{'category':<18}{'samples':>8}{'share':>8}{'~Mcycles':>10}")
    cats = collections.Counter(cat_of(f) for f in sel)
    for c, k in cats.most_common():
        print(f"{c:<18}{k:>8}{100*k/n:>7.1f}%{k*period/1e6:>10.2f}")
    print(f"\ntop {top_n} functions")
    for f, k in collections.Counter(sel).most_common(top_n):
        print(f"{100*k/n:6.1f}%  {k*period/1e6:7.2f} M  {cat_of(f):<18} {f[0]}")
    # coarse timeline: dominant category per 2M-cycle slice
    print("\ntimeline (2M-cycle slices from hs_start: dominant category, share)")
    sl = collections.defaultdict(collections.Counter)
    for t, pc in zip(win, pcs):
        if hs0 <= t < hs1:
            sl[(t - hs0) // 2_000_000][cat_of(fn_at(pc))] += 1
    for s in sorted(sl):
        c, k = sl[s].most_common(1)[0]
        print(f"  {s*2:>4}-{s*2+2:<4}M  {c:<14}{100*k/sum(sl[s].values()):5.0f}%")

if __name__ == "__main__":
    main()
