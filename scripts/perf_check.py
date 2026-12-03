#!/usr/bin/env python3
"""Cycle-budget regression check. Fails (exit 1) when a measured number exceeds
its budget by more than tol_pct, or when the firmware's cycle count disagrees
with the simulator's own clock ([simclk] BEL stamps) by more than 0.1%.

Usage: perf_check.py <config> <sim.log>...      (budget: evidence/perf_budget.csv)
       perf_check.py --selftest
  config selects budget rows (prod | chacha | mutual | mutual_chacha ...).
  Logs: CYCLE_BENCH runs give "[bench] op,cycles" (worst sample per op is used);
  handshake runs give "handshake cycles: N (rx-isr X, transport-idle Y)" and, when
  RESUME=1, "resumed cycles: ..." (-> resumed_total / resumed_compute);
  KAT=1 runs give "[kat] name,ret,cycles" (any ret != 0 fails); any datagram
  dropped by the RX ring or the MAC fails ("rx datagrams: N seen, R ring drops, M MAC drops"),
  and so does any negotiated key-exchange group that is not ML-KEM ("group   : X").
Improvements beyond tol are reported so the budget can be tightened by hand.
"""
import csv, os, re, sys

BUDGET = os.path.join(os.path.dirname(__file__), "..", "evidence", "perf_budget.csv")
SIM_PS_PER_CYCLE = 1_000_000          # sim_config.js clocker: sys_clk 1 MHz

def measure(text):
    text = text.replace("\r", "")
    m, errs = {}, []
    for op, c in re.findall(r"^\[bench\] (\w+),(\d+)$", text, re.M):
        m[op] = max(m.get(op, 0), int(c))            # worst case across samples
    for seen, ring, mac in re.findall(r"rx datagrams: (\d+) seen, (\d+) ring drops, (\d+) MAC drops", text):
        if ring != "0" or mac != "0":
            errs.append(f"RX drops: {ring} ring, {mac} MAC (of {seen} seen)")
    for g in re.findall(r"^\s*group\s*: (\S+)$", text, re.M):      # PQ key exchange only
        if not g.startswith("ML_KEM"):
            errs.append(f"key exchange group {g} is not ML-KEM")
    for name, ret in re.findall(r"^\[kat\] (\w+),(-?\d+),\d+$", text, re.M):
        if ret != "0":
            errs.append(f"KAT {name} failed (ret {ret})")
    for tag, label in (("hs", "handshake"), ("rs", "resumed")):     # full, then resumed
        # HS_REPEAT logs hold several handshakes: worst one counts, every one is cross-checked
        for tot, idle in re.findall(label + r" cycles: (\d+) \(rx-isr \d+, transport-idle (\d+)\)", text):
            tot, idle = int(tot), int(idle)
            m[label + "_total"] = max(m.get(label + "_total", 0), tot)
            m[label + "_compute"] = max(m.get(label + "_compute", 0), tot - idle)
        s = re.findall(tag + r"_(?:start|end) @(\d+) \[simclk ps=(\d+)\]", text)
        for a, b in zip(s[0::2], s[1::2]):
            fw = int(b[0]) - int(a[0])
            sim = (int(b[1]) - int(a[1])) // SIM_PS_PER_CYCLE
            if abs(fw - sim) > sim * 0.001:
                errs.append(f"clock cross-check ({label}): firmware {fw} vs simulator {sim} cycles")
    return m, errs

def check(config, texts, budget_rows):
    meas, errs = {}, []
    for t in texts:
        m, e = measure(t); errs += e
        for k, v in m.items():                                   # worst across runs
            meas[k] = max(meas.get(k, 0), v)
    fails, lines = list(errs), []
    for r in budget_rows:
        if r["config"] != config or r["metric"] not in meas:
            continue
        b, tol, v = int(r["budget_cycles"]), float(r["tol_pct"]), meas[r["metric"]]
        d = 100.0 * (v - b) / b
        tag = "REGRESSION" if d > tol else ("improved" if d < -tol else "ok")
        lines.append(f"{tag:<10} {r['metric']:<22} {v:>12,} vs {b:>12,} ({d:+.1f}%, tol {tol:g}%)")
        if tag == "REGRESSION":
            fails.append(r["metric"])
    return lines, fails, meas

def selftest():
    rows = [{"metric": "keccak_f1600_x1", "config": "prod", "budget_cycles": "1000", "tol_pct": "2"},
            {"metric": "handshake_compute", "config": "prod", "budget_cycles": "900", "tol_pct": "10"}]
    ok_log = ("\r[bench] keccak_f1600_x1,1010\n[cyc] hs_start @100 [simclk ps=100000000]\n"
              "[cyc] hs_end @1100 [simclk ps=1100000000]\n"
              "  handshake cycles: 1000 (rx-isr 5, transport-idle 100)\n")
    _, f, m = check("prod", [ok_log], rows)
    assert f == [] and m["handshake_compute"] == 900, (f, m)
    _, f, _ = check("prod", [ok_log.replace("1010", "1030")], rows)
    assert f == ["keccak_f1600_x1"], f                         # +3% > 2% tol
    _, f, _ = check("prod", [ok_log.replace("ps=1100000000", "ps=1200000000")], rows)
    assert any("clock cross-check" in x for x in f), f          # fw/sim disagree
    _, f, _ = check("prod", [ok_log + "[kat] mlkem,0,5\n[kat] mldsa,-12345,9\n"], rows)
    assert f == ["KAT mldsa failed (ret -12345)"], f            # KAT oracle
    rs = ("[cyc] rs_start @2000 [simclk ps=2000000000]\n[cyc] rs_end @2500 [simclk ps=2500000000]\n"
          "  resumed cycles: 500 (rx-isr 1, transport-idle 20)\n")
    _, f, m = check("prod", [ok_log + rs], rows)
    assert f == [] and m["resumed_compute"] == 480 and m["handshake_compute"] == 900, (f, m)
    _, f, _ = check("prod", [ok_log + rs.replace("ps=2500000000", "ps=2600000000")], rows)
    assert any("clock cross-check (resumed)" in x for x in f), f
    _, f, m = check("prod", [ok_log + ok_log.replace("@1100", "@1170").replace("ps=1100000000", "ps=1170000000")
                             .replace("1000 (rx-isr", "1070 (rx-isr")], rows)
    assert f == [] and m["handshake_compute"] == 970, (f, m)    # HS_REPEAT: worst of one log
    _, f, m = check("prod", [ok_log, ok_log.replace("1000 (rx-isr", "1050 (rx-isr")], rows)
    assert m["handshake_compute"] == 950, m                     # worst of several runs
    _, f, _ = check("prod", [ok_log + "  rx datagrams: 10 seen, 0 ring drops, 3 MAC drops\n"], rows)
    assert f == ["RX drops: 0 ring, 3 MAC (of 10 seen)"], f      # I3 oracle
    _, f, _ = check("prod", [ok_log + "  group   : ML_KEM_512\n  group   : SECP256R1\n"], rows)
    assert f == ["key exchange group SECP256R1 is not ML-KEM"], f  # N12 downgrade oracle
    _, f, _ = check("other", [ok_log.replace("1010", "9999")], rows)
    assert f == [], f                                           # other config's rows ignored
    print("selftest ok")

def main():
    if sys.argv[1:] == ["--selftest"]:
        return selftest()
    config, logs = sys.argv[1], sys.argv[2:]
    rows = list(csv.DictReader(open(BUDGET)))
    lines, fails, _ = check(config, [open(p, errors="replace").read() for p in logs], rows)
    print("\n".join(lines) or "no budget rows matched")
    if fails:
        print("FAIL:", ", ".join(fails)); sys.exit(1)

if __name__ == "__main__":
    main()
