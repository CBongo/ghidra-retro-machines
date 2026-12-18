"""Byte-level prescan of SNES ROM images for 65816 dispatch through 3-byte LONG pointers whose
bank byte comes from an INDEXED load, i.e. a jump table of (lo, hi, bank) entries (bead
grm-9nxj.23). It is a prefilter: no disassembly, no flow, so it over-reports (data that happens to
look like code, misaligned decodes). Confirm hits in Ghidra (analysis ON) before building on them.

    python -I tools/recon/snes/long_dispatch_scan.py --list <roms.txt> [--corpus build/snes-rom-corpus/roms.tsv]
        [--out <dir>] [--window N]

<roms.txt> is one image path per line (tools/banktest/py/snes-sweep-list.py writes one). The corpus
TSV (from the snes-rom-corpus tier) supplies each image's copier-header flag and map type, so
sites are reported as $bb:aaaa CPU addresses; without it, file offsets with a 512-byte header
guessed from size % 1024.

Shapes looked for:
  JML  -- JML [P] (DC lo hi). Within --window bytes before it, the last store to P+2 (or a 16-bit
          store to P+1), and the load feeding that store, classified:
            TABLE  indexed by X/Y off a fixed ROM table (TABLE_RAM: the base is RAM/dp, a
                   save/restore idiom rather than a jump table) (LDA abs,X / abs,Y / long,X / dp,X; LDX abs,Y;
                   LDY abs,X)                 <- the shape grm-9nxj.23 is about
            PTR    through a pointer ((dp),Y, [dp],Y, [dp], (dp))
            IMM    an immediate (pointerDispatch's existing shape, grm-9nxj.5.8)
            OTHER  anything else (absolute, register transfer, ...) or no store found
          TABLE rows also list every indexed-load operand in the window, so interleaved
          (T, T+1, T+2) and planar (three unrelated tables) layouts can be told apart by eye.
  RTL  -- RTL (6B) with at least two "indexed load ; push" pairs (PHA/PHX/PHY) in the window
          before it: a pushed (bank, address) return built from tables (grm-gipk.7's RTS trick on
          RTL). TABLE if any of those tables is ROM, else TABLE_RAM.

Output: <out>/summary.tsv (per file: JML total and per class, RTL TABLE/TABLE_RAM) and <out>/sites.tsv
(file, kind, class, file offset, cpu address, operand detail). Written for grm-9nxj.23's widened
survey, 2026-12-09.
"""
import argparse
import csv
import os
import sys

# indexed loads into A, X or Y off a fixed base: opcode -> (dest reg, operand length, mode)
TABLE_LOADS = {
    0xBD: ("A", 2, "abs,X"), 0xB9: ("A", 2, "abs,Y"), 0xBF: ("A", 3, "long,X"),
    0xB5: ("A", 1, "dp,X"), 0xBE: ("X", 2, "abs,Y"), 0xB6: ("X", 1, "dp,Y"),
    0xBC: ("Y", 2, "abs,X"), 0xB4: ("Y", 1, "dp,X"),
}
PTR_LOADS = {0xB1: ("A", 1, "(dp),Y"), 0xB7: ("A", 1, "[dp],Y"), 0xA7: ("A", 1, "[dp]"),
             0xB2: ("A", 1, "(dp)"), 0xA1: ("A", 1, "(dp,X)"), 0xB3: ("A", 1, "(sr,S),Y")}
IMM_LOADS = {0xA9: "A", 0xA2: "X", 0xA0: "Y"}
# stores: opcode -> (source reg, operand length)
STORES = {0x85: ("A", 1), 0x8D: ("A", 2), 0x8F: ("A", 3), 0x86: ("X", 1), 0x8E: ("X", 2),
          0x84: ("Y", 1), 0x8C: ("Y", 2)}
PUSHES = {0x48: "A", 0xDA: "X", 0x5A: "Y"}


def is_ram(mode, addr):
    """A table base that is RAM/IO rather than ROM: dp, an abs below $8000 (banks $00-$3F and
    $80-$BF map RAM/IO there for every board this scan reads), or a long address in $7E/$7F or
    below $8000 in a system bank. A save/restore idiom, not a jump table."""
    if mode.startswith("dp"):
        return True
    if mode.startswith("long"):
        bank = addr >> 16
        return bank in (0x7E, 0x7F) or ((bank & 0x7F) < 0x40 and (addr & 0xFFFF) < 0x8000)
    return addr < 0x8000


def operand(data, i, n):
    v = 0
    for k in range(n):
        v |= data[i + 1 + k] << (8 * k)
    return v


def cpu_addr(off, maptype):
    if maptype and "HI" in maptype.upper():
        return "%02X:%04X" % (0xC0 + (off >> 16), off & 0xFFFF)
    return "%02X:%04X" % (off >> 15, 0x8000 | (off & 0x7FFF))


def store_hits(data, lo, hi, targets):
    """Positions in [lo, hi) of a store whose address (low 16 bits) is in targets."""
    out = []
    for j in range(lo, hi):
        st = STORES.get(data[j])
        if st and j + st[1] < len(data):
            a = operand(data, j, st[1]) & 0xFFFF
            if a in targets:
                out.append((j, st[0], a))
    return out


def feeding_load(data, j, reg, lookback=8):
    """Classify the load into `reg` that ends just before the store at j (nearest first)."""
    for back in range(1, lookback + 1):
        k = j - back
        if k < 0:
            break
        op = data[k]
        t = TABLE_LOADS.get(op)
        if t and t[0] == reg and k + 1 + t[1] == j:
            v = operand(data, k, t[1])
            return ("TABLE_RAM" if is_ram(t[2], v) else "TABLE"), "%s %X" % (t[2], v)
        p = PTR_LOADS.get(op)
        if p and reg == "A" and k + 1 + p[1] == j:
            return "PTR", "%s %02X" % (p[2], data[k + 1])
        if IMM_LOADS.get(op) == reg and (k + 2 == j or k + 3 == j):
            return "IMM", "#%X" % operand(data, k, j - k - 1)
    return "OTHER", ""


def indexed_operands(data, lo, hi):
    ops = []
    for k in range(lo, hi):
        t = TABLE_LOADS.get(data[k])
        if t and k + t[1] < hi:
            ops.append("%s:%X" % (t[2], operand(data, k, t[1])))
    return ops


def scan(data, window):
    sites = []
    n = len(data)
    for i in range(n - 2):
        op = data[i]
        if op == 0xDC:  # JML [abs]
            p = operand(data, i, 2)
            lo = max(0, i - window)
            hits = store_hits(data, lo, i, {(p + 2) & 0xFFFF, (p + 1) & 0xFFFF})
            if not hits:
                sites.append(("JML", "OTHER", i, "P=%04X no bank store" % p))
                continue
            j, reg, a = hits[-1]
            cls, det = feeding_load(data, j, reg)
            if cls == "TABLE":
                det += " | P=%04X store@%s | idx-loads %s" % (
                    p, "+%d" % (a - p), " ".join(indexed_operands(data, lo, i)))
            sites.append(("JML", cls, i, det))
        elif op == 0x6B:  # RTL
            lo = max(0, i - window)
            pairs = []
            for k in range(lo, i):
                t = TABLE_LOADS.get(data[k])
                if t and k + 1 + t[1] < i and PUSHES.get(data[k + 1 + t[1]]) == t[0]:
                    pairs.append("%s:%X" % (t[2], operand(data, k, t[1])))
            if len(pairs) >= 2:
                rom = any(not is_ram(m, int(v, 16)) for m, v in (q.split(":") for q in pairs))
                sites.append(("RTL", "TABLE" if rom else "TABLE_RAM", i, " ".join(pairs)))
    return sites


def load_corpus(path):
    info = {}
    if path and os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            for r in csv.DictReader(f, delimiter="\t"):
                # 'copier' = a 512-byte copier header precedes the image ('headerOffset' is the
                # internal header's location, not this)
                info[os.path.basename(r["file"])] = (512 if r["copier"] == "yes" else 0,
                                                     r["mapType"])
    return info


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--list", required=True)
    ap.add_argument("--corpus", default="build/snes-rom-corpus/roms.tsv")
    ap.add_argument("--out", default="build/long-dispatch-scan")
    ap.add_argument("--window", type=int, default=40)
    a = ap.parse_args()
    corpus = load_corpus(a.corpus)
    os.makedirs(a.out, exist_ok=True)
    with open(a.list, encoding="utf-8") as f:
        paths = [ln.strip() for ln in f if ln.strip()]
    tot = {"TABLE": 0, "TABLE_RAM": 0, "PTR": 0, "IMM": 0, "OTHER": 0, "RTL": 0, "RTL_RAM": 0}
    with open(os.path.join(a.out, "summary.tsv"), "w", encoding="utf-8", newline="") as sf, \
            open(os.path.join(a.out, "sites.tsv"), "w", encoding="utf-8", newline="") as df:
        sw, dw = csv.writer(sf, delimiter="\t"), csv.writer(df, delimiter="\t")
        sw.writerow(["file", "jml", "TABLE", "TABLE_RAM", "PTR", "IMM", "OTHER", "RTL_TABLE",
                     "RTL_RAM"])
        dw.writerow(["file", "kind", "class", "offset", "cpu", "detail"])
        for path in paths:
            try:
                with open(path, "rb") as f:
                    raw = f.read()
            except OSError as e:
                print("skip %s: %s" % (path, e), file=sys.stderr)
                continue
            name = os.path.basename(path)
            hdr, maptype = corpus.get(name, (512 if len(raw) % 1024 == 512 else 0, ""))
            data = raw[hdr:]
            sites = scan(data, a.window)
            c = {"TABLE": 0, "TABLE_RAM": 0, "PTR": 0, "IMM": 0, "OTHER": 0}
            rtl = {"TABLE": 0, "TABLE_RAM": 0}
            for kind, cls, off, det in sites:
                if kind == "JML":
                    c[cls] += 1
                else:
                    rtl[cls] += 1
                if cls != "OTHER" and not (kind == "JML" and cls == "IMM"):
                    dw.writerow([name, kind, cls, "%X" % off, cpu_addr(off, maptype), det])
            for k in c:
                tot[k] += c[k]
            tot["RTL"] += rtl["TABLE"]
            tot["RTL_RAM"] += rtl["TABLE_RAM"]
            sw.writerow([name, sum(c.values()), c["TABLE"], c["TABLE_RAM"], c["PTR"], c["IMM"],
                         c["OTHER"], rtl["TABLE"], rtl["TABLE_RAM"]])
    print("roms=%d JML: TABLE=%d TABLE_RAM=%d PTR=%d IMM=%d OTHER=%d  RTL: TABLE=%d TABLE_RAM=%d"
          " -> %s" % (len(paths), tot["TABLE"], tot["TABLE_RAM"], tot["PTR"], tot["IMM"],
                      tot["OTHER"], tot["RTL"], tot["RTL_RAM"], a.out))


if __name__ == "__main__":
    main()
