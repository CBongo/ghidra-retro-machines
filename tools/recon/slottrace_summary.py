"""Summarize GRM_SLOT_TRACE output: why each save-slot proof abandoned, by guard.

Written for bead grm-mej.36 (survey: how many save-slot census DIRTY verdicts across a real-ROM
tier come from the state-free "enters unknown bank" guard). Run a tier with every proof traced
and the logs kept, then point this at the per-row logs:

    GRM_SLOT_TRACE=all REALROM_WORK_DIR=<dir> bash tools/banktest/realrom-test.sh check nes
    python -I tools/recon/slottrace_summary.py <dir>/*.log      # batch*.log are skipped
    python -I tools/recon/slottrace_summary.py --detail unknown-bank <dir>/*.log

Trace layout (SaveSlotForwarding): a proof's "abandon at"/"census dirty"/"call ..." lines come
BEFORE its "load <addr> cell <cell> ..." line, so each pending reason attaches to the next load
line. Proofs are re-run many times as analysis iterates (a call may be retargeted into an overlay
between passes); each (row, load, cell) is counted once, with its LAST verdict. A load whose proof found a store prints no abandon ("found").

Categories of the first abandon:
  unknown-bank-call    the crossed call itself targets a base-space banked window (grm-mej.35 shape)
  unknown-bank-nested  a jump/call inside the callee closure does (grm-mej.36 shape)
  census-other         any other census DIRTY reason (writes the slot, computed flow, cap, ...)
  walk                 the backward walk itself abandoned (entry, join budget, ...)
  found                a store was found (arms may still decline; not counted here)
"""
import argparse
import collections
import os
import re
import sys

LOAD = re.compile(r"load (\S+) cell (\S+) env \S+: store=(\S+)")
ABANDON = re.compile(r"abandon at (\S+): (.*)")
CALL_UNK = re.compile(r"call (\S+): enters unknown bank (\S+)")
CALL_INTO = re.compile(r"call (\S+) -> (\S+) census:")
DIRTY = re.compile(r"census dirty at (\S+): (.*)")


def window(addr):
    """'W8000_B24::88d1' -> ('W8000_B24', 0x8000 window); 'e1b5' -> ('base', 0xe000)."""
    space, _, off = addr.rpartition("::")
    try:
        val = int(off, 16)
    except ValueError:
        return (space or "base", None)
    return (space or "base", val & 0xE000)


def parse(path):
    """(load, cell) -> (category, detail): the last verdict for each distinct (load, cell)."""
    last = {}
    pending = []
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            i = line.find("SLOT-TRACE ")
            if i < 0:
                continue
            msg = line[i + len("SLOT-TRACE "):].strip()
            m = LOAD.match(msg)
            if m:
                load, cell, store = m.groups()
                if pending or store != "null":
                    last[(load, cell)] = classify(pending, store)
                pending = []
                continue
            if msg.startswith(("arm ", "declined:")):
                continue  # save-helper arms, printed after their load line
            pending.append(msg)
    return last


def classify(lines, store):
    call_into = None
    for msg in lines:
        m = CALL_UNK.match(msg)
        if m:
            return ("unknown-bank-call", "call %s -> %s" % m.groups())
        m = CALL_INTO.match(msg)
        if m:
            call_into = m.groups()
        m = DIRTY.match(msg)
        if m:
            at, why = m.groups()
            if why.startswith("enters unknown bank"):
                target = why.rsplit(" ", 1)[-1]
                via = " (call %s -> %s)" % call_into if call_into else ""
                return ("unknown-bank-nested", "%s -> %s%s" % (at, target, via))
            return ("census-other", "%s: %s" % (at, why))
    for msg in lines:
        m = ABANDON.match(msg)
        if m:
            return ("walk", "%s: %s" % m.groups())
    return ("found", "store=" + store)


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("logs", nargs="+")
    ap.add_argument("--detail", help="print every proof in this category")
    args = ap.parse_args()
    totals = collections.Counter()
    per_row = {}
    edges = collections.Counter()
    details = []
    for path in args.logs:
        row = os.path.splitext(os.path.basename(path))[0]
        if row.startswith("batch"):
            continue
        counts = collections.Counter()
        for (load, cell), (cat, detail) in sorted(parse(path).items()):
            counts[cat] += 1
            if cat.startswith("unknown-bank"):
                src, _, rest = detail.partition(" -> ")
                if cat == "unknown-bank-call":
                    src = src.split()[-1]
                dst = rest.split()[0]
                (fs, fw), (ts, tw) = window(src), window(dst)
                edges[(row, cat, "%s/%s" % (fs, hex(fw) if fw is not None else "?"),
                       "%s/%s" % (ts, hex(tw) if tw is not None else "?"))] += 1
            if args.detail == cat:
                details.append("%-14s load %s cell %s  %s" % (row, load, cell, detail))
        if counts:
            per_row[row] = counts
            totals.update(counts)
    cats = ["unknown-bank-call", "unknown-bank-nested", "census-other", "walk", "found"]
    print("%-16s" % "row" + "".join("%21s" % c for c in cats))
    for row in sorted(per_row, key=lambda r: -sum(per_row[r].values())):
        print("%-16s" % row + "".join("%21d" % per_row[row][c] for c in cats))
    print("%-16s" % "TOTAL" + "".join("%21d" % totals[c] for c in cats))
    print("\nunknown-bank edges (row, kind, from space/window, to space/window): count")
    for (row, cat, src, dst), n in sorted(edges.items(), key=lambda kv: -kv[1]):
        print("  %-14s %-20s %-18s -> %-12s %d" % (row, cat, src, dst, n))
    for d in details:
        print(d)
    return 0


if __name__ == "__main__":
    sys.exit(main())
