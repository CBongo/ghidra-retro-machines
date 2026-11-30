"""Would cutting each jump table at its first no-data entry lose a real case? (grm-949h.11)

Reads the BADFLOW / JTBOUND lines a `GRM_JT_FLOWDIAG=1` real-ROM run logs (BadFlowDiagnostic,
JumpTableBoundAnalyzer) and, per switch, compares `fnd` -- the index of the first case whose
target is in no memory block or an uninitialized one, in the decompiler's own (unbounded) table --
with the entry count Jump Table Bound finally kept ("bounded N -> M entries").

A cut at `fnd` (what JumpBasic::sanityCheck does for far targets, but never in a 16-bit space) is
  safe-nocut   the table has no such entry
  safe-trims   fnd >= M: it removes only entries Jump Table Bound drops anyway
  UNSAFE       fnd < M: it would drop a case Jump Table Bound keeps
  UNBOUNDED    no JTBOUND line and fnd >= 0: the decompiler's table is kept whole today, so a cut
               changes it (inspect; may be a table JTB declined or never reached)

Usage:
    grep -h "BADFLOW\\|JTBOUND" <application.log> > lines.txt
    python -I tools/recon/nodata_cut_safety.py lines.txt [--list]
"""
import argparse
import re
from collections import Counter, defaultdict

TABLE = re.compile(r"((?:[A-Za-z0-9_]+::)?[0-9a-f]+):(\d+):ok(\d+)"
                   r"\[none(\d+),uninit(\d+),undec(\d+)\]:fnd(-?\d+)")
BAD = re.compile(r"BADFLOW (\S+) (\S+) .* tables=(.*)$")
BOUND = re.compile(r"JTBOUND (\S+) (\S+) .* bounded .*?-> (\d+) entries")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("lines")
    ap.add_argument("--list", action="store_true", help="print every non-safe switch")
    a = ap.parse_args()
    widest = {}  # (prog, switch) -> (cases, fnd)
    bound = defaultdict(set)
    with open(a.lines, encoding="utf-8", errors="replace") as f:
        for ln in f:
            m = BAD.search(ln)
            if m:
                prog = m.group(1)
                for t in TABLE.finditer(m.group(3)):
                    key = (prog, t.group(1))
                    cases, fnd = int(t.group(2)), int(t.group(7))
                    if key not in widest or cases > widest[key][0]:
                        widest[key] = (cases, fnd)
                continue
            m = BOUND.search(ln)
            if m:
                bound[(m.group(1), m.group(2))].add(int(m.group(3)))
    verdicts = Counter()
    rows = []
    for key, (cases, fnd) in sorted(widest.items()):
        kept = bound.get(key)
        if fnd < 0:
            v = "safe-nocut"
        elif kept is None:
            v = "UNBOUNDED"
        elif fnd >= max(kept):
            v = "safe-trims"
        else:
            v = "UNSAFE"
        verdicts[v] += 1
        if v in ("UNSAFE", "UNBOUNDED"):
            rows.append(f"{v:10} {key[0]} {key[1]} cases={cases} fnd={fnd} kept={sorted(kept or [])}")
    for v, n in verdicts.most_common():
        print(f"{v:10} {n}")
    if a.list:
        print("\n".join(rows))


if __name__ == "__main__":
    main()
