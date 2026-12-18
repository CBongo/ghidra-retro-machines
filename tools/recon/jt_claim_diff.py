"""Which analyzer ended up owning each switch Jump Table Bound bounded in a baseline run? (grm-949h.11)

Written for grm-949h.11 round 3: decompiler candidate 20 (a prune of the bad-data walk) "lost"
JTB-laid tables on 15 rows, and the question was whether those switches were really lost or only
claimed by another analyzer instead.

Inputs:
  BASE   a GRM_JT_FLOWDIAG=1 log (or a grep of one) from the baseline build: its JTBOUND lines
         give, per program, every switch JTB bounded and to how many entries.
  CAND   a REALROM_WORK_DIR from the candidate build, run with GRM_JT_FLOWDIAG=1,
         REALROM_EXTRA_POSTSCRIPT=SiteStateProbe.java and GRM_SITES = the baseline's JTBOUND
         switches. Its <row>.log files hold the candidate's JTBOUND lines and the probe's
         per-site state.

For every baseline-bounded switch the candidate did not bound, prints how the candidate left it:
  SDT        claimed by Retro Split Dispatch Table (EOL "split dispatch: N-entry table"), with N
             vs the baseline's bound
  JTB-other  a JumpTableBound EOL with different text
  REFS-only  computed references but no EOL (stock switch analysis, or a pin without comment)
  LOST       no computed reference from the switch at all
  ABSENT     no instruction at the switch

usage:  python -I tools/recon/jt_claim_diff.py BASE CAND [--list]
"""
import argparse
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "banktest" / "py"))
from probediff import extract_lines  # noqa: E402  # shared de-wrapper, after the path insert

BOUND = re.compile(r"JTBOUND (\S+)\.nes (\S+) .*?bounded \d+ -> (\d+) entries")
SDT = re.compile(r"split dispatch: (\d+)-entry table")


def bounds(lines):
    out = defaultdict(dict)  # prog -> switch -> kept entries
    for ln in lines:
        m = BOUND.search(ln)
        if m:
            out[m.group(1)][m.group(2)] = int(m.group(3))
    return out


def site_state(ssp, site):
    eol = next((ln.split("eol=", 1)[1] for ln in ssp if ln.startswith("SSP %s eol=" % site)), "")
    instr = next((ln for ln in ssp if ln.startswith("SSP %s instr=" % site)), "")
    refs = [ln for ln in ssp if ln.startswith("SSP %s ref " % site) and " COMPUTED_" in ln]
    if instr.endswith("instr=NONE"):
        return "ABSENT", ""
    m = SDT.search(eol)
    if m:
        return "SDT", m.group(1)
    if "[JumpTableBound]" in eol:
        return "JTB-other", eol
    return ("REFS-only" if refs else "LOST"), str(len(refs))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("base")
    ap.add_argument("cand")
    ap.add_argument("--list", action="store_true")
    a = ap.parse_args()
    with open(a.base, encoding="utf-8", errors="replace") as f:
        base = bounds(f)
    tally = Counter()
    for prog in sorted(base):
        log = Path(a.cand) / (prog + ".log")
        if not log.exists():
            continue  # a row the candidate run did not include
        with open(log, encoding="utf-8", errors="replace") as f:
            cand = bounds(f)
        ssp = extract_lines(str(log), "SiteStateProbe.java")
        lost = [s for s in base[prog] if s not in cand.get(prog, {})]
        kinds = Counter()
        for s in sorted(lost):
            kind, detail = site_state(ssp, s)
            if kind == "SDT":
                kind = "SDT-same" if int(detail) == base[prog][s] else "SDT-diff"
            kinds[kind] += 1
            if a.list or kind not in ("SDT-same",):
                print("  %-14s %-22s %-10s base=%d cand=%s" % (prog, s, kind, base[prog][s],
                                                             detail[:90]))
        tally.update(kinds)
        print("%-14s base bounded %3d, cand %3d, not bounded by cand %3d: %s" % (
            prog, len(base[prog]), len(cand.get(prog, {})), len(lost),
            " ".join("%s=%d" % kv for kv in sorted(kinds.items())) or "-"))
    print("TOTAL " + " ".join("%s=%d" % kv for kv in sorted(tally.items())))


if __name__ == "__main__":
    main()
