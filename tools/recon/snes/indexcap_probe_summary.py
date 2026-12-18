"""Aggregate the ICP lines IndexCapProbe.java prints (follow-up to grm-a3l7 item 12C: which
index-cap extensions would matter on real SNES code).

    python -I tools/recon/snes/indexcap_probe_summary.py <dir of logs> [--examples N]

Reads every *.log under the directory (a snes-rom-sweep.sh --out dir's logs/ works), prints the
site totals, the stop-reason histogram and, per category 1-5 (1 CPX/CPY guard, 2 offset
DEC/INC/ADC/SBC, 3 sign guard, 4 LSR, 5 ORA/EOR), pattern matches, `guard` (a bounding op found
further back), would-tighten and matters (tighten AND the analysis resolved more targets than the
hypothetical cap), each with and without the wraparound value ("NW"), plus example sites.
"""
import collections
import glob
import os
import re
import sys

args = [a for a in sys.argv[1:] if not a.startswith("--")]
nex = 3
if "--examples" in sys.argv:
    nex = int(sys.argv[sys.argv.index("--examples") + 1])
    args = [a for a in args if a != str(nex)]
root = args[0]

sites = []
seqs = {}
for path in sorted(glob.glob(os.path.join(root, "**", "*.log"), recursive=True)):
    rom = os.path.basename(path)
    with open(path, encoding="utf-8", errors="replace") as f:
        lines = f.read().splitlines()
    prog = rom
    for ln in lines:
        m = re.search(r"\bICP summary program=(\S+)", ln)
        if m:
            prog = m.group(1)
    for ln in lines:
        i = ln.find("ICP site=")
        if i >= 0:
            kv = dict(re.findall(r"(\S+?)=(\S*)", ln[i + 4:]))
            kv["rom"] = prog
            sites.append(kv)
        j = ln.find("ICPSEQ site=")
        if j >= 0:
            m = re.match(r"ICPSEQ site=(\S+) (.*)", ln[j:])
            if m:
                seqs[(prog, m.group(1))] = m.group(2)

n = len(sites)
maxe = max((int(s["derived"]) for s in sites), default=0)
print(f"programs={len({s['rom'] for s in sites})} sites={n}")
print(f"selfCheckMismatch={sum(1 for s in sites if s['final'] != s['real'])}")
print(f"sites with a finite derived cap (derived < {maxe}): "
      f"{sum(1 for s in sites if int(s['derived']) < maxe)}")
print(f"sites where the final cap is below cap0 (128 for 8-bit X): "
      f"{sum(1 for s in sites if int(s['final']) < maxe)}")


hist = collections.Counter(s["cat"] for s in sites)
print("\nstop histogram (cat):")
for k, v in hist.most_common():
    print(f"  {v:5d}  {k}")

print("\nper category (matches / guard further back / tighten / matters; NW = no wrap value):")
for cat in "12345":
    ms = [s for s in sites if s["cat"].startswith(cat + ":")]
    if not ms:
        print(f"cat {cat}: 0 matches")
        continue

    def cnt(key, ms=ms):
        return sum(1 for s in ms if s.get(key) == "Y")

    print(f"cat {cat}: matches={len(ms)} guard={cnt('guard')} tighten={cnt('tighten')} "
          f"tightenNW={cnt('tightenNW')} matters={cnt('matters')} mattersNW={cnt('mattersNW')}")
    ex = [s for s in ms if s.get("tighten") == "Y" or s.get("tightenNW") == "Y"][:nex]
    for s in ex:
        print(f"   {s['rom']} {s['site']} final={s['final']} hyp={s['hyp']} hypNW={s['hypNW']} "
              f"resolved={s['resolved']} m={s['m']}")
        print(f"     {seqs.get((s['rom'], s['site']), '')}")

print("\nall five together (tighten any site, regardless of stop category):")
t = [s for s in sites if s.get("tightenAll") == "Y"]
tn = [s for s in sites if s.get("tightenNWAll") == "Y"]
mt = [s for s in sites if s.get("mattersAll") == "Y"]
print(f"  tighten={len(t)} tightenNW={len(tn)} matters={len(mt)}")
for s in t[:nex * 2]:
    print(f"   {s['rom']} {s['site']} cat={s['cat']} final={s['final']} hyp={s['hypAll']} "
          f"resolved={s['resolved']}")
