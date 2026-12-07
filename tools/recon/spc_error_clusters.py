#!/usr/bin/env python3
"""Group the Error bookmarks of an SPC700 analysis dump by the flow that causes them (grm-c9d.13).

Input is the raw dump of a ``spca_*`` row of the opt-in ``snes-spc-analysis`` set, produced with

    GRM_SPC_ERRORS=1 GRM_SPC_LIST=0000-ffff bash tools/banktest/realrom-test.sh check \
        snes-spc-analysis --only spca_lufia --no-build

and copied out of ``build/banktest-work/realrom.*/spca_lufia.dump`` (the work dir is printed at
the end of the run). It reads the ``LIST`` (instruction) and ``ERRORBM`` lines, and for each Error
bookmark resolves the instruction Ghidra says the flow came from, classifying it as a branch/call
target, a fall-through (the return point of a CALL/PCALL/TCALL, i.e. "inline args or never
returns" candidates), or a target outside the uploaded block ("uninitialized memory").

Usage: spc_error_clusters.py DUMP [N]   (N = lines of callee disassembly, default 15)
"""
import re
import sys
from collections import defaultdict

LIST_RE = re.compile(r"^LIST ([0-9a-f]{4}) (.*)$")
ERR_RE = re.compile(
    r"^\+?ERRORBM ([0-9a-f]{4}) Bad Instruction: (.*?)(?: \(flow from ([0-9a-f]{4})\))?$")
CALLS = ("CALL", "PCALL", "TCALL")


def parse(path):
    ins, errs = {}, []
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.rstrip("\n")
            m = LIST_RE.match(line)
            if m:
                ins[int(m.group(1), 16)] = m.group(2)
                continue
            m = ERR_RE.match(line)
            if m:
                errs.append((int(m.group(1), 16), m.group(2),
                             int(m.group(3), 16) if m.group(3) else None))
    return ins, errs


def operand_target(text):
    """Absolute target of a branch/jump/call text, or None. PCALL u -> $FF00+u; TCALL -> None."""
    mn, _, ops = text.partition(" ")
    nums = re.findall(r"0x[0-9a-f]+", ops)
    if mn == "PCALL" and nums:
        return 0xFF00 + int(nums[0], 16)
    if mn == "TCALL":
        return None
    if (mn in ("CALL", "JMP", "BRA", "DBNZ", "CBNE") or mn.startswith("B")) and nums:
        return int(nums[-1], 16)
    return None


def hx(v):
    return "----" if v is None else "%04x" % v


def main():
    ins, errs = parse(sys.argv[1])
    nd = int(sys.argv[2]) if len(sys.argv) > 2 else 15
    rows = []
    for addr, text, src in errs:
        s_text = ins.get(src, "?") if src is not None else "?"
        mn = s_text.split(" ")[0]
        tgt = operand_target(s_text)
        if "uninitialized" in text:
            kind = "target outside upload"
        elif tgt == addr:
            kind = "call target" if mn in CALLS else "branch/jump target"
        elif mn in CALLS:
            kind = "fall-through of " + mn
        else:
            kind = "fall-through/other"
        rows.append((addr, src, s_text, kind, tgt))
    print("addr  src   source insn            kind                        callee")
    for r in sorted(rows, key=lambda r: r[0]):
        print("%04x  %s  %-22s %-27s %s" % (r[0], hx(r[1]), r[2], r[3], hx(r[4])))
    groups = defaultdict(list)
    for r in rows:
        groups[(r[3], r[4])].append(r[0])
    print("\nGrouped by (kind, callee):")
    for (k, c), v in sorted(groups.items(), key=lambda kv: -len(kv[1])):
        print("%3d  %-27s %s  <- %s" % (len(v), k, hx(c), " ".join(hx(a) for a in sorted(v))))
    falls = [r[4] for r in rows if r[3].startswith("fall-through of") and r[4] is not None]
    for c in sorted(set(falls), key=lambda c: -falls.count(c))[:8]:
        print("\nCallee %04x disassembly (as decoded by the analysis):" % c)
        for k in sorted(k for k in ins if k >= c)[:nd]:
            print("  %04x %s" % (k, ins[k]))
    print("\nTCALL sites in listing: %d" % sum(1 for t in ins.values() if t.startswith("TCALL")))
    return 0


if __name__ == "__main__":
    sys.exit(main())
