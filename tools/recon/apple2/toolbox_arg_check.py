#!/usr/bin/env python3
"""Check the Toolbox argument sizes in machines/generated/apple2gs-calls.yaml against real callers.

Written for bead grm-1.10.16. The sizes come from a hand-made list (NiftyList, through 6502bench).
A routine must reach its RTS/RTL with the stack as it found it. This follows every path through
each routine whose stack use is plain (pushes, pulls, system calls, and calls to other routines,
taken to leave the stack alone), takes the listed bytes off at each Toolbox call, and looks at what
is left at the return. A wrong size leaves the same residue in every routine that calls the tool.

  python -I tools/recon/apple2/toolbox_arg_check.py ILD_DIR [-v]

ILD_DIR holds the .ild files of omf-sweep.sh. "Strict"
routines call nothing but the system. Prints each tool that no balanced routine calls but an
unbalanced one does, with the residues seen (-v: and where).
"""
import argparse
import collections
import glob
import os
import re

CALLS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "..", "machines",
                     "generated", "apple2gs-calls.yaml")
CALL = re.compile(r"value: 0x([0-9A-F]+), name: (\w+)(?:, pops: (\d+)|, stack_args: {([^}]*)})?")


def size(kind):
    """Bytes of an argument: `2`, `pointer`, `handle`, `Rect *` or `EventMask/2`."""
    if kind.endswith("*") or kind in ("pointer", "handle"):
        return 4
    return int(kind.rpartition("/")[2])


LINE = re.compile(r"ILD ([0-9a-f]+) (\S+) ?(.*?) ([A-Z_]+)(?: override=\S+)?(?: fn=(\S+))?$")
PUSH = {"PEA": 2, "PEI": 2, "PER": 2, "PHD": 2, "PHB": 1, "PHK": 1, "PHP": 1}
PULL = {"PLD": 2, "PLB": 1}
TOOLBOX, GSOS_STACK = 0xE10000, 0xE100B0
VARIES = {"PHA": "m", "PLA": "m", "PHX": "x", "PHY": "x", "PLX": "x", "PLY": "x"}


def delta(op, small):
    """Bytes `op` pushes (negative: pulls), given the 8-bit registers in `small`."""
    if op in VARIES:
        n = 1 if VARIES[op] in small else 2
        return n if op.startswith("PH") else -n
    return PUSH.get(op, 0) - PULL.get(op, 0)


def follow(code, order, entry, purges):
    """(residue at the return, tools called, strict) of one routine, or None if it is not plain."""
    seen = {}
    todo = [(entry, 0, frozenset())]
    ends, tools, strict = set(), set(), True
    while todo:
        at, sp, small = todo.pop()
        if at not in code:
            return None
        if at in seen:
            if seen[at] != sp:
                return None
            continue
        seen[at] = sp
        op, arg, flow = code[at]
        after = order.get(at)
        num = re.match(r"#\$0x([0-9a-f]+)", arg)
        target = re.search(r"0x([0-9a-f]+)\)?$", arg)
        if op in ("TCS", "TXS", "XCE", "PLP", "RTI", "BRK", "COP"):
            return None
        if op in ("SEP", "REP"):
            bits = int(num.group(1), 16) if num else 0
            regs = {r for r, b in (("m", 0x20), ("x", 0x10)) if bits & b}
            small = small | regs if op == "SEP" else small - regs
        if op in ("RTS", "RTL"):
            ends.add(sp)
            continue
        if flow in ("UNCONDITIONAL_JUMP", "CONDITIONAL_JUMP"):
            if not target:
                return None
            todo.append((int(target.group(1), 16), sp, small))
            if flow == "UNCONDITIONAL_JUMP":
                continue
        elif flow == "UNCONDITIONAL_CALL":
            to = int(target.group(1), 16) if target else -1
            if to == TOOLBOX:
                before = code.get(order.get(-at, -1), ("", "", ""))
                m = re.match(r"#\$0x([0-9a-f]+)", before[1])
                tool = int(m.group(1), 16) if before[0] == "LDX" and m else -1
                if tool not in purges:
                    return None
                tools.add(tool)
                sp -= purges[tool]
            elif to == GSOS_STACK:
                sp -= 6
            elif to >= 0xE10000 or to < 0:
                return None
            else:
                strict = False
        elif flow != "FALL_THROUGH":
            return None
        if after is None:
            return None
        todo.append((after, sp + delta(op, small), small))
    return (ends.pop(), tools, strict) if len(ends) == 1 else None


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    p.add_argument("ild_dir")
    p.add_argument("-v", action="store_true", help="name the routines that do not balance")
    a = p.parse_args()
    purges, names = {}, {}
    for m in CALL.finditer(open(CALLS, encoding="utf-8").read().split("  gsos:")[0]):
        names[int(m[1], 16)] = m[2]
        if m[3]:
            purges[int(m[1], 16)] = int(m[3])
        elif m[4]:
            kinds = [a.split(":")[1].strip() for a in m[4].split(",")]
            purges[int(m[1], 16)] = sum(size(k) for k in kinds)
    good, bad = collections.Counter(), collections.defaultdict(list)
    count = collections.Counter()
    for f in sorted(glob.glob(os.path.join(a.ild_dir, "*.ild"))):
        rows = []
        entries = set()
        for m in filter(None, map(LINE.match, open(f, encoding="utf-8"))):
            rows.append((int(m[1], 16), m[2], m[3], m[4]))
            if re.fullmatch("[0-9a-f]+", m[5] or ""):
                entries.add(int(m[5], 16))
        code = {r[0]: r[1:] for r in rows}
        order = {}
        for x, y in zip(rows, rows[1:], strict=False):
            order[x[0]] = y[0]
            order[-y[0]] = x[0]
        for e in sorted(entries):
            r = follow(code, order, e, purges)
            if r is None or not r[1]:
                continue
            residue, tools, strict = r
            count["strict" if strict else "other", residue == 0] += 1
            for t in tools:
                if residue == 0:
                    good[t] += 1
                else:
                    bad[t].append((residue, strict, f"{os.path.basename(f)[:-4]}:{e:06x}"))
    for kind in ("strict", "other"):
        print(f"{kind} routines: {count[kind, True]} balanced, {count[kind, False]} not")
    print(f"{len(good)} tools are called by a balanced routine")
    for t in sorted(bad, key=lambda t: -len(bad[t])):
        if not good[t]:
            c = collections.Counter(r for r, _s, _w in bad[t])
            print(f"${t:04X} {names.get(t, '?'):22} listed {purges[t]}  residues "
                  + ", ".join(f"{k}x{v}" for k, v in c.most_common(5))
                  + f"  strict {sum(s for _r, s, _w in bad[t])}")
            if a.v:
                print("      ", " ".join(w for _r, _s, w in bad[t][:3]))


if __name__ == "__main__":
    main()
