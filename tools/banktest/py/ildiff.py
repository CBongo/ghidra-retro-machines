#!/usr/bin/env python3
"""Compare which function owns each instruction in two runs (beads grm-2a2a, grm-oz3m, grm-x4bg).

  ildiff.py diff A B [--only ROW]... [--moved] [--new] [--show N]
      A and B are REALROM_WORK_DIR folders from runs with
          REALROM_EXTRA_POSTSCRIPT=InstructionListDump.java REALROM_WORK_DIR=<dir>
      (their *.ild files are paired by row), or two .ild files. For each row that differs: the
      instruction count, instructions in no function, instructions that left their function,
      addresses on one side only, changed instructions, and new and lost functions.
      --moved  groups the instructions that left a function by old -> new owner, with the
               instructions that refer to the new entry: why did it become a function?
      --new    checks each new function for signs that it is not a real one: no direct call to it,
               only 1 or 2 instructions, a jump into another function, or running on into one.
               These are leads. A tail call is a normal jump into another function.

  ildiff.py orphans LOG|DIR...
      Groups the ranges that OrphanCodeProbe reported (the ORPHAN lines of a kept <row>.log) by the
      kind of flow that leads to them: none, a jump from the same bank or from another one (computed,
      conditional or plain), and one owner or several.

Exit status of `diff`: 0 = no difference, 1 = differences, 2 = nothing to compare or a row on one
side only. A row with ILD lines on one side only counts as that; it is never "no difference".
"""
import argparse
import collections
import pathlib
import re
import sys

LINE = re.compile(r"^ILD (\S+) (.*?)(?: override=(\S+))? fn=(\S+)$")
ORPHAN = re.compile(r"ORPHAN (\S+) (\S+)-(\S+) (\d+) ?(.*?)(?: \(Gh.*)?$")
REF = re.compile(r"(\w+):(\S+?)\(([^)]*)\)>(\S+)")
NONE = "-"


def load(path):
    """{address: (instruction and flow type, owning function's entry or '-')}, in listing order."""
    out = {}
    with open(path, encoding="utf8", errors="replace") as f:
        for line in f:
            m = LINE.match(line.rstrip("\n"))
            if m:
                over = " override=" + m[3] if m[3] else ""
                out[m[1]] = (m[2] + over, m[4])
    return out


def space(addr):
    return addr.split("::")[0] if "::" in addr else "base"


def offset(addr):
    return int(addr.split("::")[-1].split(":")[-1], 16)


def operand(text):
    m = re.search(r"0x([0-9a-f]+)", text)
    return int(m[1], 16) if m else None


def owners(listing):
    return {v[1] for v in listing.values()} - {NONE}


def flow(text):
    """The flow type: the last word that is not an override."""
    return [w for w in text.split() if not w.startswith("override=")][-1]


def show_moved(a, b, limit):
    groups = collections.OrderedDict()
    for k, (_, fn) in a.items():
        if fn != NONE and k in b and b[k][1] != fn:
            groups.setdefault((fn, b[k][1]), []).append(k)
    for (old, new), keys in groups.items():
        print(f"   {old} -> {new}: {len(keys)} instr {keys[0]}..{keys[-1]}")
        if new == NONE:
            continue
        want = offset(new)
        refs = [f"{k} {v[0]} [{v[1]}]" + ("" if a.get(k, v)[1] != NONE else " (was in no function)")
                for k, v in b.items() if operand(v[0]) in (want, want & 0xFFFF)]
        for r in refs[:limit]:
            print("       ref", r)


def show_new(a, b, limit):
    new = sorted(owners(b) - owners(a))
    if not new:
        return
    body = collections.defaultdict(list)
    for k, v in b.items():
        body[v[1]].append((k, v[0]))
    keys = list(b)
    following = dict(zip(keys, keys[1:], strict=False))
    called = {operand(v[0]) for v in b.values() if "CALL" in flow(v[0])} - {None}
    by_place = {(space(k), offset(k)): k for k in b}
    no_call = [n for n in new if not {offset(n), offset(n) & 0xFFFF} & called]
    small = [n for n in new if len(body[n]) <= 2]
    jumps, runs = [], []
    for n in new:
        for k, text in body[n]:
            kind = flow(text)
            if kind.endswith("JUMP") and "COMPUTED" not in kind:
                target = by_place.get((space(k), operand(text)))
                if target and b[target][1] != n:
                    jumps.append((n, f"{k} -> {target} [{b[target][1]}]"))
            falls = kind == "FALL_THROUGH" or kind.startswith("CONDITIONAL") or (
                kind.endswith("CALL") and "TERMINATOR" not in kind)
            after = following.get(k)
            if falls and after and space(after) == space(k) and b[after][1] != n:
                runs.append((n, f"{k} -> {after} [{b[after][1]}]"))
    print(f"   new functions {len(new)}: no direct call {len(no_call)}, 1-2 instr {len(small)}, "
          f"jump into another {len({j[0] for j in jumps})}, run into another {len({r[0] for r in runs})}")
    for name, items in (("no direct call", no_call), ("1-2 instr", small),
                        ("jump", [" ".join(j) for j in jumps]), ("run", [" ".join(r) for r in runs])):
        for i in items[:limit]:
            print(f"       {name}: {i}")


def pairs(a, b, only):
    if a.is_file() and b.is_file():
        return [(a.stem, a, b)], []
    if not (a.is_dir() and b.is_dir()):
        sys.exit("ildiff: A and B must be two folders or two .ild files")
    fa = {p.stem: p for p in a.glob("*.ild")}
    fb = {p.stem: p for p in b.glob("*.ild")}
    if only:
        fa = {k: v for k, v in fa.items() if k in only}
        fb = {k: v for k, v in fb.items() if k in only}
    return [(k, fa[k], fb[k]) for k in sorted(fa.keys() & fb.keys())], sorted(fa.keys() ^ fb.keys())


def diff(args):
    todo, lone = pairs(args.a, args.b, set(args.only or ()))
    for k in lone:
        print("ON ONE SIDE ONLY:", k)
    if not todo:
        print("ildiff: nothing to compare", file=sys.stderr)
        return 2
    same, empty, total = 0, 0, [0, 0]
    for row, pa, pb in todo:
        a, b = load(pa), load(pb)
        if not (a and b):  # none at all is normal for a tokenised BASIC row, on both sides
            if a or b:
                print(f"{row}: ILD lines on ONE SIDE only: did InstructionListDump run?")
                lone.append(row)
                continue
            empty += 1
        loose = [sum(v[1] == NONE for v in x.values()) for x in (a, b)]
        total = [t + n for t, n in zip(total, loose, strict=True)]
        if a == b:
            same += 1
            continue
        both = [k for k in a if k in b]
        moved = [k for k in both if a[k][1] != NONE and b[k][1] != a[k][1]]
        text = [k for k in both if a[k][0] != b[k][0]]
        new, gone = owners(b) - owners(a), owners(a) - owners(b)
        print(f"{row}: instr {len(a)}>{len(b)} in no function {loose[0]}>{loose[1]} moved={len(moved)} "
              f"oneSide={len(a.keys() ^ b.keys())} changed={len(text)} new={len(new)} gone={len(gone)}")
        for name, items in (("new", sorted(new)), ("gone", sorted(gone))):
            if items:
                print(f"   {name}:", ", ".join(items[:args.show * 3]) +
                      (" ..." if len(items) > args.show * 3 else ""))
        if not args.moved:
            for k in moved[:args.show]:
                print("   MOVED", k, a[k][1], "->", b[k][1])
        for k in text[:args.show]:
            print("   CHANGED", k, a[k][0], "->", b[k][0])
        if args.moved:
            show_moved(a, b, args.show)
        if args.new:
            show_new(a, b, args.show)
    print(f"rows={len(todo)} identical={same} (with no instructions: {empty}) in no function {total[0]}>{total[1]}")
    return 2 if lone or empty == len(todo) else int(same != len(todo))


def orphan_kind(refs):
    jumps = [r for r in refs if "JUMP" in r[0]]
    if not jumps:
        return "no jump to it"
    cross = [r for r in jumps if space(r[1]) != space(r[3])]
    if not cross:
        loose = all(r[2] == NONE for r in jumps)
        return "same bank, from " + ("code in no function" if loose else "a function")
    kinds = [r[0] for r in cross]
    if all("COMPUTED" in k for k in kinds):
        how = "computed"
    elif all(k.startswith("CONDITIONAL") for k in kinds):
        how = "conditional"
    else:
        how = "plain jump"
    way = [("base" if space(x) == "base" else "overlay") for x in (cross[0][1], cross[0][3])]
    many = "several owners" if len({r[2] for r in cross}) > 1 else "one owner"
    return f"other bank, {way[0]} to {way[1]}, {how}, {many}"


def orphans(args):
    logs = []
    for p in args.logs:
        logs += sorted(p.glob("*.log")) if p.is_dir() else [p]
    logs = [p for p in logs if not re.match(r"(batch|solo)", p.name)]
    total, seen = collections.Counter(), 0
    for log in logs:
        instrs, ranges, example = collections.Counter(), collections.Counter(), {}
        with open(log, encoding="utf8", errors="replace") as f:
            for line in f:
                m = ORPHAN.search(line)
                if not m or m[2] == "total":
                    continue
                kind = orphan_kind(REF.findall(m[5]))
                ranges[kind] += 1
                instrs[kind] += int(m[4])
                example.setdefault(kind, f"{m[2]}-{m[3]} {m[5]}"[:110])
        if not instrs:
            continue
        seen += 1
        print(log.stem)
        for kind, n in instrs.most_common():
            print(f"   {n:5d} instr {ranges[kind]:4d} ranges  {kind}   e.g. {example[kind]}")
        total += instrs
    print(f"TOTAL ({seen} of {len(logs)} logs with ORPHAN lines)")
    for kind, n in total.most_common():
        print(f"   {n:5d} instr  {kind}")
    return 0 if logs else 2


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="command", required=True)
    d = sub.add_parser("diff")
    d.add_argument("a", type=pathlib.Path)
    d.add_argument("b", type=pathlib.Path)
    d.add_argument("--only", action="append", metavar="ROW")
    d.add_argument("--moved", action="store_true")
    d.add_argument("--new", action="store_true")
    d.add_argument("--show", type=int, default=4, metavar="N")
    d.set_defaults(run=diff)
    o = sub.add_parser("orphans")
    o.add_argument("logs", nargs="+", type=pathlib.Path)
    o.set_defaults(run=orphans)
    args = p.parse_args()
    sys.exit(args.run(args))


if __name__ == "__main__":
    main()
