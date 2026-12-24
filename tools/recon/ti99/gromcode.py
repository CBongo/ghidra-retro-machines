#!/usr/bin/env python3
"""Finds machine code that TI-99/4A GROMs copy to RAM and start with XML (bead grm-1.12.29).

Usage: gromcode.py [--list] <dir|image.g>...

Follows the GPL code of each GROM (gpl_walk.py) and prints each XML >F0 to >FF, whose pointer is in the word at
>8300 + 2n, with the last constant write to that word before it in the code: a MOVE from GROM or a DST. --list
also prints every MOVE from GROM to CPU RAM with constant operands.
"""
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cartscan  # noqa: E402  # the path is set above
import gpl_walk  # noqa: E402  # the same

MOVE = re.compile(r"MOVE >([0-9A-F]{4}),G@>([0-9A-F]{4}),@>([0-9A-F]{4})$")
STORE = re.compile(r"DST @>([0-9A-F]{4}),>([0-9A-F]+)$")


def walk(d):
    """Instructions by address."""
    todo, seen = list(gpl_walk.entries(d)), {}
    while todo:
        pc = todo.pop()
        if pc in seen or not d.base <= pc < d.base + len(d.data):
            continue
        try:
            name, text, following, targets = d.at(pc)
        except gpl_walk.Bad:
            continue
        seen[pc] = text
        todo += [*targets, *([] if name in gpl_walk.STOP else [following])]
    return seen


def word(d, at):
    i = at - d.base
    return d.data[i] << 8 | d.data[i + 1] if 0 <= i < len(d.data) - 1 else None


def pointer(d, before, cell):
    """The last constant value of the word at cell, and the copies seen so far."""
    value, how = None, "not set by a constant"
    copies = []
    for text in before:
        if m := MOVE.match(text):
            count, source, to = (int(x, 16) for x in m.groups())
            copies.append((source, to, count))
            if to <= cell and cell + 2 <= to + count:
                value, how = word(d, source + cell - to), text
        elif (m := STORE.match(text)) and int(m[1], 16) == cell:
            value, how = int(m[2], 16), text
    return value, how, copies


def images(paths):
    """(name, bytes) of each GROM dump, inside zips too; a dump that several files hold comes once."""
    done = set()
    for p in paths:
        files = [p] if os.path.isfile(p) else [os.path.join(r, n) for r, _, names in os.walk(p) for n in sorted(names)]
        for f in files:
            for name, data in cartscan.members(f):
                stem = name.lower().rsplit(".", 1)
                if (stem[-1] == "g" or stem[0].endswith("g") and stem[-1] == "bin") and data not in done:
                    done.add(data)
                    yield name, data


def main():
    args = [a for a in sys.argv[1:] if a != "--list"]
    if not args:
        sys.exit(__doc__)
    total = {"images": 0, "with XML >Fn": 0, "sites": 0, "pointer known": 0, "code known": 0}
    for path, data in images(args):
        d = gpl_walk.Decoder(data, 0x6000)
        if not d.data or len(d.data) > 0xA000:
            continue
        total["images"] += 1
        seen = walk(d)
        order = sorted(seen)
        sites = [a for a in order if re.match(r"XML >F", seen[a])]
        moves = [seen[a] for a in order if (m := MOVE.match(seen[a])) and int(m[3], 16) < 0x10000]
        total["with XML >Fn"] += bool(sites)
        if sites:
            print(os.path.basename(path))
        for a in sites:
            total["sites"] += 1
            cell = 0x8300 + 2 * int(seen[a][-1], 16)
            value, how, copies = pointer(d, [seen[b] for b in order if b < a], cell)
            code = None if value is None else next(
                (c for c in reversed(copies) if c[1] <= value < c[1] + c[2]), None)
            total["pointer known"] += value is not None
            total["code known"] += code is not None
            print(f"  >{a:04X} {seen[a]}: " + (how if value is None else f">{value:04X} by {how}; "
                  + (f"code from GROM >{code[0] + value - code[1]:04X}, copied {code[2]} bytes to >{code[1]:04X}"
                     if code else "not in a copy")))
        if "--list" in sys.argv:
            for m in moves:
                print("    " + m)
    print(", ".join(f"{k}: {v}" for k, v in total.items()))


if __name__ == "__main__":
    main()
