#!/usr/bin/env python3
"""Where paged TI-99/4A cartridges switch ROM pages, and what runs after the switch (bead grm-1.12.10).

Usage: pageswitch.py [-v] <directory> [title prefix ...]

Reads the zips in <directory> (dumps named with a last letter C, D or G; pages C and D, or one file of
more than 8K). Prints each instruction that writes to a direct address in >6000-7FFF, and compares the
code after it in the page it is in with the code at the same address in the page it selects:
  same    the next 8 bytes are equal: a routine kept in both pages
  other   they differ, so the CPU goes on in different code
-v lists the instructions on both sides. The scan reads every even address, so data can look like a store.
"""
import collections
import os
import sys
import zipfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import dis9900  # noqa: E402  # needs the path above

PAGE = 0x2000
BASE = 0x6000
# Two-operand opcodes that write their second operand (all but C and CB), and the one-operand ones with
# a direct address: CLR NEG INV INC INCT DEC DECT SWPB SETO ABS.
STORES = (4, 5, 6, 7, 10, 11, 12, 13, 14, 15)
ONE_STORES = (0x04E0, 0x0520, 0x0560, 0x05A0, 0x05E0, 0x0620, 0x0660, 0x06E0, 0x0720, 0x0760)


def images(directory, prefixes):
    """title -> ROM image, for titles with more than one page."""
    parts = collections.defaultdict(dict)
    for f in sorted(os.listdir(directory)):
        if not f.lower().endswith(".zip") or prefixes and not f.startswith(tuple(prefixes)):
            continue
        title = f.split(" (")[0]
        try:
            with zipfile.ZipFile(os.path.join(directory, f)) as z:
                for n in z.namelist():
                    stem, ext = os.path.splitext(n.lower())
                    letter = ext[1:] if ext[1:] in ("c", "d") else stem[-1:]
                    if letter in ("c", "d"):
                        parts[title].setdefault(letter, z.read(n))
        except zipfile.BadZipFile:
            print(f"{f}: not a zip", file=sys.stderr)
    for title, p in sorted(parts.items()):
        rom = p.get("c", b"").ljust(PAGE, b"\0") + p["d"] if "d" in p else p["c"]
        if len(rom) > PAGE:
            yield title, rom


def reader(rom, page):
    """word(address) for one page of the ROM."""
    def word(a):
        k = page * PAGE + (a - BASE)
        return rom[k] << 8 | rom[k + 1] if BASE <= a < BASE + PAGE and k + 1 < len(rom) else 0
    return word


def main():
    args = sys.argv[1:]
    verbose = "-v" in args
    args = [a for a in args if a != "-v"]
    if not args:
        sys.exit(__doc__)
    for title, rom in images(args[0], args[1:]):
        count = -(-len(rom) // PAGE)

        print(f"== {title}: {count} pages")
        for page in range(count):
            word = reader(rom, page)
            for at in range(BASE, BASE + PAGE - 2, 2):
                op = word(at)
                store = (op >> 12 in STORES and op & 0x0FC0 == 0x0800) or op in ONE_STORES
                if not store:
                    continue
                text, after = dis9900.decode(word, at)
                target = word(after - 2)
                if not BASE <= target < BASE + PAGE or "DATA" in text:
                    continue
                to = (target >> 1) % count
                there = reader(rom, to)
                same = all(word(after + i) == there(after + i) for i in range(0, 8, 2))
                kind = "stays" if to == page else "same" if same else "other"
                print(f"  page {page} >{at:04X}  {text:28s} -> page {to}  {kind}")
                if verbose and kind != "stays":
                    for name, w in (("here", word), ("there", there)):
                        a, out = after, []
                        for _ in range(4):
                            t, a = dis9900.decode(w, a)
                            out.append(t)
                        print(f"      {name:5s} {' / '.join(out)}")


if __name__ == "__main__":
    main()
