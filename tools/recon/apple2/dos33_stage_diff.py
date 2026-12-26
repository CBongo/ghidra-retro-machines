#!/usr/bin/env python3
"""Group DOS 3.3 disks by their boot stage's code and show how each modified one differs from stock.

Written for bead grm-1.10.45. The loader shows the stage ($B600-$BFFF) as BOOT1 only when its code
is not stock; this says which disks those are and what they patched. The code ranges and the stock
hashes are read from AppleBootStages.java, so the tool and the loader cannot disagree.

  python -I tools/recon/apple2/dos33_stage_diff.py [DIR ...]     default: GRM_APPLE2_ROM_DIR

Run it from the repo root. Reads 140K .dsk and .do images in DOS sector order, not zip members.
"""
import collections
import hashlib
import os
import re
import sys

SOURCE = "src/main/java/retromachines/apple2/AppleBootStages.java"
DISK_SIZE = 143360
VTOC = 0x11000
STAGE = 0xB600


def loader_facts():
    with open(SOURCE, encoding="utf8") as f:
        text = f.read()
    ranges = re.search(r"DOS33_CODE = (\{.*?\});", text, re.S).group(1)
    pairs = re.findall(r"\{\s*0x([0-9A-Fa-f]+),\s*0x([0-9A-Fa-f]+)\s*\}", ranges)
    stock = re.search(r"DOS33_STAGE_SHA256 =(.*?);", text, re.S).group(1)
    return [(int(a, 16), int(b, 16)) for a, b in pairs], re.findall(r"[0-9a-f]{64}", stock)


def stages(dirs):
    for folder in dirs:
        for name in sorted(os.listdir(folder)):
            if name.lower().endswith((".dsk", ".do")):
                with open(os.path.join(folder, name), "rb") as f:
                    disk = f.read()
                if len(disk) == DISK_SIZE and disk[0] == 1 and disk[VTOC + 3] == 3:
                    yield name, disk[:0xA00]


def runs(base, other, ranges):
    """Differing [first, last] offsets, joined across gaps of one equal byte."""
    found = []
    for i in (i for a, e in ranges for i in range(a, e) if base[i] != other[i]):
        if found and i <= found[-1][1] + 2:
            found[-1][1] = i
        else:
            found.append([i, i])
    return found


def main():
    dirs = sys.argv[1:] or os.environ.get("GRM_APPLE2_ROM_DIR", "").split(";")
    dirs = [d.strip() for d in dirs if d.strip()]
    if not dirs:
        sys.exit("give a directory, or set GRM_APPLE2_ROM_DIR")
    ranges, stock = loader_facts()
    groups = collections.defaultdict(list)
    for name, stage in stages(dirs):
        code = b"".join(stage[a:e] for a, e in ranges)
        groups[hashlib.sha256(code).hexdigest()].append((name, stage))
    known = [groups[h][0][1] for h in stock if h in groups]
    for digest, disks in groups.items():
        print(digest[:8], "stock" if digest in stock else "MODIFIED", ", ".join(n for n, _ in disks))
        if digest in stock or not known:
            continue
        stage = disks[0][1]
        base = min(known, key=lambda k: sum(b - a + 1 for a, b in runs(k, stage, ranges)))
        for a, b in runs(base, stage, ranges):
            print(f"  ${STAGE + a:04X}  {base[a:b + 1].hex(' ')}  ->  {stage[a:b + 1].hex(' ')}")
    if groups and not known:
        print("no stock disk here to compare with")


if __name__ == "__main__":
    main()
