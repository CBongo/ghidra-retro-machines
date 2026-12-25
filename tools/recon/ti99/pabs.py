"""Find constant file control blocks (PABs) in TI-99/4A programs, and count linked routines (bead grm-1.12.14).

Usage: python -I tools/recon/ti99/pabs.py [--list] DIR_OR_IMAGE...

Reads disk images and zips (see diskfiles.py) for memory images, and .c, .d, .g and .bin files as cartridges.
A PAB (Editor/Assembler manual 18.2) is: operation, flags, buffer address in video RAM (2), record length,
character count, record number (2), screen offset, name length, name. One is counted where a device name with
that length follows nine bytes that fit. --list prints each one: file, offset, fields, name.

Then come counts of the word after BLWP @>2100 (GPLLNK), @>2104 (XMLLNK) and @>2120 (DSRLNK) in memory images."""
import argparse
import os
import re
import sys
from collections import Counter

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from diskfiles import files, images, kind, word  # noqa: E402  # the script's own directory, which -I leaves out

DEVICE = re.compile(rb"(?:DSK[1-9]?\.|WDS\d|HDX\d|CS[12]|RS232|PIO|TP\b|SPEECH|CLOCK|TI?PI)")
LINKS = {0x2100: "GPLLNK", 0x2104: "XMLLNK", 0x2120: "DSRLNK"}


def pabs(b):
    """(offset, why it does not fit or "", name) for each device name with its length before it."""
    for m in DEVICE.finditer(b):
        at = m.start() - 10
        if at < 0:
            continue
        n = b[at + 9]
        name = b[at + 10:at + 10 + n]
        if n < len(m[0]) or n > 40 or len(name) < n or not all(32 <= c < 127 for c in name):
            yield at, "length", m[0]
        elif b[at] > 9:
            yield at, "operation", name
        elif word(b, at + 2) >= 0x4000:
            yield at, "buffer", name
        elif b[at + 8] not in (0, 0x60):
            yield at, "screen offset", name
        else:
            yield at, "", name


def programs(paths):
    """(where, kind, bytes) of each memory image and cartridge."""
    for where, img in images(paths, None):
        if img[13:16] == b"DSK":
            for name, flags, reclen, data, note in files(img):
                if not note and kind(flags, reclen, data)[0] == "image":
                    yield "%s:%s" % (where, name), "disk", data[6:]
        elif where.lower().endswith((".c", ".d", ".bin")):
            yield where, "rom", img
        elif where.lower().endswith(".g"):
            yield where, "grom", img


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("paths", nargs="+")
    ap.add_argument("--list", action="store_true")
    a = ap.parse_args()
    count, links, seen = Counter(), Counter(), set()
    for where, what, b in programs(a.paths):
        if b in seen:
            continue
        seen.add(b)
        count[what + " programs"] += 1
        any_pab = False
        for at, why, name in pabs(b):
            count["%s %s" % (what, "PAB" if not why else "name, but bad " + why)] += 1
            if not why:
                any_pab = True
                count["%s PAB, operation %d" % (what, b[at])] += 1
                count["%s PAB, at an %s offset" % (what, "odd" if at & 1 else "even")] += 1
            if a.list:
                print("%-60s %04X %-13s %s %s" % (os.path.basename(where)[-60:], at, why or "PAB", b[at:at + 10].hex(" "),
                                                  name.decode("latin-1")))
        count[what + " programs with a PAB"] += any_pab
        if what == "disk":
            for o in range(0, len(b) - 5, 2):
                if word(b, o) == 0x0420 and word(b, o + 2) in LINKS:
                    links["%s >%04X" % (LINKS[word(b, o + 2)], word(b, o + 4))] += 1
    for k, v in sorted(count.items()):
        print("%6d %s" % (v, k))
    for k, v in links.most_common(60):
        print("%6d %s" % (v, k))


if __name__ == "__main__":
    main()
