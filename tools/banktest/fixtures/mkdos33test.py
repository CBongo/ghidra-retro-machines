#!/usr/bin/env python3
"""Generate tiny synthetic Apple DOS 3.3 images for the Dos33FileSystem headless fixtures (bead grm-1.10.5).

Usage: mkdos33test.py <output-dir>

Writes two 143360-byte images holding the same single B member, one per sector order:
dos33fstest.dsk (DOS order) and dos33fstestpo.po (ProDOS order). The member is named DOS33FSTEST
(DOS33FSTESTPO in the .po), load address $2000, 300 payload bytes starting "D33F" that cross a
sector boundary, so Dos33FileSystem exposes it as NAME#062000 with the 4-byte header stripped.
It is the ONLY member: the fixtures import with the stock BinaryLoader, which imports every
member. Entirely synthetic; no real disk content.
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bankgen  # noqa: E402

PO = [0, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 15]
PAYLOAD = b"D33F" + bytes(range(256)) + bytes(40)


def build(name, order):
    sec = [[bytearray(256) for _ in range(16)] for _ in range(35)]
    vtoc = sec[17][0]
    vtoc[1:3] = bytes((17, 15))
    vtoc[3] = 3
    vtoc[0x27] = 122
    vtoc[0x34] = 35
    vtoc[0x35] = 16
    vtoc[0x37] = 1
    data = bytes((0x00, 0x20)) + len(PAYLOAD).to_bytes(2, "little") + PAYLOAD
    nsec = (len(data) + 255) // 256
    pairs = [(1, i) for i in range(nsec)]
    for i, (t, s) in enumerate(pairs):
        chunk = data[i * 256:(i + 1) * 256]
        sec[t][s][:len(chunk)] = chunk
    tslist = sec[2][0]
    for i, (t, s) in enumerate(pairs):
        tslist[0x0C + 2 * i:0x0E + 2 * i] = bytes((t, s))
    entry = bytearray(35)
    entry[0:3] = bytes((2, 0, 0x04))
    entry[3:33] = name.ljust(30).encode("ascii").translate(bytes(i | 0x80 for i in range(256)))
    entry[33:35] = (nsec + 1).to_bytes(2, "little")
    sec[17][15][0x0B:0x0B + 35] = entry
    img = bytearray(35 * 16 * 256)
    for t in range(35):
        for s in range(16):
            fs = s if order == "do" else PO[s]
            o = (t * 16 + fs) * 256
            img[o:o + 256] = sec[t][s]
    return bytes(img)


def main():
    outdir = bankgen.outdir_arg(__file__)
    bankgen.write_bytes(outdir, "dos33fstest.dsk", build("DOS33FSTEST", "do"))
    bankgen.write_bytes(outdir, "dos33fstestpo.po", build("DOS33FSTESTPO", "po"))


if __name__ == "__main__":
    main()
