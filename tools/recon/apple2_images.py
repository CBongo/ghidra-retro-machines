"""Classify 140K Apple II disk images: DOS 3.3 catalog and ProDOS volume, under both sector orders.

Written for the Apple II scoping (bead grm-1.10). Usage:

    python -I tools/recon/apple2_images.py <directory>

Each image prints every reading that parses. The order is NOT decided: sector 0 maps to itself in
both orders, so a DOS 3.3 disk passes the VTOC test both ways and the wrong order can still list a
few plausible files (see grm-1.10.5). n= counts files, then files per type; ProDOS types are hex.
ROM files are listed with their size.
"""
import os
import sys

# logical DOS sector -> file sector for a ProDOS-ordered image (and its inverse: same table)
PO = [0, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 15]


def sec(d, t, s, order):
    s = s if order == "do" else PO[s]
    o = (t * 16 + s) * 256
    return d[o:o + 256]


def block(d, n, order):
    if order == "po":
        return d[n * 512:n * 512 + 512]
    t, b = divmod(n, 8)
    lo, hi = [(0, 14), (13, 12), (11, 10), (9, 8), (7, 6), (5, 4), (3, 2), (1, 15)][b]
    o = t * 16 * 256
    return d[o + lo * 256:o + lo * 256 + 256] + d[o + hi * 256:o + hi * 256 + 256]


def dos33(d, order):
    v = sec(d, 17, 0, order)
    if v[1] > 34 or v[2] > 15 or v[0x34] not in (35, 40) or v[0x35] != 16:
        return None
    files, t, s, seen = [], v[1], v[2], set()
    while (t or s) and (t, s) not in seen and t < 35 and s < 16 and len(seen) < 20:
        seen.add((t, s))
        c = sec(d, t, s, order)
        for i in range(7):
            e = c[0x0B + i * 35:0x0B + i * 35 + 35]
            if e[0] in (0, 0xFF):
                continue
            name = bytes(x & 0x7F for x in e[3:33]).decode("ascii", "replace").strip()
            files.append(("?" if e[2] & 0x7F not in (0, 1, 2, 4, 8, 16, 32, 64)
                          else {0: "T", 1: "I", 2: "A", 4: "B"}.get(e[2] & 0x7F, "x"), name))
        t, s = c[1], c[2]
    return files


def prodos(d, order):
    b = block(d, 2, order)
    if b[4] >> 4 != 0xF or b[0x23] != 0x27:
        return None
    n = b[4] & 15
    types = {}
    nxt, seen = 2, set()
    while nxt and nxt not in seen:
        seen.add(nxt)
        b = block(d, nxt, order)
        for i in range(13):
            e = b[4 + i * 39:4 + i * 39 + 39]
            if e and e[0] >> 4 in (1, 2, 3, 0xD):
                types.setdefault("%02x" % e[16], []).append(e[1:1 + (e[0] & 15)].decode("ascii", "replace"))
        nxt = b[2] | b[3] << 8
    return b[5:5 + n], types


for root, _, names in os.walk(sys.argv[1]):
    for f in sorted(names):
        p = os.path.join(root, f)
        size = os.path.getsize(p)
        if size == 143360:
            d = open(p, "rb").read()
            out = []
            for o in ("do", "po"):
                x = dos33(d, o)
                if x is not None:
                    out.append("DOS33/%s n=%d %s" % (o, len(x), sorted({t: sum(1 for y in x if y[0] == t) for t, _ in x}.items())))
                x = prodos(d, o)
                if x is not None:
                    out.append("PRODOS/%s %s" % (o, {k: len(v) for k, v in x[1].items()}))
            print("%-34s %s  boot=%s" % (f, "; ".join(out) or "NO FS", d[:6].hex()))
        elif f.lower().find("rom") >= 0:
            print("%-34s size=%d" % (f, size))
