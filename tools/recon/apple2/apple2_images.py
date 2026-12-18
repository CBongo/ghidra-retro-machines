"""Classify Apple II disk images: boot sector, DOS 3.3 catalog, ProDOS volume, nibble images.

Written for the Apple II scoping (bead grm-1.10); .2mg, .nib, larger ProDOS images, zip members
and the boot/Forth columns added for the test-corpus survey (grm-1.10.17). Usage:

    python -I tools/recon/apple2/apple2_images.py <directory>

Walks the directory. Zip archives are read in memory (members are never extracted). A .2mg is
unwrapped by its header, which also gives the sector order. 140K images print every reading that
parses. The order is NOT decided: sector 0 maps to itself in both orders, so a DOS 3.3 disk passes
the VTOC test both ways and the wrong order can still list a few plausible files (see grm-1.10.5).
n= counts files, then files per type; ProDOS types are hex and only the root directory is read
(b3 = IIgs S16, ff = SYS, 06 = BIN). The boot column names a known T0S0 (DOS3.3, ProDOS, EA)
or prints its first bytes. forthNEXT@ marks a fig-Forth style NEXT in the raw bytes (it misses
encrypted code: ACS has one and shows none; see ea_apple_sector_xor.py). A .nib prints how many
tracks carry 16 standard address fields: fewer means a custom format. ROM files print their size.
"""
import os
import re
import struct
import sys
import zipfile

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
    vol = b[5:5 + n].decode("ascii", "replace")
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
    return vol, types


# T0S0 (file offset 0 in either order): byte 0 = sectors the boot ROM loads, then boot code.
BOOTS = [
    (bytes.fromhex("01a527c909"), "DOS3.3"),
    (bytes.fromhex("0138b0034c"), "ProDOS"),
    (bytes.fromhex("054c0408"), "EA"),
]
NEXT = re.compile(rb"\xA0\x01\xB1(.)\x85.\x88\xB1\1\x85.\x18\xA5\1", re.S)  # fig-Forth NEXT: LDY #1; LDA (IP),Y; ...; CLC; LDA IP
TWOIMG_ORDER = {0: "do", 1: "po", 2: "nib"}


def boot_kind(d):
    if not any(d[:256]):
        return "blank-T0"
    for sig, name in BOOTS:
        if d.startswith(sig):
            return name
    return "custom:" + d[:4].hex()


def nib_summary(d, track_len=6656):
    """Per track, how many standard D5 AA 96 address fields: 16 everywhere = a plain 16-sector disk."""
    counts = [d[t * track_len:(t + 1) * track_len].count(b"\xD5\xAA\x96") for t in range(len(d) // track_len)]
    std = sum(1 for c in counts if c >= 16)
    return "NIB %d/%d tracks with 16 std address fields; per-track=%s" % (std, len(counts), "".join(
        "%x" % min(c, 15) if c < 16 else "+" for c in counts))


def classify(name, d, order=None):
    """One line for an image's bytes; order: None = try both (140K), else 'do'/'po'/'nib'."""
    if order == "nib" or (order is None and len(d) == 232960):
        return "%-44s %s" % (name, nib_summary(d))
    out = []
    if len(d) == 143360:
        for o in ((order,) if order else ("do", "po")):
            x = dos33(d, o)
            if x is not None:
                out.append("DOS33/%s n=%d %s" % (o, len(x), sorted({t: sum(1 for y in x if y[0] == t) for t, _ in x}.items())))
            x = prodos(d, o)
            if x is not None:
                out.append("PRODOS/%s vol=%s %s" % (o, x[0], {k: len(v) for k, v in x[1].items()}))
    elif len(d) % 512 == 0 and len(d) >= 4096:
        x = prodos(d, "po")
        if x is not None:
            out.append("PRODOS/po %dK vol=%s %s" % (len(d) // 1024, x[0], {k: len(v) for k, v in x[1].items()}))
    if not out:
        out.append("NO FS (%dK)" % (len(d) // 1024))
    forth = [m.start() for m in NEXT.finditer(d)]
    extra = "  forthNEXT@" + ",".join("%x" % o for o in forth[:3]) if forth else ""
    return "%-44s %-8s %s%s" % (name, boot_kind(d), "; ".join(out), extra)


def images(path):
    """Yield (display name, bytes, order or None) for every image file and zip member under path."""
    for root, _, names in os.walk(path):
        for f in sorted(names):
            p = os.path.join(root, f)
            low = f.lower()
            if low.endswith(".zip"):
                with zipfile.ZipFile(p) as z:
                    for m in z.namelist():
                        if m.lower().endswith((".dsk", ".do", ".po", ".nib", ".2mg")):
                            yield from member(f + ":" + m.split("/")[-1], z.read(m))
            elif low.endswith((".dsk", ".do", ".po", ".nib", ".2mg", ".bin")) or os.path.getsize(p) == 143360:
                yield from member(f, open(p, "rb").read())
            elif "rom" in low:
                yield f, None, "size=%d" % os.path.getsize(p)


def member(name, d):
    if d[:4] == b"2IMG":
        fmt = struct.unpack_from("<I", d, 0x0C)[0]
        off, ln = struct.unpack_from("<II", d, 0x18)
        if ln == 0:  # some writers leave it 0 for ProDOS order; the block count at $14 is then the size
            ln = struct.unpack_from("<I", d, 0x14)[0] * 512 or len(d) - off
        yield name + " [2mg]", d[off:off + ln], TWOIMG_ORDER.get(fmt, "po")
    else:
        order = "po" if name.lower().endswith(".po") and len(d) != 143360 else None
        yield name, d, order


if __name__ == "__main__":
    for name, d, order in images(sys.argv[1]):
        print("%-44s %s" % (name, order) if d is None else classify(name, d, order))
