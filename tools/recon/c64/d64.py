"""Read a 1541 .d64 image: directory, file bytes, raw sectors. Written for bead grm-i5zg.

Usage:
  python -I tools/recon/c64/d64.py dir <image.d64>              directory: name, type, T/S, blocks, load addr
  python -I tools/recon/c64/d64.py file <image.d64> <name> <out> a file's bytes (load address included)
  python -I tools/recon/c64/d64.py sector <image.d64> <t> <s>    hex dump of one sector
  python -I tools/recon/c64/d64.py used <image.d64>              per track: sectors the BAM marks used and
                                                                 sectors no directory file reaches
Names match case-insensitively on the PETSCII name as printed by `dir` (shifted-space padding stripped).
Only 35-track images (174848 bytes, optionally + 683 error bytes) are handled.
"""
import sys

SECTORS = [21] * 17 + [19] * 7 + [18] * 6 + [17] * 5
TYPES = {0: "DEL", 1: "SEQ", 2: "PRG", 3: "USR", 4: "REL"}


def offset(t, s):
    if not 1 <= t <= 35 or not 0 <= s < SECTORS[t - 1]:
        raise ValueError("no sector %d/%d" % (t, s))
    return (sum(SECTORS[:t - 1]) + s) * 256


def sector(img, t, s):
    o = offset(t, s)
    return img[o:o + 256]


def petscii(b):
    out = []
    for c in b:
        if c == 0xA0:
            break
        out.append(chr(c) if 0x20 <= c < 0x7F else "{%02x}" % c)
    return "".join(out)


def chain(img, t, s):
    """Sectors of a file's chain, in order, as (t, s, data bytes)."""
    seen = set()
    while t != 0:
        if (t, s) in seen:
            raise ValueError("chain loops at %d/%d" % (t, s))
        seen.add((t, s))
        d = sector(img, t, s)
        nt, ns = d[0], d[1]
        yield t, s, d[2:] if nt != 0 else d[2:ns + 1]
        t, s = nt, ns


def directory(img):
    t, s = 18, 1
    seen = set()
    while t != 0 and (t, s) not in seen:
        seen.add((t, s))
        d = sector(img, t, s)
        for i in range(8):
            e = d[i * 32:(i + 1) * 32]
            if e[2] == 0:
                continue
            yield {"type": e[2], "t": e[3], "s": e[4], "name": petscii(e[5:21]),
                   "blocks": e[30] | e[31] << 8}
        t, s = d[0], d[1]


def file_bytes(img, entry):
    return b"".join(data for _, _, data in chain(img, entry["t"], entry["s"]))


def main(argv):
    if len(argv) < 3:
        sys.exit(__doc__)
    img = open(argv[2], "rb").read()
    if len(img) not in (174848, 175531):
        sys.exit("not a 35-track .d64: %d bytes" % len(img))
    cmd = argv[1]
    if cmd == "dir":
        print("disk name: %s" % petscii(sector(img, 18, 0)[0x90:0xA0]))
        for e in directory(img):
            kind = TYPES.get(e["type"] & 7, "?") + ("" if e["type"] & 0x80 else "*")
            try:
                data = file_bytes(img, e)
                load = "$%04X" % (data[0] | data[1] << 8) if len(data) > 1 else "-"
                size = len(data)
            except ValueError as err:
                load, size = str(err), "?"
            print("%-18s %-4s %2d/%-2d %4d blocks  load %s  %s bytes" %
                  ('"' + e["name"] + '"', kind, e["t"], e["s"], e["blocks"], load, size))
    elif cmd == "file":
        want = argv[3].lower()
        for e in directory(img):
            if e["name"].lower() == want:
                open(argv[4], "wb").write(file_bytes(img, e))
                return
        sys.exit("no file %r" % argv[3])
    elif cmd == "sector":
        d = sector(img, int(argv[3]), int(argv[4]))
        for i in range(0, 256, 16):
            row = d[i:i + 16]
            print("%02x: %s  %s" % (i, row.hex(" "),
                                    "".join(chr(c) if 0x20 <= c < 0x7F else "." for c in row)))
    elif cmd == "used":
        reached = set()
        for e in directory(img):
            try:
                reached.update((t, s) for t, s, _ in chain(img, e["t"], e["s"]))
            except ValueError:
                pass
        bam = sector(img, 18, 0)
        for t in range(1, 36):
            entry = bam[4 * t:4 * t + 4]
            free = [s for s in range(SECTORS[t - 1]) if entry[1 + s // 8] >> (s % 8) & 1]
            used = [s for s in range(SECTORS[t - 1]) if s not in free]
            orphan = [s for s in used if (t, s) not in reached]
            print("T%02d used %2d  orphan %2d %s" % (t, len(used), len(orphan),
                                                     orphan if orphan and t != 18 else ""))
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main(sys.argv)
