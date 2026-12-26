"""List the files on TI-99/4A disk images, inside zips too, and what programs they hold (bead grm-1.12.8).

Usage: python -I tools/recon/ti99/diskfiles.py [--summary] [--match REGEX] [--extract DIR] DIR_OR_IMAGE...
  --match    only images whose name matches (case ignored)
  --summary  count kinds, load addresses and object tags instead of listing files
  --absolute LO-HI  only object files with an absolute load address (tag 9) in this range, hex; the
             addresses are listed (grm-7y4n: which programs fill the console's scratchpad)
  --extract  write the images and object files, each in a TIFILES container, to DIR/<disk number>/<name>

Reads sector dumps only (256-byte sectors, "DSK" at offset 13). Volume block: sector 0. File index:
sector 1, words. A file's descriptor: name at 0 (10 bytes), flags at 12 (1 PROGRAM, 2 INTERNAL,
8 protected, 128 VARIABLE), sectors at 14, bytes used in the last sector at 16, record length at 17,
extents from 28: three bytes, first sector (12 bits, low byte first) and last file sector (12 bits).

Kinds: "image" is a PROGRAM file of an Editor/Assembler option 5 program: a flag word (0 last file,
>FFFF more follow), a length and a load address that fit the file. "basic" is another PROGRAM file.
"object" is DIS/FIX 80 whose first record starts with tag 0, or with byte 1 for the compressed form."""
import argparse
import os
import re
import struct
import sys
import zipfile
from collections import Counter

SECTOR = 256


def word(b, o):
    return struct.unpack_from(">H", b, o)[0]


def sector(img, n):
    return img[n * SECTOR:(n + 1) * SECTOR]


def files(img):
    """(name, flags, record length, bytes, note) for each file of a sector dump."""
    index = sector(img, 1)
    for i in range(0, len(index) - 1, 2):
        at = word(index, i)
        if at == 0:
            return
        d = sector(img, at)
        if len(d) < SECTOR:
            yield "?", 0, 0, b"", "descriptor outside the image"
            continue
        size, note, data, last = word(d, 14), "", b"", -1
        for o in range(28, 253, 3):
            first = d[o] | (d[o + 1] & 15) << 8
            end = d[o + 1] >> 4 | d[o + 2] << 4
            if len(data) >= size * SECTOR:
                break
            if end <= last or (first + end - last) * SECTOR > len(img):
                note = "bad extent"
                break
            data += img[first * SECTOR:(first + end - last) * SECTOR]
            last = end
        if not note and len(data) != size * SECTOR:
            note = "size differs"
        if (d[12] & 1 or d[12] & 128) and d[16]:
            data = data[:len(data) - SECTOR + d[16]]
        yield d[:10].decode("latin-1").rstrip(), d[12], d[17], data, note


def kind(flags, reclen, data):
    if flags & 1:
        if len(data) >= 6:
            more, length, load = struct.unpack_from(">HHH", data)
            if more in (0, 0xFFFF) and 6 < length <= len(data) + SECTOR and load + length <= 0x10006:
                return "image", "%s length=%04X (file %04X) load=%04X" % (
                    "more" if more else "last", length, len(data), load)
        return "basic", " ".join("%04X" % word(data, o) for o in range(0, min(8, len(data) - 1), 2))
    form = "%s/%s %d" % ("INT" if flags & 2 else "DIS", "VAR" if flags & 128 else "FIX", reclen)
    if form == "DIS/FIX 80" and data[:1] in (b"0", b"\x01"):
        return "object", ("compressed " if data[0] == 1 else "") + repr(data[:24])[2:-1]
    return form, ""


NAMED = {"0": 8, "3": 6, "4": 6, "5": 6, "6": 6, "G": 6, "H": 6}


def tags(data):
    """The (tag, value, name) list of an object file, and why the reading stopped, or ""."""
    out, packed = [], data[:1] == b"\x01"
    for at in range(0, len(data) // SECTOR * SECTOR + SECTOR, SECTOR):
        for r in range(at, min(at + 240, len(data)), 80):  # three records in a sector
            rec, o = data[r:r + 80], 0
            while o < len(rec):
                tag = "0" if rec[o] == 1 else chr(rec[o])
                o += 1
                if tag == "F":
                    break
                if tag == ":":
                    return out, ""
                if tag not in "0123456789ABCDGHI":
                    return out, "tag %r in record %d" % (tag, r // SECTOR * 3 + r % SECTOR // 80)
                n = 2 if packed else 4
                try:
                    value = struct.unpack(">H", rec[o:o + 2])[0] if packed else int(rec[o:o + 4], 16)
                except (ValueError, struct.error):
                    return out, "no number after tag %s" % tag
                o += n
                k = NAMED.get(tag, 0)
                out.append((tag, value, rec[o:o + k].decode("latin-1").rstrip()))
                o += k
    return out, "no end record"


def images(paths, match):
    for p in paths:
        names = [p] if os.path.isfile(p) else sorted(
            os.path.join(r, f) for r, _, fs in os.walk(p) for f in fs)
        for n in names:
            if match and not match.search(n):
                continue
            if n.lower().endswith(".zip"):
                try:
                    with zipfile.ZipFile(n) as z:
                        for m in z.infolist():
                            if m.file_size <= 4 << 20:
                                yield n + "!" + m.filename, z.read(m)
                except (zipfile.BadZipFile, NotImplementedError, OSError) as e:
                    print("%s: %s" % (n, e), file=sys.stderr)
            elif os.path.getsize(n) <= 4 << 20:
                with open(n, "rb") as f:
                    yield n, f.read()


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("paths", nargs="+")
    ap.add_argument("--match", type=lambda s: re.compile(s, re.I))
    ap.add_argument("--summary", action="store_true")
    ap.add_argument("--extract", metavar="DIR")
    ap.add_argument("--absolute", metavar="LO-HI", type=lambda s: [int(x, 16) for x in s.split("-")])
    a = ap.parse_args()
    count = Counter()
    for where, img in images(a.paths, a.match):
        if img[13:16] != b"DSK":
            count["not a sector dump"] += 1
            continue
        count["disks"] += 1
        if not a.summary:
            print(where)
        for name, flags, reclen, data, note in files(img):
            k, text = kind(flags, reclen, data)
            if a.absolute:
                at = [f[1] for f in tags(data)[0] if f[0] == "9"] if k == "object" else []
                at = sorted({x for x in at if a.absolute[0] <= x <= a.absolute[1]})
                if not at:
                    continue
                text += " absolute " + " ".join("%04X" % x for x in at)
            if a.extract and k in ("image", "object") and not note:
                out = os.path.join(a.extract, "%04d" % count["disks"])
                os.makedirs(out, exist_ok=True)
                head = b"\x07TIFILES" + struct.pack(">H4B", (len(data) + 255) // SECTOR, flags, 0,
                                                    len(data) % SECTOR if flags & 1 else 0, reclen)
                with open(os.path.join(out, re.sub(r"[^A-Za-z0-9_+-]", "_", name)), "wb") as f:
                    f.write(head.ljust(128, b"\0") + data.ljust(-(-len(data) // SECTOR) * SECTOR, b"\0"))
            count["file " + k] += 1
            if note:
                count["note " + note] += 1
            if k == "object":
                found, stop = tags(data)
                packed = "packed " if data[0] == 1 else "text "
                count["object %sfiles, end: %s" % (packed, stop.split(" in rec")[0] or "colon record")] += 1
                for tag in {f[0] for f in found}:
                    count["object %stag %s" % (packed, tag)] += 1
                relocatable = sum(f[1] for f in found if f[0] == "0")
                count["object modules: %d" % min(9, sum(f[0] == "0" for f in found))] += 1
                count["object relocatable: " + ("0" if not relocatable else "up to 8K" if relocatable <= 0x2000
                                                else "up to 24K" if relocatable <= 0x6000 else "more")] += 1
                for f in found:
                    if f[0] in "34":
                        count["ref " + f[2]] += 1
                    elif f[0] in "9D":
                        count["%s %04X" % ("absolute" if f[0] == "9" else "bias", f[1] & 0xF000)] += 1
            if k == "image":
                count["load " + text[-4:]] += 1
                count["image length: " + ("the data after the header" if word(data, 2) == len(data) - 6 else
                                          "with the header" if word(data, 2) == len(data) else
                                          "file is longer" if word(data, 2) < len(data) else "file is shorter")] += 1
            if not a.summary:
                print("  %-10s %6d %s %s %s" % (name, len(data), k, text, note))
    if a.summary:
        for k, n in sorted(count.items(), key=lambda x: (x[0].split()[0], -x[1])):
            print("%6d %s" % (n, k))


if __name__ == "__main__":
    main()
