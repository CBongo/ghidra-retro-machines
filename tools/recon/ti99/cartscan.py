"""List TI-99/4A images, inside zips too, with what their headers say (bead grm-1.12.18).

Usage: python -I tools/recon/ti99/cartscan.py DIR_OR_FILE... [--match REGEX] [--all] [--summary]
  --match    only paths or member names that match (case ignored)
  --all      also list members that are not recognized
  --summary  count kinds instead of listing files
Reads only; nothing is extracted. A line is: path!member, size, sha256 (first 16), kind, details.

Kinds: "header" has >AA at the start of some 8K step, as a cartridge ROM (>6000) or a GROM has.
The program names come from the list the word at offset 6 points to: {next, start, length, name}.
A header does not say whether the bytes are ROM or GROM, and pointers are tried at >6000 and at
the step's own GROM address; the first that gives readable names is reported. "disk" has "DSK" at
offset 13 of its first sector. "tifiles" has a TIFILES or v9t9 file header. Recon, not a loader."""
import argparse
import hashlib
import io
import os
import re
import struct
import zipfile
from collections import Counter


def word(b, o):
    return struct.unpack_from(">H", b, o)[0] if 0 <= o <= len(b) - 2 else 0


def programs(step, base):
    """The names and start addresses on the program list, or [] if it does not read as one."""
    out, at = [], word(step, 6)
    while at and len(out) < 16:
        o = at - base
        if not 0 <= o <= len(step) - 5:
            return []
        n = step[o + 4]
        name = step[o + 5:o + 5 + n]
        if not 0 < n <= 40 or len(name) < n or any(c < 32 or c > 126 for c in name):
            return []
        out.append("%04X %s" % (word(step, o + 2), name.decode("ascii").strip()))
        at = word(step, o)
    return out


def describe(b):
    if b[13:16] == b"DSK":
        name = b[:10].decode("ascii", "replace").rstrip()
        return "disk", "name=%s sectors=%d" % (name, word(b, 10))
    if b[1:8] == b"TIFILES":
        return "tifiles", ""
    found = []
    for o in range(0, len(b), 0x2000):
        step = b[o:o + 0x2000]
        if step[:1] != b"\xaa":
            continue
        names, where = [], ""
        for base in dict.fromkeys((0x6000, 0x6000 + o, o)):
            names = programs(step, base)
            if names:
                where = "@%04X" % base
                break
        found.append("+%04X%s [%s]" % (o, where, "; ".join(names)))
    return ("header", " ".join(found)) if found else ("?", "")


def members(path):
    with open(path, "rb") as f:
        data = f.read()
    yield from expand(path.replace("\\", "/"), data, 0)


def expand(label, data, depth):
    if data[:4] == b"PK\x03\x04" and depth < 3:
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                for i in z.infolist():
                    if not i.is_dir() and i.file_size < 1 << 25:
                        yield from expand(label + "!" + i.filename, z.read(i), depth + 1)
            return
        except (zipfile.BadZipFile, RuntimeError, NotImplementedError, OSError) as e:
            print("UNREADABLE %s: %s" % (label, e))
            return
    yield label, data


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("paths", nargs="+")
    ap.add_argument("--match", default="")
    ap.add_argument("--all", action="store_true")
    ap.add_argument("--summary", action="store_true")
    a = ap.parse_args()
    want = re.compile(a.match, re.I)
    files = []
    for p in a.paths:
        if os.path.isfile(p):
            files.append(p)
        for d, _, names in os.walk(p):
            files += [os.path.join(d, n) for n in names]
    counts = Counter()
    for f in sorted(files):
        # A zip whose own name does not match may still hold a member that does.
        if not want.search(f) and not f.lower().endswith((".zip", ".rpk")):
            continue
        for label, data in members(f):
            if not want.search(label):
                continue
            kind, detail = describe(data)
            ext = os.path.splitext(label)[1].lower()
            counts[kind, ext, len(data)] += 1
            if not a.summary and (kind != "?" or a.all):
                print("%s  %d  %s  %s  %s" % (label, len(data),
                    hashlib.sha256(data).hexdigest()[:16], kind, detail))
    if a.summary:
        for (kind, ext, size), n in counts.most_common(45):
            print("%5d  %-8s %-6s %d" % (n, kind, ext, size))


if __name__ == "__main__":
    main()
