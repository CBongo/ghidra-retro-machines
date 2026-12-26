#!/usr/bin/env python3
"""List or extract files by ProDOS type from every ProDOS disk image in GRM_APPLE2_ROM_DIR.

Written for bead grm-1.10.14, to find real Apple IIgs OMF load files (types $B3-$BE).

  python -I tools/recon/apple2/prodos_files.py                      list the OMF load files
  python -I tools/recon/apple2/prodos_files.py --types B3,B5        other types, in hex
  python -I tools/recon/apple2/prodos_files.py --extract DIR        write each distinct file to DIR

Extracted names end in "#TTAAAA" (type and aux type), which the Apple loaders read.
Reads .2mg, .po and .hdv images. Of a file with a resource fork, only the data fork is read.
Never commit what it extracts.
"""
import argparse
import hashlib
import os
import re
import sys

BLOCK = 512


def le(b, at, n):
    return int.from_bytes(b[at:at + n], "little")


def block(disk, n):
    return disk[n * BLOCK:(n + 1) * BLOCK].ljust(BLOCK, b"\0") if n else bytes(BLOCK)


def walk(disk, blk, path, depth=0):
    """Yield (path, type, aux, storage type, key block, length) for each file."""
    seen = set()
    first = True
    while blk and blk not in seen and depth < 16:
        seen.add(blk)
        b = block(disk, blk)
        for i in range(1 if first else 0, 13):
            e = b[4 + i * 39:4 + (i + 1) * 39]
            storage, name = e[0] >> 4, e[1:1 + (e[0] & 15)].decode("latin1")
            if storage == 0:
                continue
            key = le(e, 0x11, 2)
            if storage == 13:
                yield from walk(disk, key, path + name + "/", depth + 1)
            else:
                yield path + name, e[0x10], le(e, 0x1F, 2), storage, key, le(e, 0x15, 3)
        blk = le(b, 2, 2)
        first = False


def index(disk, blk, count):
    b = block(disk, blk)
    return [b[i] | b[256 + i] << 8 for i in range(count)]


def contents(disk, storage, key, length):
    """The data fork, or None for a storage type this does not read."""
    if storage == 5:
        x = block(disk, key)
        storage, key, length = x[0] & 15, le(x, 1, 2), le(x, 5, 3)
    count = (length + BLOCK - 1) // BLOCK
    if storage == 1:
        blocks = [key]
    elif storage == 2:
        blocks = index(disk, key, min(count, 256))
    elif storage == 3:
        blocks = []
        for sub in index(disk, key, min((count + 255) // 256, 256)):
            blocks += index(disk, sub, min(256, count - len(blocks)))
    else:
        return None
    return b"".join(block(disk, n) for n in blocks)[:length]


def images(dirs):
    for top in dirs:
        for folder, _, files in os.walk(top):
            for name in sorted(files):
                if name.lower().endswith((".2mg", ".po", ".hdv")):
                    with open(os.path.join(folder, name), "rb") as f:
                        disk = f.read()
                    yield name, disk[le(disk, 24, 4):] if disk[:4] == b"2IMG" else disk


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    p.add_argument("--types", help="comma-separated hex file types (default B3-BE)")
    p.add_argument("--extract", metavar="DIR", help="write each distinct file here")
    a = p.parse_args()
    types = {int(t, 16) for t in a.types.split(",")} if a.types else set(range(0xB3, 0xBF))
    dirs = [d.strip() for d in os.environ.get("GRM_APPLE2_ROM_DIR", "").split(";") if d.strip()]
    if not dirs:
        sys.exit("GRM_APPLE2_ROM_DIR is not set")
    if a.extract:
        os.makedirs(a.extract, exist_ok=True)
    seen = set()
    for image, disk in images(dirs):
        for path, kind, aux, storage, key, length in walk(disk, 2, "/"):
            if kind not in types:
                continue
            data = contents(disk, storage, key, length)
            if not data:
                print(f"skipped  {image} {path} storage type {storage}")
                continue
            digest = hashlib.sha256(data).hexdigest()
            new = digest not in seen
            seen.add(digest)
            print(f"${kind:02X} {len(data):7} {digest[:12]} {image} {path}{'' if new else '  (same)'}")
            if a.extract and new:
                stem = re.sub(r"[^A-Za-z0-9.]", "_", image[:9] + "_" + path.rsplit("/", 1)[-1])
                out = os.path.join(a.extract, f"{stem}_{len(seen):03d}#{kind:02X}{aux:04X}")
                with open(out, "wb") as f:
                    f.write(data)
    print(f"{len(seen)} distinct files")


if __name__ == "__main__":
    main()
